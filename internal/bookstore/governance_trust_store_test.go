package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestGovernanceInitializationPersistsExactPublicTrustBinding(t *testing.T) {
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	now := bookTestNow.Add(time.Second)
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.Governance(ctx, created.BookID)
	if err != nil || len(view.TrustBinding) == 0 {
		t.Fatal("initial public binding missing", err)
	}
	verified, err := VerifyGovernanceTrust(created.BookID, created.Book.Genesis, view.TrustBinding, now)
	if err != nil || string(verified.Anchor().BookID) != created.BookID {
		t.Fatal("public trust verification failed", err)
	}
	before := append([]byte(nil), view.TrustBinding...)
	view.TrustBinding[0] = 'x'
	restarted, _ := NewManager(store, m.root)
	again, err := restarted.Governance(ctx, created.BookID)
	if err != nil || !bytes.Equal(again.TrustBinding, before) {
		t.Fatal("caller mutated persisted proof", err)
	}
	exported, err := restarted.ExportGovernance(ctx, created.BookID)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := base64.RawURLEncoding.DecodeString(exported.TrustBindingWireBase64URL)
	if err != nil || !bytes.Equal(exact, before) {
		t.Fatal("export changed signed canonical wire", err)
	}
	duplicate, err := restarted.PublishGovernanceTrust(ctx, result.AfterRevision, created.BookID, now, false)
	if err != nil || duplicate.Changed || duplicate.AfterRevision != result.AfterRevision {
		t.Fatal("existing immutable proof was reissued", duplicate, err)
	}
	late := now.Add(2 * time.Hour)
	if _, err = restarted.Governance(ctx, created.BookID); err != nil {
		t.Fatal("historical proof broke stored inventory", err)
	}
	if _, err = VerifyGovernanceTrust(created.BookID, created.Book.Genesis, before, late); !errors.Is(err, ErrGovernanceTrustExpired) {
		t.Fatal("expired public binding became live", err)
	}
}

func TestGovernanceTrustPublicationUpgradesOnlyProtectedOriginalState(t *testing.T) {
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	now := bookTestNow.Add(time.Second)
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	// Model the earlier local schema without a public binding using the same
	// protected transaction. It remains locally readable, with no public trust.
	var stateRevision uint64
	err = m.locked(ctx, func() error {
		current, e := m.loadLocked(true)
		if e != nil {
			return e
		}
		entry := current.Books[created.BookID]
		copy := *entry.Governance
		copy.TrustBinding = nil
		entry.Governance = &copy
		stateRevision = copy.Fence.Revision
		next := advancedInventory(current)
		next.Books[created.BookID] = entry
		return m.commitLocked(current, next)
	})
	if err != nil {
		t.Fatal(err)
	}
	revision := result.AfterRevision + 1
	before, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	preview, err := m.PublishGovernanceTrust(ctx, revision, created.BookID, now.Add(time.Second), true)
	if err != nil || !preview.Changed || preview.StateRevision != stateRevision {
		t.Fatal("trust preview", preview, err)
	}
	after, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("trust preview persisted state")
	}
	m.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("synthetic trust publish crash")
		}
		return nil
	}
	if _, err = m.PublishGovernanceTrust(ctx, revision, created.BookID, now.Add(time.Second), false); !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("lost uncertain trust commit", err)
	}
	restarted, _ := NewManager(store, m.root)
	view, err := restarted.Governance(ctx, created.BookID)
	if err != nil || view.InventoryRevision != revision+1 || view.StateRevision != stateRevision {
		t.Fatal("trust recovery changed membership state", view, err)
	}
	verified, err := VerifyGovernanceTrust(created.BookID, created.Book.Genesis, view.TrustBinding, now.Add(time.Second))
	if err != nil || verified.ValidUntil() != time.Unix(int64(now.Unix()+governanceTestOptions().AuthorityLifetimeSeconds), 0).UTC() {
		t.Fatal("publication extended initial authority", err)
	}
}
