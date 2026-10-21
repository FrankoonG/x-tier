package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	enrollproto "github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestEnrollmentPrepareAfterFenceRecoversOriginalRequestAndKey(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	m.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("synthetic prepare interruption")
		}
		return nil
	}
	if _, err := m.PrepareJoin(ctx, 0, strings.Repeat("a", 64), "members", 3600, bookTestNow, false); !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("prepare did not report unsettled commit", err)
	}
	restarted, _ := NewManager(store, m.root)
	list, err := restarted.JoinRequests(ctx, bookTestNow)
	if err != nil || list.Revision != 1 || len(list.Requests) != 1 {
		t.Fatal("prepare did not recover exact pending candidate", err)
	}
	data, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	var inv inventory
	if strictDecode(data, &inv) != nil {
		t.Fatal("inventory")
	}
	entry := inv.JoinRequests[list.Requests[0].RequestID]
	join, err := enrollproto.VerifyJoin(entry.Wire, addressbook.BookID(entry.BookID), m.root.NodeID(), bookTestNow, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	key, err := enrollproto.ImportFromSecretStore(entry.Material, join)
	if err != nil {
		t.Fatal("recovered private key mismatch", err)
	}
	key.Destroy()
	if _, err := restarted.PrepareJoin(ctx, 0, entry.BookID, "members", 3600, bookTestNow, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("retry with old revision regenerated request")
	}
}

func TestEnrollmentSecretSwapAndForeignRootFailIntegrity(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	first, err := m.PrepareJoin(ctx, 0, strings.Repeat("a", 64), "members", 3600, bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.PrepareJoin(ctx, 1, strings.Repeat("b", 64), "members", 3600, bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	var inv inventory
	if strictDecode(data, &inv) != nil {
		t.Fatal("inventory")
	}
	one := inv.JoinRequests[first.Request.RequestID]
	two := inv.JoinRequests[second.Request.RequestID]
	one.Material = append([]byte(nil), two.Material...)
	inv.JoinRequests[first.Request.RequestID] = one
	if m.validateInventory(inv) == nil {
		t.Fatal("another request's private enrollment key accepted")
	}
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{97}, 32))
	foreign, _ := identity.FromSeed(seed)
	wrong, err := NewManager(store, foreign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.JoinRequests(ctx, bookTestNow); !errors.Is(err, ErrIntegrity) {
		t.Fatal("wrong local identity read another node's enrollment", err)
	}
}

func TestEnrollmentCanceledTombstonesStillEnforceCapacity(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	inv := m.emptyInventory()
	inv.JoinRequests = map[string]joinEntry{}
	for range MaxJoinRequests {
		join, key, err := enrollproto.NewJoin(m.root, addressbook.BookID(strings.Repeat("c", 64)), "members", bookTestNow, bookTestNow.Add(time.Hour), enrollmentLimits())
		if err != nil {
			t.Fatal(err)
		}
		key.Destroy()
		inv.JoinRequests[join.Body().RequestID] = joinEntry{BookID: string(join.Body().BookID), IssuedAt: join.Body().IssuedAt, Wire: join.Bytes(), Canceled: true}
	}
	inv.Revision = 1
	inv.PreviousDigest = strings.Repeat("a", 64)
	raw, _ := json.Marshal(inv)
	fence, _ := json.Marshal(fenceFor(inv, raw))
	marker, _ := json.Marshal(m.enrollment())
	for _, item := range []struct {
		o statestore.Object
		b []byte
	}{{statestore.BookInventory, raw}, {statestore.BookInventoryFence, fence}, {statestore.BookEnrollment, marker}} {
		if err := store.Replace(item.o, item.b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.PrepareJoin(ctx, 1, strings.Repeat("d", 64), "members", 3600, bookTestNow, false); !errors.Is(err, ErrLimit) {
		t.Fatal("canceled tombstones did not count toward quota", err)
	}
	after, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(raw, after) {
		t.Fatal("limit rejection rewrote state")
	}
}

func TestEnrollmentEnrollmentRevisionExhaustionDryRunMatchesCommit(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	if _, err := m.PrepareJoin(ctx, 0, strings.Repeat("a", 64), "members", 3600, bookTestNow, false); err != nil {
		t.Fatal(err)
	}
	raw, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	var inv inventory
	_ = json.Unmarshal(raw, &inv)
	inv.Revision = 1<<53 - 1
	raw, _ = json.Marshal(inv)
	fence, _ := json.Marshal(fenceFor(inv, raw))
	if err := store.Replace(statestore.BookInventory, raw); err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(statestore.BookInventoryFence, fence); err != nil {
		t.Fatal(err)
	}
	preview, previewErr := m.PrepareJoin(ctx, inv.Revision, strings.Repeat("b", 64), "members", 3600, bookTestNow, true)
	_, commitErr := m.PrepareJoin(ctx, inv.Revision, strings.Repeat("b", 64), "members", 3600, bookTestNow, false)
	if !errors.Is(previewErr, ErrLimit) || !errors.Is(commitErr, ErrLimit) {
		t.Fatalf("exhausted revision dry-run diverged: previewAfter=%d previewErr=%v commitErr=%v", preview.AfterRevision, previewErr, commitErr)
	}
}
