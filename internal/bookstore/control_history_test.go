package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestControlHistoryCatchesMissedCheckpointAndKeyEpochTransitions(t *testing.T) {
	f := newAuthPairFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	before, err := f.b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	for step := 1; step <= 2; step++ {
		at := now.Add(time.Duration(step) * time.Second)
		keys, err := f.a.RotateKeys(ctx, f.revisionA, f.book, 3600, at, false)
		if err != nil {
			t.Fatal(err)
		}
		cp, err := f.a.PublishGovernance(ctx, keys.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 120, at, false)
		if err != nil {
			t.Fatal(err)
		}
		f.revisionA = cp.AfterRevision
	}
	bundle, err := f.a.ExportGovernance(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	plain := bundle
	plain.History = nil
	if _, err := f.b.ApplyControlBundle(ctx, f.revisionB, f.book, plain, now.Add(3*time.Second), false); err == nil {
		t.Fatal("head-only bundle skipped required key/checkpoint predecessors")
	}
	after, _ := f.b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("failed head-only catchup changed protected state")
	}
	result, err := f.b.ApplyControlBundle(ctx, f.revisionB, f.book, bundle, now.Add(3*time.Second), false)
	if err != nil || !result.Changed {
		t.Fatal("bounded signed history did not close gap", err)
	}
	f.revisionB = result.AfterRevision
	var entry bookEntry
	if err := f.b.locked(ctx, func() error { inventory, err := f.b.loadLocked(true); entry = inventory.Books[f.book]; return err }); err != nil {
		t.Fatal(err)
	}
	state, err := restoreGovernance(entry)
	if err != nil {
		t.Fatal(err)
	}
	keys, ok := state.KeySet(f.a.root.NodeID())
	if !ok || keys.Public().Epoch != 3 {
		t.Fatal("accepted key epoch did not advance through exact transitions")
	}
	page, err := f.a.ExportControlHistory(ctx, f.book, f.revisionA, 0)
	if err != nil || len(page.Records) == 0 || len(page.Records) > 32 {
		t.Fatal("bounded page unavailable", err)
	}
	if _, err := f.a.ExportControlHistory(ctx, f.book, f.revisionA-1, 0); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("history pages lost revision pin", err)
	}
}

func TestControlHistoryRejectsMissingPredecessorAndInvalidDigestAtomically(t *testing.T) {
	f := newAuthPairFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for range 3 {
		result, err := f.a.PublishGovernance(ctx, f.revisionA, f.book, addressbook.BookCheckpoint, nil, 120, now, false)
		if err != nil {
			t.Fatal(err)
		}
		f.revisionA = result.AfterRevision
	}
	bundle, err := f.a.ExportGovernance(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := f.b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	for i, item := range bundle.History {
		if item.Kind != addressbook.BookCheckpoint {
			continue
		}
		wire, _ := base64.RawURLEncoding.DecodeString(item.WireBase64URL)
		var head struct{ addressbook.Header }
		_ = json.Unmarshal(wire, &head)
		var local GovernanceView
		local, err = f.b.Governance(ctx, f.book)
		if err != nil {
			t.Fatal(err)
		}
		if local.Checkpoint != nil && head.Sequence == local.Checkpoint.Sequence+1 {
			bundle.History = append(bundle.History[:i:i], bundle.History[i+1:]...)
			break
		}
	}
	if _, err := f.b.ApplyControlBundle(ctx, f.revisionB, f.book, bundle, now, false); err == nil {
		t.Fatal("missing consistency link accepted")
	}
	after, _ := f.b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("incomplete consistency proof partially committed")
	}
}

func TestExplicitAdmissionRenewalRequiresNewGrantAndDoesNotRewriteJoinReceipt(t *testing.T) {
	f := newAuthPairFixture(t)
	ctx := context.Background()
	before, err := f.b.JoinRequest(ctx, f.admission.request, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	noChange, err := f.b.RenewAdmission(ctx, f.revisionB, f.book, time.Now().UTC(), false)
	if err != nil || noChange.Changed {
		t.Fatal("same signed grant renewed initial acceptance", err)
	}
	renewed, err := f.a.RenewMembership(ctx, f.revisionA, f.book, f.b.root.NodeID(), f.grantID, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = renewed.AfterRevision
	f.syncControl(t, time.Now().UTC())
	result, err := f.b.RenewAdmission(ctx, f.revisionB, f.book, time.Now().UTC(), false)
	if err != nil || !result.Changed || result.ValidUntil <= noChange.ValidUntil {
		t.Fatal("fresh renewed membership did not extend independent acceptance lease", err)
	}
	f.revisionB = result.AfterRevision
	restarted, err := NewManager(f.b.store, f.b.root)
	if err != nil {
		t.Fatal(err)
	}
	after, err := restarted.JoinRequest(ctx, f.admission.request, time.Now().UTC())
	if err != nil || before.State != after.State || after.State != "completed" {
		t.Fatal("renewal rewrote initial enrollment tombstone", err)
	}
	if retry, err := restarted.RenewAdmission(ctx, f.revisionB, f.book, time.Now().UTC(), false); err != nil || retry.Changed || retry.ValidUntil != result.ValidUntil {
		t.Fatal("repeated renewal extended lease again", err)
	}
	decision, err := restarted.EvaluateGovernance(ctx, f.book, membership.Request{Subject: f.b.root.NodeID(), Action: membership.Membership}, time.Now().UTC())
	if err != nil || decision.State != membership.Ready {
		t.Fatal("renewed protected state unreadable", err)
	}
}
