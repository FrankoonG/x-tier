package bookstore

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func TestSyncedStateAtomicDirectoryAndCAS(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	exported, err := f.m.ExportSyncedState(ctx, f.book, f.now)
	if err != nil || exported.Format != SyncedStateFormat || exported.Control.InventoryRevision != f.revision {
		t.Fatal("coherent export unavailable", err)
	}
	presence := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), nil)
	bundle := directoryBundleForTest(f, presence)
	if _, err = f.m.ApplySyncedState(ctx, f.revision-1, f.book, exported.Control, bundle, f.now); err == nil {
		t.Fatal("stale books revision accepted")
	}
	result, err := f.m.ApplySyncedState(ctx, f.revision, f.book, exported.Control, bundle, f.now)
	if err != nil || !result.Changed || result.AfterRevision != f.revision+1 || result.Directory == nil || !result.Directory.Changed || result.Directory.AfterRevision != result.AfterRevision {
		t.Fatal("directory not joined into one books commit", result, err)
	}
	dup, err := f.m.ApplySyncedState(ctx, result.AfterRevision, f.book, exported.Control, bundle, f.now)
	if err != nil || dup.Changed || dup.AfterRevision != result.AfterRevision || dup.Directory == nil || dup.Directory.AfterRevision != result.AfterRevision {
		t.Fatal("repeated signed state not an exact no-op", dup, err)
	}
	restarted, err := NewManager(f.store, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := restarted.ExportSyncedState(ctx, f.book, f.now)
	if err != nil || view.Control.InventoryRevision != result.AfterRevision {
		t.Fatal(err)
	}
	found := false
	for _, record := range view.Directory.Records {
		found = found || record.Digest == presence.Digest
	}
	if !found {
		t.Fatal("atomic directory lost after manager restart")
	}
}

func TestSyncedStateBadDirectoryDoesNotPublishCandidateControl(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	exported, err := f.m.ExportSyncedState(ctx, f.book, f.now)
	if err != nil {
		t.Fatal(err)
	}
	// A valid new checkpoint is generated on a detached candidate only, then
	// paired with malformed directory input. Neither may partially publish.
	var newer GovernanceExport
	if err := f.m.locked(ctx, func() error {
		inv, err := f.m.loadLocked(true)
		if err != nil {
			return err
		}
		entry := inv.Books[f.book]
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		policy, err := currentGovernancePolicy(state)
		if err != nil {
			return err
		}
		cp, err := membership.CheckpointCandidate(state)
		if err != nil {
			return err
		}
		record, err := f.m.signGovernance(state, entry.Governance.Anchor, entry.Governance.Parameters, addressbook.BookCheckpoint, f.book, "", cp, f.now, 300, policy.Admin)
		if err != nil {
			return err
		}
		next, _, err := membership.Apply(ctx, state, record.Bytes(), f.now)
		if err != nil {
			return err
		}
		if err = saveGovernance(&entry, next); err != nil {
			return err
		}
		newer, err = exportGovernanceEntry(entry, inv.Revision+1)
		if err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bad := exported.Directory
	bad.BookID = "wrong-book"
	if _, err := f.m.ApplySyncedState(ctx, f.revision, f.book, newer, bad, f.now); err == nil {
		t.Fatal("invalid directory accepted")
	}
	after, err := f.m.ExportSyncedState(ctx, f.book, f.now)
	if err != nil {
		t.Fatal(err)
	}
	left, _ := json.Marshal(exported)
	right, _ := json.Marshal(after)
	if string(left) != string(right) {
		t.Fatal("rejected bundle changed accepted state")
	}
}
