package bookstore

import (
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

const SyncedStateFormat = "signed-book-sync-v1"
const MaxSyncedStateBytes = 2 << 20

// SyncedState exports two views of one committed inventory generation. It is
// public signed evidence, never a replacement for the receiver's local state.
type SyncedState struct {
	Format    string           `json:"format"`
	Control   GovernanceExport `json:"control"`
	Directory DirectoryBundle  `json:"directory"`
}

func (m *Manager) ExportSyncedState(ctx context.Context, bookID string, now time.Time) (SyncedState, error) {
	if !validDigest(bookID) || !validTime(now) {
		return SyncedState{}, ErrInvalid
	}
	var result SyncedState
	err := m.locked(ctx, func() error {
		current, err := m.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		control, err := exportGovernanceEntry(entry, current.Revision)
		if err != nil {
			return err
		}
		view, err := m.directoryView(current, entry, now)
		if err != nil {
			return err
		}
		directory, err := exportDirectoryView(view)
		if err != nil {
			return err
		}
		result = SyncedState{Format: SyncedStateFormat, Control: control, Directory: directory}
		raw, err := json.Marshal(result)
		if err != nil || len(raw) > MaxSyncedStateBytes {
			return ErrInvalid
		}
		return ctx.Err()
	})
	if err != nil {
		return SyncedState{}, err
	}
	return result, nil
}

type SyncResult struct {
	BookID         string           `json:"book_id"`
	BeforeRevision int64            `json:"before_revision"`
	AfterRevision  int64            `json:"after_revision"`
	RevisionScope  string           `json:"revision_scope"`
	Changed        bool             `json:"changed"`
	Quarantined    bool             `json:"quarantined"`
	Directory      *DirectoryResult `json:"directory,omitempty"`
}

// ApplySyncedState joins control and directory changes in one protected books
// CAS. Received records never replace private material or accepted snapshots.
func (m *Manager) ApplySyncedState(ctx context.Context, expected int64, bookID string, control GovernanceExport, directory DirectoryBundle, now time.Time) (SyncResult, error) {
	if !validDigest(bookID) || !validTime(now) {
		return SyncResult{}, ErrInvalid
	}
	var result SyncResult
	err := m.locked(ctx, func() error {
		current, err := m.loadLocked(true)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		entry, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		if entry.Governance == nil {
			return ErrGovernanceMissing
		}
		before := entry.Governance.Fence.Revision
		state, effect, err := m.applyControlBundleState(ctx, &entry, control, now)
		if err != nil {
			return err
		}
		if err = saveGovernance(&entry, state); err != nil {
			return err
		}
		result = SyncResult{BookID: bookID, BeforeRevision: current.Revision, AfterRevision: current.Revision, RevisionScope: RevisionScope, Changed: state.Revision() != before, Quarantined: state.HasQuarantine()}
		if !result.Quarantined {
			applied, err := m.applyDirectoryBundleState(ctx, &entry, directory, now)
			if err != nil {
				return err
			}
			applied.BeforeRevision = current.Revision
			applied.AfterRevision = current.Revision
			result.Directory = &applied
			result.Changed = result.Changed || applied.Changed
		} else if effect == nil || effect.Outcome != addressbook.ForkDetected {
			return addressbook.ErrQuarantined
		}
		if !result.Changed {
			return nil
		}
		next := advancedInventory(current)
		next.Books[bookID] = entry
		if err = m.validateInventory(next); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = m.commitLocked(current, next); err != nil {
			return err
		}
		result.AfterRevision = next.Revision
		if result.Directory != nil {
			result.Directory.BeforeRevision = current.Revision
			result.Directory.AfterRevision = next.Revision
		}
		return nil
	})
	if err != nil {
		return SyncResult{}, err
	}
	return result, nil
}
