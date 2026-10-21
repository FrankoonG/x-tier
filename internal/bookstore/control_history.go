package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
)

type controlHistoryFact struct {
	wire       []byte
	header     addressbook.Header
	digest     addressbook.Digest
	historical bool
}

func DecodeControlBundle(raw []byte) (GovernanceExport, error) {
	var bundle GovernanceExport
	if len(raw) == 0 || len(raw) > MaxSyncedStateBytes || strictDecode(raw, &bundle) != nil || bundle.Format != "current-control-facts-v1" || !validDigest(bundle.BookID) || len(bundle.Records) == 0 || len(bundle.Records) > MaxStreamsPerBook+1 || len(bundle.History) > membership.MaxControlHistoryRecords {
		return GovernanceExport{}, ErrInvalid
	}
	return bundle, nil
}

func controlHistoryFacts(entry bookEntry, bundle GovernanceExport) ([]controlHistoryFact, error) {
	if len(bundle.History) > membership.MaxControlHistoryRecords {
		return nil, ErrLimit
	}
	all := append(append([]PublicRecordExport(nil), bundle.History...), bundle.Records...)
	facts := make([]controlHistoryFact, 0, len(all))
	seen := map[addressbook.Digest][]byte{}
	size := 0
	historySize := 0
	for index, item := range all {
		if len(item.WireBase64URL) > base64.RawURLEncoding.EncodedLen(entry.Governance.Parameters.Records.MaxEnvelopeBytes) {
			return nil, ErrLimit
		}
		wire, err := base64.RawURLEncoding.Strict().DecodeString(item.WireBase64URL)
		if err != nil || len(wire) == 0 || base64.RawURLEncoding.EncodeToString(wire) != item.WireBase64URL {
			return nil, ErrInvalid
		}
		size += len(wire)
		if index < len(bundle.History) {
			historySize += len(wire) + 512
		}
		if size > MaxSnapshotBytes || historySize > membership.MaxControlHistoryBytes {
			return nil, ErrLimit
		}
		var envelope struct {
			addressbook.Header
			Payload   json.RawMessage `json:"canonical_payload"`
			Signature string          `json:"signature"`
		}
		if DecodeGovernanceJSON(wire, &envelope) != nil || envelope.BookID != addressbook.BookID(entry.Genesis.Genesis.BookID) || envelope.Kind != item.Kind {
			return nil, ErrInvalid
		}
		round, err := canonicalPublic(envelope)
		if err != nil || !bytes.Equal(round, wire) {
			return nil, ErrInvalid
		}
		switch item.Kind {
		case addressbook.BookPolicy, addressbook.BookCheckpoint, addressbook.NodeKeySet, addressbook.MembershipGrant, addressbook.CapabilityGrant, addressbook.Revocation:
		default:
			return nil, ErrInvalid
		}
		record, err := publicDirectoryRecord(wire)
		if err != nil || record != item {
			return nil, ErrIntegrity
		}
		if existing, duplicate := seen[item.Digest]; duplicate {
			if !bytes.Equal(existing, wire) {
				return nil, ErrIntegrity
			}
			continue
		}
		seen[item.Digest] = wire
		facts = append(facts, controlHistoryFact{wire: wire, header: envelope.Header, digest: item.Digest, historical: index < len(bundle.History)})
	}
	return facts, nil
}

func (m *Manager) applyHistoryBundleState(ctx context.Context, entry *bookEntry, state membership.State, bundle GovernanceExport, now time.Time) (membership.State, *membership.Change, error) {
	facts, err := controlHistoryFacts(*entry, bundle)
	if err != nil {
		return state, nil, err
	}
	var targetCheckpoint *controlHistoryFact
	for _, item := range bundle.Records {
		if item.Kind != addressbook.BookCheckpoint {
			continue
		}
		for i := range facts {
			if facts[i].digest == item.Digest {
				targetCheckpoint = &facts[i]
				break
			}
		}
	}
	if targetCheckpoint == nil {
		return state, nil, ErrInitialCheckpointIncomplete
	}
	if local, ok := state.Head(addressbook.BookCheckpoint, entry.Genesis.Genesis.BookID, ""); ok && targetCheckpoint.header.Sequence < local.Sequence {
		return state, nil, ErrControlHistoryRequired
	}
	pending := facts
	for round := 0; len(pending) > 0 && round < len(facts); round++ {
		nextPending := make([]controlHistoryFact, 0, len(pending))
		progress := false
		for _, item := range pending {
			if err := ctx.Err(); err != nil {
				return state, nil, err
			}
			if state.HasAcceptedRecord(item.wire) {
				progress = true
				continue
			}
			if item.historical {
				// A helper's retained suffix may begin before this receiver's
				// trusted bootstrap checkpoint. Those metadata-selected records
				// are ignored, never accepted as signatures or current authority.
				older := false
				heads := state.ControlHeads()
				if cp, ok := state.Head(addressbook.BookCheckpoint, entry.Genesis.Genesis.BookID, ""); ok {
					heads = append(heads, cp)
				}
				for _, head := range heads {
					if head.StreamID == item.header.StreamID && (head.KeyEpoch > item.header.KeyEpoch || head.KeyEpoch == item.header.KeyEpoch && head.Sequence > item.header.Sequence) {
						older = true
						break
					}
				}
				if older {
					progress = true
					continue
				}
			}
			next, change, err := membership.ApplyHistorical(ctx, state, item.wire, now)
			if err != nil {
				nextPending = append(nextPending, item)
				continue
			}
			if item.header.Kind == addressbook.NodeKeySet && item.header.LogicalOwner == m.root.NodeID().String() && change.Outcome != addressbook.ForkDetected {
				local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
				if err != nil {
					return state, nil, err
				}
				wire, ok := local.HeadWire(item.header.StreamID)
				if !ok || !bytes.Equal(wire, item.wire) {
					return state, nil, ErrInvalid
				}
			}
			state = next
			progress = true
			if change.Outcome == addressbook.ForkDetected {
				return state, &change, nil
			}
			matched := false
			heads := state.ControlHeads()
			if cp, ok := state.Head(addressbook.BookCheckpoint, entry.Genesis.Genesis.BookID, ""); ok {
				heads = append(heads, cp)
			}
			for _, accepted := range heads {
				if accepted.StreamID == item.header.StreamID && accepted.Digest == item.digest {
					matched = true
					break
				}
			}
			if !matched {
				return state, nil, ErrIntegrity
			}
		}
		if !progress {
			return state, nil, ErrControlHistoryRequired
		}
		pending = nextPending
	}
	if len(pending) != 0 {
		return state, nil, ErrControlHistoryRequired
	}
	cp, ok := state.Head(addressbook.BookCheckpoint, entry.Genesis.Genesis.BookID, "")
	if !ok || cp.Digest != targetCheckpoint.digest || state.CheckpointReady(now) != nil {
		return state, nil, ErrInitialCheckpointIncomplete
	}
	for _, item := range bundle.Records {
		matched := false
		heads := state.ControlHeads()
		heads = append(heads, cp)
		for _, head := range heads {
			if head.Digest == item.Digest && head.Kind == item.Kind {
				matched = true
				break
			}
		}
		if !matched {
			return state, nil, ErrControlHistoryRequired
		}
	}
	return state, nil, nil
}

type ControlHistoryPage struct {
	BookID            string               `json:"book_id"`
	InventoryRevision int64                `json:"inventory_revision"`
	Cursor            int                  `json:"cursor"`
	NextCursor        int                  `json:"next_cursor"`
	Complete          bool                 `json:"complete"`
	Records           []PublicRecordExport `json:"records"`
}

// ExportControlHistory pages a finite retained suffix. The inventory revision
// pins every page to the same committed source; callers restart on conflict.
func (m *Manager) ExportControlHistory(ctx context.Context, bookID string, revision int64, cursor int) (ControlHistoryPage, error) {
	if !validDigest(bookID) || revision < 0 || cursor < 0 {
		return ControlHistoryPage{}, ErrInvalid
	}
	var result ControlHistoryPage
	err := m.locked(ctx, func() error {
		inventory, err := m.loadLocked(true)
		if err != nil {
			return err
		}
		if inventory.Revision != revision {
			return ErrRevisionConflict
		}
		entry, ok := inventory.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		if state.HasQuarantine() {
			return addressbook.ErrQuarantined
		}
		history := state.AcceptedHistory()
		if cursor > len(history) {
			return ErrInvalid
		}
		end := min(cursor+32, len(history))
		result = ControlHistoryPage{BookID: bookID, InventoryRevision: revision, Cursor: cursor, NextCursor: end, Complete: end == len(history), Records: []PublicRecordExport{}}
		for _, fact := range history[cursor:end] {
			result.Records = append(result.Records, PublicRecordExport{Kind: fact.Head.Kind, Digest: fact.Head.Digest, WireBase64URL: base64.RawURLEncoding.EncodeToString(fact.Wire)})
		}
		return nil
	})
	return result, err
}
