package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
)

// ApplyControlBundle applies independently signed public facts to a book that
// is already locally trusted. Peer snapshots never replace local fences, keys,
// taint or private material. The caller supplies the local books CAS revision.
func (m *Manager) ApplyControlBundle(ctx context.Context, expected int64, bookID string, bundle GovernanceExport, now time.Time, dryRun bool) (GovernanceResult, error) {
	if bundle.BookID != bookID || bundle.Format != "current-control-facts-v1" || len(bundle.Records) == 0 || len(bundle.Records) > MaxStreamsPerBook+1 {
		return GovernanceResult{}, ErrInvalid
	}
	return m.changeGovernance(ctx, expected, bookID, "governance-bundle-apply", now, dryRun, func(entry *bookEntry) (membership.State, *membership.Change, error) {
		return m.applyControlBundleState(ctx, entry, bundle, now)
	})
}

func (m *Manager) applyControlBundleState(ctx context.Context, entry *bookEntry, bundle GovernanceExport, now time.Time) (membership.State, *membership.Change, error) {
	bookID := entry.Genesis.Genesis.BookID
	if bundle.BookID != bookID || bundle.Format != "current-control-facts-v1" || len(bundle.Records) == 0 || len(bundle.Records) > MaxStreamsPerBook+1 {
		return membership.State{}, nil, ErrInvalid
	}
	state, err := restoreGovernance(*entry)
	if err != nil {
		return state, nil, err
	}
	if len(bundle.TrustBinding) == 0 || !bytes.Equal(bundle.TrustBinding, entry.Governance.TrustBinding) {
		return state, nil, ErrInitialCheckpointUnsupported
	}
	if len(bundle.History) != 0 {
		return m.applyHistoryBundleState(ctx, entry, state, bundle, now)
	}
	type fact struct {
		wire           []byte
		header         addressbook.Header
		digest         addressbook.Digest
		ownKeyMismatch bool
	}
	facts := make([]fact, 0, len(bundle.Records))
	seen := map[addressbook.Digest]bool{}
	size := 0
	for _, item := range bundle.Records {
		wire, err := base64.RawURLEncoding.Strict().DecodeString(item.WireBase64URL)
		size += len(wire)
		if err != nil || len(wire) == 0 || len(wire) > entry.Governance.Parameters.Records.MaxEnvelopeBytes || size > MaxSnapshotBytes || seen[item.Digest] {
			return state, nil, ErrInvalid
		}
		seen[item.Digest] = true
		var envelope struct{ addressbook.Header }
		if json.Unmarshal(wire, &envelope) != nil || envelope.BookID != addressbook.BookID(bookID) || envelope.Kind != item.Kind {
			return state, nil, ErrInvalid
		}
		ownKeyMismatch := false
		if envelope.Kind == addressbook.NodeKeySet && envelope.LogicalOwner == m.root.NodeID().String() {
			local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
			if err != nil {
				return state, nil, err
			}
			current, ok := local.HeadWire(envelope.StreamID)
			if !ok {
				return state, nil, ErrIntegrity
			}
			ownKeyMismatch = !bytes.Equal(current, wire)
		}
		facts = append(facts, fact{wire, envelope.Header, item.Digest, ownKeyMismatch})
	}
	priority := func(kind addressbook.Kind) int {
		switch kind {
		case addressbook.BookPolicy:
			return 0
		case addressbook.MembershipGrant:
			return 1
		case addressbook.NodeKeySet:
			return 2
		case addressbook.CapabilityGrant:
			return 3
		case addressbook.Revocation:
			return 4
		case addressbook.BookCheckpoint:
			return 5
		}
		return 6
	}
	slices.SortFunc(facts, func(a, b fact) int {
		if p := priority(a.header.Kind) - priority(b.header.Kind); p != 0 {
			return p
		}
		return bytes.Compare(a.wire, b.wire)
	})
	pending := facts
	for round := 0; len(pending) != 0 && round < len(facts); round++ {
		nextPending := make([]fact, 0, len(pending))
		progress := false
		for _, item := range pending {
			if ctx.Err() != nil {
				return state, nil, ctx.Err()
			}
			next, change, err := membership.Apply(ctx, state, item.wire, now)
			if err != nil {
				nextPending = append(nextPending, item)
				continue
			}
			if item.ownKeyMismatch && change.Outcome != addressbook.ForkDetected {
				return state, nil, ErrInvalid
			}
			state = next
			progress = true
			if change.Outcome == addressbook.ForkDetected {
				// Verified equivocation is durable security evidence even if it
				// prevents the rest of a received batch from becoming usable.
				return state, &change, nil
			}
			heads := state.ControlHeads()
			if cp, ok := state.Head(addressbook.BookCheckpoint, bookID, ""); ok {
				heads = append(heads, cp)
			}
			for _, head := range heads {
				if head.StreamID == item.header.StreamID && head.KeyEpoch == item.header.KeyEpoch && head.Sequence == item.header.Sequence && head.Digest != item.digest {
					return state, nil, ErrIntegrity
				}
			}
		}
		if !progress {
			return state, nil, ErrInitialCheckpointIncomplete
		}
		pending = nextPending
	}
	if len(pending) != 0 {
		return state, nil, ErrInitialCheckpointIncomplete
	}
	return state, nil, nil
}
