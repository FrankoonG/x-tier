package addressbook

import (
	"bytes"
	"context"
	"time"
)

func sameOwnerFork(first, second verifiedRecord) bool {
	a, b := first.envelope.Header, second.envelope.Header
	return ownerSnapshotKind(a.Kind) && first.scope.LogicalOwner == first.scope.SignerNodeID &&
		first.scope == second.scope && a.StreamID == b.StreamID && a.RealmEpoch == b.RealmEpoch && a.Sequence == b.Sequence &&
		first.digest != second.digest && bytes.Equal(first.publicKey, second.publicKey)
}

func ownerEvidenceRecord(ctx context.Context, state State, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (verifiedRecord, error) {
	record, err := verify(ctx, wire, authorizer, validator, now, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	h := record.envelope.Header
	if h.RealmID != state.book || !record.ownerSnapshot || record.acceptedSnapshot ||
		!ownerSnapshotKind(h.Kind) || record.scope.LogicalOwner != record.scope.SignerNodeID {
		return verifiedRecord{}, ErrAuthority
	}
	if now.Unix() < 0 || h.IssuedAt > uint64(now.Unix())+uint64(limits.MaxFutureSkew/time.Second) {
		return verifiedRecord{}, ErrLifetime
	}
	if h.RealmEpoch == 1 && h.Sequence == 1 && h.PreviousDigest != "" {
		return verifiedRecord{}, ErrPredecessor
	}
	return record, nil
}

func checkOwnerEvidenceAdvance(state State, incoming verifiedRecord, limits Limits) error {
	h := incoming.envelope.Header
	previous, exists := state.records[h.StreamID]
	if !exists {
		if h.Sequence > incoming.maxAdvance {
			return ErrSequenceJump
		}
		if h.RealmEpoch == 1 && h.Sequence == 1 && h.PreviousDigest != "" {
			return ErrPredecessor
		}
		if len(state.records) >= limits.MaxStreams {
			return ErrLimit
		}
		owners, signers := 0, 0
		for _, record := range state.records {
			if record.head.scope.LogicalOwner == incoming.scope.LogicalOwner {
				owners++
			}
			if record.head.scope.SignerNodeID == incoming.scope.SignerNodeID {
				signers++
			}
		}
		if owners >= limits.MaxStreamsPerOwner || signers >= limits.MaxStreamsPerSigner {
			return ErrLimit
		}
		return nil
	}
	old := previous.head.envelope.Header
	if h.RealmEpoch == old.RealmEpoch && h.Sequence > old.Sequence && h.Sequence-old.Sequence > incoming.maxAdvance || h.RealmEpoch > old.RealmEpoch && h.Sequence > incoming.maxAdvance {
		return ErrSequenceJump
	}
	return nil
}

// ApplyOwnerEvidence accepts only negative owner facts: one signed tombstone,
// or two contradictory signed records for the exact same owner stream/version.
// The current authorizer must explicitly allow owner snapshots and authorize
// the current owner key at the real time. Only the record lease may be expired;
// key expiry, member revocation, scope, signature and future-issue checks remain.
// No positive head ever becomes usable through this function. Historical fork
// evidence quarantines its stream while preserving any newer accepted head.
func ApplyOwnerEvidence(ctx context.Context, state State, firstWire, secondWire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (State, Result, error) {
	fail := func(err error) (State, Result, error) { return state, Result{}, err }
	if !limits.valid() || state.records == nil || !validDigest(string(state.book)) {
		return fail(ErrSnapshot)
	}
	first, err := ownerEvidenceRecord(ctx, state, firstWire, authorizer, validator, now, limits)
	if err != nil {
		return fail(err)
	}
	h := first.envelope.Header
	previous, exists := state.records[h.StreamID]
	if len(secondWire) == 0 {
		if !first.tombstone {
			return fail(ErrSchema)
		}
		if state.quarantined(first.scope) {
			return fail(ErrQuarantined)
		}
		if exists {
			old := previous.head.envelope.Header
			if h.RealmEpoch < old.RealmEpoch || h.RealmEpoch == old.RealmEpoch && h.Sequence < old.Sequence {
				return fail(ErrStale)
			}
			if h.RealmEpoch == old.RealmEpoch && h.Sequence == old.Sequence {
				if first.digest == previous.head.digest {
					return state, Result{Outcome: Duplicate, StreamID: h.StreamID, Digest: first.digest, Revision: state.revision}, nil
				}
				next := state.clone()
				previous.fork = &first
				next.records[h.StreamID] = previous
				return finishTransition(state, next, first, ForkDetected, IsolateStream, limits)
			}
			if h.RealmEpoch == old.RealmEpoch && h.Sequence == old.Sequence+1 && h.PreviousDigest != previous.head.digest {
				return fail(ErrPredecessor)
			}
		}
		if err := checkOwnerEvidenceAdvance(state, first, limits); err != nil {
			return fail(err)
		}
		next := state.clone()
		next.records[h.StreamID] = entry{head: first}
		return finishTransition(state, next, first, Applied, "", limits)
	}
	second, err := ownerEvidenceRecord(ctx, state, secondWire, authorizer, validator, now, limits)
	if err != nil {
		return fail(err)
	}
	if !sameOwnerFork(first, second) {
		return fail(ErrSchema)
	}
	if previous.hasFork() {
		a, b, _ := state.ForkEvidence(h.StreamID)
		if bytes.Equal(a, firstWire) && bytes.Equal(b, secondWire) || bytes.Equal(a, secondWire) && bytes.Equal(b, firstWire) {
			return state, Result{Outcome: Duplicate, StreamID: h.StreamID, Digest: first.digest, Revision: state.revision}, nil
		}
		return fail(ErrQuarantined)
	}
	if state.quarantined(first.scope) {
		return fail(ErrQuarantined)
	}
	if err := checkOwnerEvidenceAdvance(state, first, limits); err != nil {
		return fail(err)
	}
	if err := checkOwnerEvidenceAdvance(state, second, limits); err != nil {
		return fail(err)
	}
	next := state.clone()
	if !exists {
		if state.revision >= ^uint64(0)-1 {
			return fail(ErrLimit)
		}
		// A newly installed head plus its contradiction account for two
		// accepted facts, as required by the snapshot's minimum revision.
		next.revision++
		next.records[h.StreamID] = entry{head: first, fork: &second}
	} else {
		old := previous.head.envelope.Header
		if h.RealmEpoch == old.RealmEpoch && h.Sequence == old.Sequence && (previous.head.digest == first.digest || previous.head.digest == second.digest) {
			contradiction := first
			if previous.head.digest == first.digest {
				contradiction = second
			}
			previous.fork = &contradiction
		} else {
			// Neither branch of contradictory evidence is chosen over an
			// existing accepted head, even when the pair names a later version.
			// The bounded pair is negative knowledge and quarantines the stream.
			previous.historicalFork = &verifiedForkPair{first: first, second: second}
		}
		next.records[h.StreamID] = previous
	}
	return finishTransition(state, next, first, ForkDetected, IsolateStream, limits)
}
