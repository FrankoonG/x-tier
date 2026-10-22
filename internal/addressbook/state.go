package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// State is immutable to callers. Apply clones the index before changing a
// record; all payload/evidence accessors return detached copies.
type State struct {
	book     realm.RealmID
	revision uint64
	records  map[Digest]entry
}
type entry struct {
	head           verifiedRecord
	fork           *verifiedRecord
	historicalFork *verifiedForkPair
}

type verifiedForkPair struct{ first, second verifiedRecord }

func (e entry) hasFork() bool { return e.fork != nil || e.historicalFork != nil }

type Outcome string

const (
	Applied      Outcome = "applied"
	Duplicate    Outcome = "duplicate"
	ForkDetected Outcome = "fork_detected"
)

type Isolation string

const (
	IsolateStream Isolation = "stream"
	IsolateOwner  Isolation = "owner"
	IsolateBook   Isolation = "book"
)

type Result struct {
	Outcome   Outcome
	StreamID  Digest
	Digest    Digest
	Revision  uint64
	Isolation Isolation
}
type RecordView struct {
	Header                              Header
	Digest                              Digest
	Payload                             json.RawMessage
	Tombstone, Stale, Quarantined, Fork bool
}

func NewState(book realm.RealmID) (State, error) {
	if !validDigest(string(book)) {
		return State{}, ErrSchema
	}
	return State{book: book, records: make(map[Digest]entry)}, nil
}
func (s State) RealmID() realm.RealmID { return s.book }
func (s State) Revision() uint64       { return s.revision }
func (s State) Len() int               { return len(s.records) }

// HeadWire returns a detached copy of the stored signed head. It grants no
// visibility or admission: export callers must enforce their own evaluator
// and visibility policy before exposing this fact outside the local store.
func (s State) HeadWire(stream Digest) ([]byte, bool) {
	record, ok := s.records[stream]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), record.head.wire...), true
}

// Lookup describes stored facts and freshness only; it does not assert
// membership, reachability, authorization_ready or permission to use a record.
func (s State) Lookup(stream Digest, now time.Time) (RecordView, bool) {
	record, ok := s.records[stream]
	if !ok {
		return RecordView{}, false
	}
	h := record.head.envelope.Header
	return RecordView{Header: h, Digest: record.head.digest, Payload: append(json.RawMessage(nil), record.head.envelope.Payload...),
		Tombstone: record.head.tombstone, Stale: now.Unix() < 0 || uint64(now.Unix()) >= h.ValidUntil,
		Quarantined: s.quarantined(record.head.scope), Fork: record.hasFork()}, true
}

// ForkEvidence returns the first pair of contradictory valid signed envelopes.
// Recovery and the complete application/session dependency closure belong to
// the future governance integration. No "clear fork" shortcut is provided.
func (s State) ForkEvidence(stream Digest) (first, second []byte, ok bool) {
	record, ok := s.records[stream]
	if !ok || !record.hasFork() {
		return nil, nil, false
	}
	if record.historicalFork != nil {
		return bytes.Clone(record.historicalFork.first.wire), bytes.Clone(record.historicalFork.second.wire), true
	}
	return append([]byte(nil), record.head.wire...), append([]byte(nil), record.fork.wire...), true
}
func isolationFor(kind Kind) Isolation {
	switch kind {
	case BookPolicy, BookCheckpoint:
		return IsolateBook
	case NodeKeySet:
		return IsolateOwner
	default:
		return IsolateStream
	}
}
func (s State) quarantined(scope SigningScope) bool {
	stream, _ := StreamID(scope.RealmID, scope.Kind, scope.LogicalOwner, scope.ResourceID)
	for id, record := range s.records {
		if !record.hasFork() {
			continue
		}
		switch isolationFor(record.head.scope.Kind) {
		case IsolateBook:
			return true
		case IsolateOwner:
			owner := record.head.scope.LogicalOwner
			if scope.LogicalOwner == owner || scope.SignerNodeID == owner {
				return true
			}
		default:
			if id == stream {
				return true
			}
		}
	}
	return false
}
func (s State) clone() State {
	copy := State{book: s.book, revision: s.revision, records: make(map[Digest]entry, len(s.records))}
	for id, record := range s.records {
		copy.records[id] = record
	}
	return copy
}

// Apply never changes the input, never persists, and never reports membership.
// Authorizer must be backed by a consistent, already verified governance view.
// Ingest invokes this inside the caller's transaction.
func Apply(ctx context.Context, state State, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (State, Result, error) {
	fail := func(err error) (State, Result, error) { return state, Result{}, err }
	if !limits.valid() || state.records == nil || !validDigest(string(state.book)) {
		return fail(ErrSnapshot)
	}
	incoming, err := verify(ctx, wire, authorizer, validator, now, limits)
	if err != nil {
		return fail(err)
	}
	h := incoming.envelope.Header
	if h.RealmID != state.book {
		return fail(ErrAuthority)
	}
	if state.quarantined(incoming.scope) {
		return fail(ErrQuarantined)
	}
	previous, exists := state.records[h.StreamID]
	if exists {
		old := previous.head.envelope.Header
		if h.RealmEpoch < old.RealmEpoch || h.RealmEpoch == old.RealmEpoch && h.Sequence < old.Sequence {
			return fail(ErrStale)
		}
		if h.RealmEpoch == old.RealmEpoch && h.Sequence == old.Sequence {
			if incoming.digest == previous.head.digest {
				return state, Result{Outcome: Duplicate, StreamID: h.StreamID, Digest: incoming.digest, Revision: state.revision}, nil
			}
			// A currently authorized key's contradictory historical record is
			// evidence even after the record lease expired; it cannot become a
			// fresh head. Both signatures and payload schemas were checked.
			next := state.clone()
			previous.fork = &incoming
			next.records[h.StreamID] = previous
			return finishTransition(state, next, incoming, ForkDetected, isolationFor(h.Kind), limits)
		}
	}
	unix := now.Unix()
	if unix < 0 || h.ValidUntil <= uint64(unix) || h.IssuedAt > uint64(unix)+uint64(limits.MaxFutureSkew/time.Second) {
		return fail(ErrLifetime)
	}
	if !exists {
		if !incoming.acceptedSnapshot && h.Sequence > incoming.maxAdvance {
			return fail(ErrSequenceJump)
		}
		if !incoming.acceptedSnapshot && !incoming.ownerSnapshot && (h.Sequence != 1 || h.PreviousDigest != "") {
			return fail(ErrPredecessor)
		}
		if !incoming.acceptedSnapshot && incoming.ownerSnapshot && h.RealmEpoch == 1 && h.Sequence == 1 && h.PreviousDigest != "" {
			return fail(ErrPredecessor)
		}
		if len(state.records) >= limits.MaxStreams {
			return fail(ErrLimit)
		}
		ownerCount, signerCount := 0, 0
		for _, record := range state.records {
			if record.head.scope.LogicalOwner == incoming.scope.LogicalOwner {
				ownerCount++
			}
			if record.head.scope.SignerNodeID == incoming.scope.SignerNodeID {
				signerCount++
			}
		}
		if ownerCount >= limits.MaxStreamsPerOwner || signerCount >= limits.MaxStreamsPerSigner {
			return fail(ErrLimit)
		}
	} else {
		old := previous.head.envelope.Header
		if !incoming.acceptedSnapshot && incoming.ownerSnapshot && h.RealmEpoch != old.RealmEpoch && h.Sequence > incoming.maxAdvance {
			return fail(ErrSequenceJump)
		}
		if previous.head.tombstone && !incoming.tombstone {
			return fail(ErrTombstoned)
		}
		if !incoming.acceptedSnapshot && h.RealmEpoch == old.RealmEpoch {
			if h.Sequence-old.Sequence > incoming.maxAdvance {
				return fail(ErrSequenceJump)
			}
			if !incoming.ownerSnapshot && h.Sequence-old.Sequence != 1 {
				return fail(ErrPredecessor)
			}
		} else if !incoming.acceptedSnapshot && h.Sequence != 1 && !incoming.ownerSnapshot {
			return fail(ErrPredecessor)
		}
		if !incoming.acceptedSnapshot && h.PreviousDigest != previous.head.digest && (!incoming.ownerSnapshot || h.RealmEpoch == old.RealmEpoch && h.Sequence == old.Sequence+1) {
			return fail(ErrPredecessor)
		}
	}
	next := state.clone()
	next.records[h.StreamID] = entry{head: incoming}
	return finishTransition(state, next, incoming, Applied, "", limits)
}
func finishTransition(old, next State, record verifiedRecord, outcome Outcome, isolation Isolation, limits Limits) (State, Result, error) {
	if old.revision == ^uint64(0) {
		return old, Result{}, ErrLimit
	}
	next.revision++
	if _, err := EncodeSnapshot(next, limits); err != nil {
		return old, Result{}, err
	}
	return next, Result{Outcome: outcome, StreamID: record.envelope.StreamID, Digest: record.digest, Revision: next.revision, Isolation: isolation}, nil
}

// Fence must be held in the caller's protected monotonic storage domain.
// Keeping it beside an attacker-replaceable snapshot alone is not rollback
// protection. A previously initialized missing object must not become Genesis.
type Fence struct {
	RealmID  realm.RealmID `json:"realm_id"`
	Revision uint64        `json:"revision"`
	Digest   Digest        `json:"digest"`
}
type Snapshot struct {
	Data  []byte
	Fence Fence
}
type storedWitness struct {
	Envelope  json.RawMessage `json:"envelope"`
	PublicKey string          `json:"public_key"`
}
type storedEntry struct {
	Head           storedWitness   `json:"head"`
	Fork           *storedWitness  `json:"fork,omitempty"`
	HistoricalFork *storedForkPair `json:"historical_fork,omitempty"`
}
type storedForkPair struct {
	First  storedWitness `json:"first"`
	Second storedWitness `json:"second"`
}
type stateDocument struct {
	Version  uint32                 `json:"version"`
	RealmID  realm.RealmID          `json:"realm_id"`
	Revision uint64                 `json:"revision"`
	Records  map[Digest]storedEntry `json:"records"`
}

func witness(record verifiedRecord) storedWitness {
	return storedWitness{Envelope: record.wire, PublicKey: base64.RawURLEncoding.EncodeToString(record.publicKey)}
}
func snapshotDigest(data []byte) Digest {
	h := sha256.New()
	_, _ = h.Write([]byte("xtier/addressbook/snapshot/v1\x00"))
	_, _ = h.Write(data)
	return Digest(hex.EncodeToString(h.Sum(nil)))
}
func EncodeSnapshot(state State, limits Limits) (Snapshot, error) {
	return encodeSnapshot(state, limits, true)
}

func encodeSnapshot(state State, limits Limits, reserveEvidence bool) (Snapshot, error) {
	if !limits.valid() || state.records == nil || !validDigest(string(state.book)) || len(state.records) > limits.MaxStreams {
		return Snapshot{}, ErrSnapshot
	}
	document := stateDocument{Version: Version, RealmID: state.book, Revision: state.revision, Records: make(map[Digest]storedEntry, len(state.records))}
	for id, record := range state.records {
		entry := storedEntry{Head: witness(record.head)}
		if record.fork != nil {
			value := witness(*record.fork)
			entry.Fork = &value
		}
		if record.historicalFork != nil {
			if record.fork != nil {
				return Snapshot{}, ErrSnapshot
			}
			entry.HistoricalFork = &storedForkPair{First: witness(record.historicalFork.first), Second: witness(record.historicalFork.second)}
		}
		document.Records[id] = entry
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return Snapshot{}, ErrSnapshot
	}
	data, err := canonicalJSON(raw, limits.MaxSnapshotBytes, false)
	if err != nil {
		return Snapshot{}, ErrLimit
	}
	// Reserve space for a contradictory signed envelope before accepting each
	// head. A full store must still persist quarantine evidence instead of
	// detecting a fork and silently continuing with an untainted old head.
	reserved := 0
	for _, record := range state.records {
		if !record.hasFork() {
			reserved += limits.MaxEnvelopeBytes + 256
			if ownerSnapshotKind(record.head.scope.Kind) {
				// An older contradictory pair must fit without replacing a newer
				// accepted head. Its two signatures are independently retained.
				reserved += limits.MaxEnvelopeBytes + 256
			}
		}
	}
	if reserveEvidence && len(data)+reserved > limits.MaxSnapshotBytes {
		return Snapshot{}, ErrLimit
	}
	return Snapshot{Data: data, Fence: Fence{RealmID: state.book, Revision: state.revision, Digest: snapshotDigest(data)}}, nil
}

// RestoreSnapshot validates framing/signatures and an exact trusted fence.
// Historical signing keys are kept for evidence verification, not admitted as
// current authorities. Every subsequent Apply calls Authorizer again.
func RestoreSnapshot(snapshot Snapshot, limits Limits) (State, error) {
	if !limits.valid() || !validDigest(string(snapshot.Fence.RealmID)) || !validDigest(string(snapshot.Fence.Digest)) ||
		snapshotDigest(snapshot.Data) != snapshot.Fence.Digest {
		return State{}, ErrRollback
	}
	if _, err := canonicalJSON(snapshot.Data, limits.MaxSnapshotBytes, true); err != nil {
		return State{}, ErrSnapshot
	}
	var document stateDocument
	if strictDecode(snapshot.Data, &document) != nil || document.Version != Version || document.RealmID != snapshot.Fence.RealmID ||
		document.Revision != snapshot.Fence.Revision || document.Records == nil || len(document.Records) > limits.MaxStreams ||
		document.Revision < uint64(len(document.Records)) {
		return State{}, ErrSnapshot
	}
	state := State{book: document.RealmID, revision: document.Revision, records: make(map[Digest]entry, len(document.Records))}
	owners, signers := map[string]int{}, map[string]int{}
	minimumRevision := uint64(len(document.Records))
	for id, saved := range document.Records {
		head, err := restoreWitness(saved.Head, limits)
		if err != nil || head.envelope.StreamID != id || head.scope.RealmID != state.book {
			return State{}, ErrSnapshot
		}
		value := entry{head: head}
		if saved.Fork != nil {
			minimumRevision++
			fork, err := restoreWitness(*saved.Fork, limits)
			if err != nil || fork.envelope.StreamID != id || fork.scope.RealmID != state.book ||
				fork.envelope.RealmEpoch != head.envelope.RealmEpoch || fork.envelope.Sequence != head.envelope.Sequence ||
				fork.digest == head.digest {
				return State{}, ErrSnapshot
			}
			value.fork = &fork
		}
		if saved.HistoricalFork != nil {
			if saved.Fork != nil || !ownerSnapshotKind(head.scope.Kind) {
				return State{}, ErrSnapshot
			}
			first, err := restoreWitness(saved.HistoricalFork.First, limits)
			if err != nil {
				return State{}, ErrSnapshot
			}
			second, err := restoreWitness(saved.HistoricalFork.Second, limits)
			if err != nil || !sameOwnerFork(first, second) || first.envelope.StreamID != id || first.scope.RealmID != state.book || first.scope.LogicalOwner != head.scope.LogicalOwner {
				return State{}, ErrSnapshot
			}
			value.historicalFork = &verifiedForkPair{first: first, second: second}
			minimumRevision++
		}
		owners[head.scope.LogicalOwner]++
		signers[head.scope.SignerNodeID]++
		if owners[head.scope.LogicalOwner] > limits.MaxStreamsPerOwner || signers[head.scope.SignerNodeID] > limits.MaxStreamsPerSigner {
			return State{}, ErrLimit
		}
		state.records[id] = value
	}
	if state.revision < minimumRevision {
		return State{}, ErrSnapshot
	}
	// A legacy v1 snapshot may predate the larger reservation required for a
	// detached two-witness owner fork. Its signed facts remain readable; every
	// new mutation enforces the current evidence reserve before publication.
	canonical, err := encodeSnapshot(state, limits, false)
	if err != nil {
		return State{}, err
	}
	if !bytes.Equal(canonical.Data, snapshot.Data) {
		return State{}, ErrSnapshot
	}
	return state, nil
}
func restoreWitness(saved storedWitness, limits Limits) (verifiedRecord, error) {
	e, scope, tombstone, err := decodeEnvelope(saved.Envelope, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	key, err := base64.RawURLEncoding.DecodeString(saved.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != saved.PublicKey {
		return verifiedRecord{}, ErrSignature
	}
	if e.Kind == NodeKeySet && !identity.NodeID(e.SignerNodeID).MatchesPublicKey(key) {
		return verifiedRecord{}, ErrAuthority
	}
	digest, err := verifySignature(e, key, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	id, err := StreamID(scope.RealmID, scope.Kind, scope.LogicalOwner, scope.ResourceID)
	if err != nil || id != e.StreamID {
		return verifiedRecord{}, ErrSchema
	}
	return verifiedRecord{envelope: e, scope: scope, tombstone: tombstone, digest: digest, wire: append([]byte(nil), saved.Envelope...), publicKey: append(ed25519.PublicKey(nil), key...)}, nil
}
