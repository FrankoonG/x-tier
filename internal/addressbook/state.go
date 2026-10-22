package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// State holds the stream heads of one home realm. It is immutable to
// callers: Apply and Without clone the index before changing it, and every
// accessor returns detached copies.
type State struct {
	realm    realm.RealmID
	revision uint64
	records  map[Digest]verifiedRecord
}

// Outcome says what Apply did with a valid record.
type Outcome string

const (
	// Applied: the record became the stream head.
	Applied Outcome = "applied"
	// Duplicate: the record is the current head already.
	Duplicate Outcome = "duplicate"
	// Retained: a different record at the same position stays head because
	// its digest is smaller (12 §3.4).
	Retained Outcome = "retained"
)

// Result describes one Apply. Fork reports that the writer produced two
// different records at one stream position, or a direct successor whose
// predecessor is not the head this node holds. Forks are reported, never
// quarantined (12 §3.4): the smaller digest wins at a contested position.
type Result struct {
	Outcome  Outcome
	Fork     bool
	StreamID Digest
	Digest   Digest
	Revision uint64
}

// RecordView is one stored head. Stale reports an expired lease at the time
// asked; expired heads are kept as watermarks.
type RecordView struct {
	Header    Header
	Digest    Digest
	Payload   json.RawMessage
	Tombstone bool
	Stale     bool
}

func NewState(home realm.RealmID) (State, error) {
	if !ValidRealmID(home) {
		return State{}, ErrSchema
	}
	return State{realm: home, records: make(map[Digest]verifiedRecord)}, nil
}
func (s State) RealmID() realm.RealmID { return s.realm }
func (s State) Revision() uint64       { return s.revision }
func (s State) Len() int               { return len(s.records) }

// HeadWire returns a detached copy of the stored signed head. It grants no
// visibility: export callers must apply their own view policy.
func (s State) HeadWire(stream Digest) ([]byte, bool) {
	record, ok := s.records[stream]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), record.wire...), true
}

func view(record verifiedRecord, now time.Time) RecordView {
	h := record.envelope.Header
	return RecordView{Header: h, Digest: record.digest, Payload: append(json.RawMessage(nil), record.envelope.Payload...),
		Tombstone: record.tombstone, Stale: now.Unix() < 0 || uint64(now.Unix()) >= h.ValidUntil}
}

// Lookup describes stored facts and freshness only; it does not assert
// membership, reachability or permission to use a record.
func (s State) Lookup(stream Digest, now time.Time) (RecordView, bool) {
	record, ok := s.records[stream]
	if !ok {
		return RecordView{}, false
	}
	return view(record, now), true
}

// Records returns every stored head ordered by stream ID.
func (s State) Records(now time.Time) []RecordView {
	ids := make([]Digest, 0, len(s.records))
	for id := range s.records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]RecordView, 0, len(ids))
	for _, id := range ids {
		out = append(out, view(s.records[id], now))
	}
	return out
}

// Without returns the state minus the named streams (absent ones are
// ignored). It is how a directory drops the streams of a removed member
// (12 §3.3) or of a realm that left the view.
func (s State) Without(streams ...Digest) (State, error) {
	if s.records == nil {
		return s, ErrSnapshot
	}
	next := s.clone()
	changed := false
	for _, stream := range streams {
		if _, ok := next.records[stream]; ok {
			delete(next.records, stream)
			changed = true
		}
	}
	if !changed {
		return s, nil
	}
	if s.revision == ^uint64(0) {
		return s, ErrLimit
	}
	next.revision++
	return next, nil
}

func (s State) clone() State {
	copy := State{realm: s.realm, revision: s.revision, records: make(map[Digest]verifiedRecord, len(s.records))}
	for id, record := range s.records {
		copy.records[id] = record
	}
	return copy
}

func position(h Header) (realm.Epoch, uint64) { return h.RealmEpoch, h.Sequence }

func currentlyValid(h Header, now time.Time, limits Limits) bool {
	unix := now.Unix()
	return unix > 0 && h.ValidUntil > uint64(unix) && h.IssuedAt <= uint64(unix)+uint64(limits.MaxFutureSkew/time.Second)
}

// Apply verifies one record and advances its stream. It never changes the
// input, never persists and never reports membership.
//
// A stream head moves only forward in (epoch, sequence). Sync carries heads,
// not histories, so a newer head may skip versions up to the authorizer's
// bound. At an equal position the smaller digest is kept and the conflict is
// reported (12 §3.4). Tombstones are ordinary heads: the writer may publish
// again at a newer position.
func Apply(ctx context.Context, state State, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (State, Result, error) {
	fail := func(err error) (State, Result, error) { return state, Result{}, err }
	if !limits.valid() || state.records == nil || !ValidRealmID(state.realm) {
		return fail(ErrSnapshot)
	}
	incoming, err := verify(ctx, wire, authorizer, validator, now, limits)
	if err != nil {
		return fail(err)
	}
	h := incoming.envelope.Header
	if h.RealmID != state.realm {
		return fail(ErrAuthority)
	}
	result := Result{StreamID: h.StreamID, Digest: incoming.digest, Revision: state.revision}
	previous, exists := state.records[h.StreamID]
	if exists {
		old := previous.envelope.Header
		newEpoch, newSeq := position(h)
		oldEpoch, oldSeq := position(old)
		switch {
		case newEpoch < oldEpoch || newEpoch == oldEpoch && newSeq < oldSeq:
			return fail(ErrStale)
		case newEpoch == oldEpoch && newSeq == oldSeq:
			if incoming.digest == previous.digest {
				result.Outcome = Duplicate
				return state, result, nil
			}
			if h.IssuedAt > uint64(now.Unix())+uint64(limits.MaxFutureSkew/time.Second) {
				return fail(ErrLifetime)
			}
			result.Fork = true
			if incoming.digest > previous.digest {
				result.Outcome = Retained
				return state, result, nil
			}
			return finishTransition(state, incoming, result, limits)
		}
		if !currentlyValid(h, now, limits) {
			return fail(ErrLifetime)
		}
		if newEpoch == oldEpoch && newSeq-oldSeq > incoming.maxAdvance || newEpoch > oldEpoch && newSeq > incoming.maxAdvance {
			return fail(ErrSequenceJump)
		}
		if newEpoch == oldEpoch && newSeq == oldSeq+1 && h.PreviousDigest != previous.digest {
			result.Fork = true
		}
		return finishTransition(state, incoming, result, limits)
	}
	if !currentlyValid(h, now, limits) {
		return fail(ErrLifetime)
	}
	if h.Sequence > incoming.maxAdvance {
		return fail(ErrSequenceJump)
	}
	if len(state.records) >= limits.MaxStreams {
		return fail(ErrLimit)
	}
	owners, signers := 0, 0
	for _, record := range state.records {
		if record.scope.LogicalOwner == incoming.scope.LogicalOwner {
			owners++
		}
		if record.scope.SignerNodeID == incoming.scope.SignerNodeID {
			signers++
		}
	}
	if owners >= limits.MaxStreamsPerOwner || signers >= limits.MaxStreamsPerSigner {
		return fail(ErrLimit)
	}
	return finishTransition(state, incoming, result, limits)
}

func finishTransition(old State, record verifiedRecord, result Result, limits Limits) (State, Result, error) {
	if old.revision == ^uint64(0) {
		return old, Result{}, ErrLimit
	}
	next := old.clone()
	next.records[record.envelope.StreamID] = record
	next.revision++
	if snapshotBound(next) > limits.MaxSnapshotBytes {
		return old, Result{}, ErrLimit
	}
	result.Outcome = Applied
	result.Revision = next.revision
	return next, result, nil
}

// snapshotBound is an upper bound of the encoded snapshot size, so Apply can
// enforce the snapshot limit without encoding the whole state per record.
func snapshotBound(state State) int {
	const documentOverhead, recordOverhead = 256, 192
	size := documentOverhead
	for _, record := range state.records {
		size += len(record.wire) + recordOverhead
	}
	return size
}

// Fence binds a snapshot to its revision and digest. The directory keeps no
// rollback fence (12 §6.1): it is a cache peers can rebuild, so the fence
// only proves the data was not altered or truncated.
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
type stateDocument struct {
	Version  uint32                   `json:"version"`
	RealmID  realm.RealmID            `json:"realm_id"`
	Revision uint64                   `json:"revision"`
	Records  map[Digest]storedWitness `json:"records"`
}

func witness(record verifiedRecord) storedWitness {
	return storedWitness{Envelope: record.wire, PublicKey: base64.RawURLEncoding.EncodeToString(record.publicKey)}
}
func snapshotDigest(data []byte) Digest {
	h := sha256.New()
	_, _ = h.Write([]byte("xtier/realm-directory/snapshot/v2\x00"))
	_, _ = h.Write(data)
	return Digest(hex.EncodeToString(h.Sum(nil)))
}

func EncodeSnapshot(state State, limits Limits) (Snapshot, error) {
	if !limits.valid() || state.records == nil || !ValidRealmID(state.realm) || len(state.records) > limits.MaxStreams {
		return Snapshot{}, ErrSnapshot
	}
	document := stateDocument{Version: Version, RealmID: state.realm, Revision: state.revision, Records: make(map[Digest]storedWitness, len(state.records))}
	for id, record := range state.records {
		document.Records[id] = witness(record)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return Snapshot{}, ErrSnapshot
	}
	data, err := canonicalJSON(raw, limits.MaxSnapshotBytes, false)
	if err != nil {
		return Snapshot{}, ErrLimit
	}
	return Snapshot{Data: data, Fence: Fence{RealmID: state.realm, Revision: state.revision, Digest: snapshotDigest(data)}}, nil
}

// RestoreSnapshot checks the fence, the framing and every signature with the
// stored key, which must fingerprint the record's signer. It does not
// re-check MACs: those were verified at ingest, and the snapshot is local
// state under its fence. Every later Apply calls the authorizer again.
func RestoreSnapshot(snapshot Snapshot, limits Limits) (State, error) {
	if !limits.valid() || !ValidRealmID(snapshot.Fence.RealmID) || !validDigest(string(snapshot.Fence.Digest)) ||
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
	state := State{realm: document.RealmID, revision: document.Revision, records: make(map[Digest]verifiedRecord, len(document.Records))}
	owners, signers := map[string]int{}, map[string]int{}
	for id, saved := range document.Records {
		head, err := restoreWitness(saved, limits)
		if err != nil || head.envelope.StreamID != id || head.scope.RealmID != state.realm {
			return State{}, ErrSnapshot
		}
		owners[head.scope.LogicalOwner]++
		signers[head.scope.SignerNodeID]++
		if owners[head.scope.LogicalOwner] > limits.MaxStreamsPerOwner || signers[head.scope.SignerNodeID] > limits.MaxStreamsPerSigner {
			return State{}, ErrLimit
		}
		state.records[id] = head
	}
	canonical, err := EncodeSnapshot(state, limits)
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
	if !identity.NodeID(e.SignerNodeID).MatchesPublicKey(key) {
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
	return verifiedRecord{envelope: e, scope: scope, tombstone: tombstone, digest: digest, wire: append([]byte(nil), saved.Envelope...),
		publicKey: append(ed25519.PublicKey(nil), key...)}, nil
}
