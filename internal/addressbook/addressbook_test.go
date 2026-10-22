package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

type fixture struct {
	book   realm.RealmID
	owner  string
	key    ed25519.PrivateKey
	epoch  realm.Epoch
	now    time.Time
	limits Limits
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
	id, err := identity.NewNodeID(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	book := sha256.Sum256([]byte("synthetic-governance-genesis-v1"))
	return &fixture{book: realm.RealmID(hex.EncodeToString(book[:])), owner: id.String(), key: key, epoch: 1,
		now: time.Unix(1_900_000_000, 0).UTC(), limits: DefaultLimits()}
}
func (f *fixture) header(t *testing.T, kind Kind, resource string, sequence uint64, previous Digest) Header {
	t.Helper()
	owner := f.owner
	if kind == BookPolicy || kind == BookCheckpoint {
		owner = string(f.book)
	}
	stream, err := StreamID(f.book, kind, owner, resource)
	if err != nil {
		t.Fatal(err)
	}
	return Header{Version: Version, Suite: Suite, Purpose: Purpose, RealmID: f.book, Kind: kind, LogicalOwner: owner,
		SignerNodeID: f.owner, SignerKeyID: "test-record-key", RealmEpoch: f.epoch, StreamID: stream,
		Sequence: sequence, PreviousDigest: previous, IssuedAt: uint64(f.now.Unix() - 1), ValidUntil: uint64(f.now.Unix() + 300)}
}
func mustPayload(t *testing.T, raw string) json.RawMessage {
	t.Helper()
	payload, err := CanonicalPayload([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
func (f *fixture) sign(t *testing.T, header Header, payload string) SignedRecord {
	t.Helper()
	signed, err := Sign(header, mustPayload(t, payload), testSigner(t, f.key), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
func testSigner(t *testing.T, key ed25519.PrivateKey) RecordSigner {
	t.Helper()
	signer, err := NewOperationalSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
func (f *fixture) auth() Authorizer {
	return AuthorizerFunc(func(_ context.Context, request AuthorizationRequest) (AuthorizedKey, error) {
		if request.Scope.RealmID != f.book || request.Scope.SignerNodeID != f.owner || request.Scope.RealmEpoch != f.epoch ||
			request.Scope.SignerKeyID != "test-record-key" {
			return AuthorizedKey{}, ErrAuthority
		}
		return AuthorizedKey{Scope: request.Scope, PublicKey: f.key.Public().(ed25519.PublicKey),
			NotBefore: uint64(f.now.Unix() - 3600), ExpiresAt: uint64(f.now.Unix() + 7200), MaxSequenceAdvance: 1024, AllowTombstone: true}, nil
	})
}
func fixtureSchema() PayloadValidator {
	return PayloadValidatorFunc(func(_ context.Context, _ SigningScope, payload json.RawMessage, tombstone bool) error {
		var fields map[string]json.RawMessage
		if json.Unmarshal(payload, &fields) != nil {
			return errors.New("synthetic input")
		}
		for key := range fields {
			switch key {
			case "name", "resource_id", "tombstone":
			default:
				return errors.New("synthetic input field")
			}
		}
		if tombstone {
			return nil
		}
		var name string
		if json.Unmarshal(fields["name"], &name) != nil || name == "" {
			return errors.New("synthetic input value")
		}
		return nil
	})
}
func mustState(t *testing.T, book realm.RealmID) State {
	t.Helper()
	state, err := NewState(book)
	if err != nil {
		t.Fatal(err)
	}
	return state
}
func (f *fixture) apply(t *testing.T, state State, signed SignedRecord) (State, Result) {
	t.Helper()
	next, result, err := Apply(context.Background(), state, signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	return next, result
}

func TestCanonicalJSONRejectsAmbiguityAndPreservesUint64(t *testing.T) {
	payload, err := CanonicalPayload([]byte("{ \"z\":18446744073709551615, \"a\":[true,null,\"你好\"] }"))
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != `{"a":[true,null,"你好"],"z":18446744073709551615}` {
		t.Fatalf("unexpected canonical payload %s", payload)
	}
	for _, raw := range []string{
		`{"a":1,"a":2}`, `{"outer":{"a":1,"a":2}}`, `{"a":1.0}`, `{"a":1e0}`, `{"a":-0}`,
		`{"a":18446744073709551616}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"\ud800\u0041"}`,
		`{"a":"x"} {"b":1}`, `[]`, `{"é":1}`,
	} {
		if _, err := CanonicalPayload([]byte(raw)); err == nil {
			t.Errorf("invalid canonical candidate accepted: %s", raw)
		}
	}
	if _, err := CanonicalPayload([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	escaped, err := CanonicalPayload([]byte(`{"a":"\ud83d\ude00"}`))
	if err != nil || string(escaped) != `{"a":"😀"}` {
		t.Fatal("valid Unicode surrogate pair was not preserved")
	}
	deep := strings.Repeat(`{"a":`, 30) + `{}` + strings.Repeat("}", 30)
	if _, err := CanonicalPayload([]byte(deep)); err == nil {
		t.Fatal("unbounded nesting accepted")
	}
}

func TestSignedEnvelopeIsCanonicalAndDetached(t *testing.T) {
	f := newFixture(t)
	header := f.header(t, NodeProfile, "", 1, "")
	first := f.sign(t, header, `{"name":"node-a"}`)
	second := f.sign(t, header, `{"name":"node-a"}`)
	if !bytes.Equal(first.Bytes(), second.Bytes()) || first.Digest() != second.Digest() {
		t.Fatal("standard Ed25519 signing was not deterministic")
	}
	view := first.Bytes()
	view[0] ^= 1
	if bytes.Equal(view, first.Bytes()) {
		t.Fatal("signed record exposed mutable storage")
	}
	next, _ := f.apply(t, mustState(t, f.book), first)
	record, ok := next.Lookup(header.StreamID, f.now)
	if !ok || record.Digest != first.Digest() {
		t.Fatal("verified record not stored")
	}
	record.Payload[0] ^= 1
	again, _ := next.Lookup(header.StreamID, f.now)
	if !bytes.Equal(again.Payload, mustPayload(t, `{"name":"node-a"}`)) {
		t.Fatal("lookup exposed mutable payload")
	}
}

func TestEnvelopeV1GoldenVector(t *testing.T) {
	f := newFixture(t)
	record := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"node-a"}`)
	wireHash := sha256.Sum256(record.Bytes())
	if record.Digest() != "613da5d8237c275324831a570cd0c0ebc86a956bff8d568b8c43f10f954fd149" ||
		hex.EncodeToString(wireHash[:]) != "2504e2abb32eb284b9919daa184103b3ef8da10bc5e44f6817826a8aba314899" ||
		record.Header().StreamID != "8938d61800ddc5e6d6914a03e5c345a99eb71bf776c7935ff1131edd269e021a" {
		t.Fatal("v1 canonical wire, signature purpose frame, or stream commitment changed")
	}
}

func TestHeadWireIsDetachedAndDoesNotInventMissingRecords(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	record := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"node-a"}`)
	if data, found := state.HeadWire(record.Header().StreamID); found || data != nil {
		t.Fatal("missing head was invented")
	}
	state, _ = f.apply(t, state, record)
	data, found := state.HeadWire(record.Header().StreamID)
	if !found || !bytes.Equal(data, record.Bytes()) {
		t.Fatal("stored signed envelope was not returned exactly")
	}
	data[0] ^= 1
	again, _ := state.HeadWire(record.Header().StreamID)
	if !bytes.Equal(again, record.Bytes()) {
		t.Fatal("exporter mutated a stored signed head")
	}
}

func rewriteWire(t *testing.T, wire []byte, change func(map[string]json.RawMessage)) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		t.Fatal(err)
	}
	change(fields)
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalJSON(raw, 128<<10, false)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func TestEnvelopeRejectsSchemaTamperPurposeAndUnknownKeys(t *testing.T) {
	f := newFixture(t)
	signed := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"node-a"}`)
	variants := [][]byte{
		append([]byte(" "), signed.Bytes()...),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { delete(fields, "previous_digest") }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["previous_digest"] = json.RawMessage(`null`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) {
			fields["unknown"] = json.RawMessage(`"sensitive-field-value"`)
		}),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) {
			fields["canonical_payload"] = json.RawMessage(`{"name":"changed"}`)
		}),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["purpose"] = json.RawMessage(`"identity-proof"`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["suite"] = json.RawMessage(`"unknown-suite"`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) {
			fields["signature"] = json.RawMessage(`"sensitive-signature"`)
		}),
	}
	state := mustState(t, f.book)
	for _, wire := range variants {
		next, _, err := Apply(context.Background(), state, wire, f.auth(), fixtureSchema(), f.now, f.limits)
		if err == nil || next.Revision() != 0 {
			t.Fatal("invalid envelope advanced state")
		}
		if strings.Contains(err.Error(), "sensitive") {
			t.Fatal("validation error reflected untrusted bytes")
		}
	}
	unknown := f.header(t, NodeProfile, "", 1, "")
	unknown.Kind = "future-record"
	if _, err := Sign(unknown, mustPayload(t, `{"name":"a"}`), testSigner(t, f.key), f.limits); err == nil {
		t.Fatal("unknown record kind signed")
	}
}

func TestDeterministicStreamBindingAfterSignature(t *testing.T) {
	f := newFixture(t)
	singleton, _ := StreamID(f.book, NodeProfile, f.owner, "")
	again, _ := StreamID(f.book, NodeProfile, f.owner, "")
	resourceA, _ := StreamID(f.book, RelayOffer, f.owner, "edge-a")
	resourceB, _ := StreamID(f.book, RelayOffer, f.owner, "edge-b")
	if singleton != again || resourceA == resourceB || singleton == resourceA {
		t.Fatal("stream commitments collided")
	}
	if _, err := StreamID(f.book, NodeProfile, f.owner, "arbitrary"); err == nil {
		t.Fatal("singleton accepted arbitrary resource ID")
	}
	h := f.header(t, RelayOffer, "edge-a", 1, "")
	bad := f.sign(t, h, `{"resource_id":"edge-b","name":"offer"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.book), bad.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSchema) {
		t.Fatalf("resource binding error = %v", err)
	}
	h = f.header(t, NodeProfile, "", 1, "")
	h.StreamID = resourceA
	bad = f.sign(t, h, `{"name":"profile"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.book), bad.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSchema) {
		t.Fatal("signed singleton stream override accepted")
	}
}

func TestAuthorityIsMandatoryExactScopedAndCannotSelfAdvanceEpoch(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	h := f.header(t, NodeProfile, "", 1, "")
	signed := f.sign(t, h, `{"name":"a"}`)
	for _, auth := range []Authorizer{nil, AuthorizerFunc(func(context.Context, AuthorizationRequest) (AuthorizedKey, error) { return AuthorizedKey{}, nil })} {
		if _, _, err := Apply(context.Background(), state, signed.Bytes(), auth, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("unestablished authority accepted")
		}
	}
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	selfSigned, err := Sign(h, mustPayload(t, `{"name":"a"}`), testSigner(t, otherKey), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), state, selfSigned.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSignature) {
		t.Fatal("self-signed stranger became an admitted writer")
	}
	h.RealmEpoch = 2
	forgedEpoch := f.sign(t, h, `{"name":"a"}`)
	if _, _, err := Apply(context.Background(), state, forgedEpoch.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("record raised its own accepted epoch")
	}
	wrongScope := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		key, err := f.auth().Authorize(ctx, r)
		key.Scope.ResourceID = "other"
		return key, err
	})
	if _, _, err := Apply(context.Background(), state, signed.Bytes(), wrongScope, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("authorization for another scope accepted")
	}
	if _, _, err := Apply(context.Background(), state, signed.Bytes(), f.auth(), nil, f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("missing payload schema accepted")
	}
}

func TestSequencePredecessorLifetimeAndAuthorizedEpochTransition(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	first := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"one"}`)
	state, _ = f.apply(t, state, first)
	before := state
	state, result := f.apply(t, state, first)
	if result.Outcome != Duplicate || state.Revision() != 1 {
		t.Fatal("duplicate advanced state")
	}
	for _, seq := range []uint64{3, math.MaxUint64} {
		record := f.sign(t, f.header(t, NodeProfile, "", seq, first.Digest()), `{"name":"jump"}`)
		_, _, err := Apply(context.Background(), state, record.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
		if err == nil {
			t.Fatal("sequence jump poisoned watermark")
		}
	}
	expiredHeader := f.header(t, NodeProfile, "", 2, first.Digest())
	expiredHeader.ValidUntil = uint64(f.now.Unix())
	expired := f.sign(t, expiredHeader, `{"name":"expired"}`)
	if _, _, err := Apply(context.Background(), state, expired.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrLifetime) {
		t.Fatal("expired successor accepted")
	}
	second := f.sign(t, f.header(t, NodeProfile, "", 2, first.Digest()), `{"name":"two"}`)
	state, _ = f.apply(t, state, second)
	if before.Revision() != 1 {
		t.Fatal("transition mutated old snapshot")
	}
	if _, _, err := Apply(context.Background(), state, first.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("old version revived")
	}
	f.epoch = 2
	rotated := f.sign(t, f.header(t, NodeProfile, "", 1, second.Digest()), `{"name":"new epoch"}`)
	state, _ = f.apply(t, state, rotated)
	view, _ := state.Lookup(rotated.Header().StreamID, f.now)
	if view.Header.RealmEpoch != 2 || view.Header.Sequence != 1 {
		t.Fatal("authorized epoch transition compared sequence across epochs")
	}
	if _, _, err := Apply(context.Background(), state, second.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("retired epoch retained publishing authority")
	}
}

func TestForkPersistsAndHigherSequenceOrEpochNeverClearsIt(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	a := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"a"}`)
	b := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"b"}`)
	state, _ = f.apply(t, state, a)
	state, result := f.apply(t, state, b)
	if result.Outcome != ForkDetected || result.Isolation != IsolateStream || state.Revision() != 2 {
		t.Fatal("same-version equivocation was not persisted")
	}
	first, second, ok := state.ForkEvidence(a.Header().StreamID)
	if !ok || !bytes.Equal(first, a.Bytes()) || !bytes.Equal(second, b.Bytes()) {
		t.Fatal("fork evidence omitted a signed branch")
	}
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []realm.Epoch{1, 2} {
		f.epoch = epoch
		next := f.sign(t, f.header(t, NodeProfile, "", 2, a.Digest()), `{"name":"hide fork"}`)
		if _, _, err := Apply(context.Background(), reopened, next.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrQuarantined) {
			t.Fatal("ordinary successor cleared quarantine")
		}
	}
	if view, _ := reopened.Lookup(a.Header().StreamID, f.now); !view.Quarantined {
		t.Fatal("restart lost quarantine")
	}
}

func TestForkIsolationBoundariesAndExpiredEvidence(t *testing.T) {
	for _, kind := range []Kind{NodePresence, NodeKeySet, BookCheckpoint} {
		t.Run(string(kind), func(t *testing.T) {
			f := newFixture(t)
			state := mustState(t, f.book)
			a := f.sign(t, f.header(t, kind, "", 1, ""), `{"name":"a"}`)
			b := f.sign(t, f.header(t, kind, "", 1, ""), `{"name":"b"}`)
			state, _ = f.apply(t, state, a)
			f.now = f.now.Add(301 * time.Second)
			state, result := f.apply(t, state, b)
			if result.Outcome != ForkDetected {
				t.Fatal("expired contradictory record lost fork evidence")
			}
			profile := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"independent"}`)
			_, _, err := Apply(context.Background(), state, profile.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
			if kind == NodePresence && err != nil {
				t.Fatal("presence fork contaminated an independent stream")
			}
			if kind != NodePresence && !errors.Is(err, ErrQuarantined) {
				t.Fatal("keyset/book fork did not isolate dependent records")
			}
		})
	}
}

func TestTombstoneAndExpiredHeadRetainWatermark(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	first := f.sign(t, f.header(t, RelayOffer, "edge", 1, ""), `{"resource_id":"edge","name":"offer"}`)
	state, _ = f.apply(t, state, first)
	deleted := f.sign(t, f.header(t, RelayOffer, "edge", 2, first.Digest()), `{"resource_id":"edge","tombstone":true}`)
	state, _ = f.apply(t, state, deleted)
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	state, err = RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if view, _ := state.Lookup(first.Header().StreamID, f.now.Add(time.Hour)); !view.Tombstone || !view.Stale || view.Header.Sequence != 2 {
		t.Fatal("tombstone/watermark was discarded on expiry")
	}
	if _, _, err := Apply(context.Background(), state, first.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("deleted old record resurrected")
	}
	revive := f.sign(t, f.header(t, RelayOffer, "edge", 3, deleted.Digest()), `{"resource_id":"edge","name":"revive"}`)
	if _, _, err := Apply(context.Background(), state, revive.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrTombstoned) {
		t.Fatal("normal higher sequence revived a tombstone")
	}
}

func TestSnapshotTrustedFenceRejectsRollbackCorruptionAndPartialLoss(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.book)
	a := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"a"}`)
	state, _ = f.apply(t, state, a)
	old, _ := EncodeSnapshot(state, f.limits)
	b := f.sign(t, f.header(t, NodeProfile, "", 2, a.Digest()), `{"name":"b"}`)
	state, _ = f.apply(t, state, b)
	current, _ := EncodeSnapshot(state, f.limits)
	for _, bad := range []Snapshot{
		{Data: old.Data, Fence: current.Fence},
		{Data: nil, Fence: current.Fence},
		{Data: append(current.Data, ' '), Fence: current.Fence},
	} {
		if _, err := RestoreSnapshot(bad, f.limits); !errors.Is(err, ErrRollback) {
			t.Fatal("trusted fence accepted rollback/corruption")
		}
	}
	if _, err := RestoreSnapshot(current, f.limits); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentIngestPersistsForkRatherThanLastArrivalWins(t *testing.T) {
	f := newFixture(t)
	store := NewMemoryStore()
	a := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"a"}`)
	b := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"b"}`)
	var wg sync.WaitGroup
	results := make(chan Result, 2)
	failures := make(chan error, 2)
	for _, record := range []SignedRecord{a, b} {
		wg.Add(1)
		go func(record SignedRecord) {
			defer wg.Done()
			result, err := Ingest(context.Background(), store, f.auth(), fixtureSchema(), record.Bytes(), f.now, f.limits)
			results <- result
			failures <- err
		}(record)
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	counts := map[Outcome]int{}
	for result := range results {
		counts[result.Outcome]++
	}
	if counts[Applied] != 1 || counts[ForkDetected] != 1 {
		t.Fatal("concurrent writers lost equivocation")
	}
	snapshot, _ := store.Snapshot(f.book)
	state, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := state.ForkEvidence(a.Header().StreamID); !ok {
		t.Fatal("serialized store lost fork evidence")
	}
}

func snapshotAuthority(base Authorizer, record SignedRecord) Authorizer {
	return AuthorizerFunc(func(ctx context.Context, request AuthorizationRequest) (AuthorizedKey, error) {
		key, err := base.Authorize(ctx, request)
		key.AcceptedSnapshot = &HeadAuthorization{RealmEpoch: record.Header().RealmEpoch, Sequence: record.Header().Sequence, Digest: record.Digest()}
		return key, err
	})
}

func TestVerifiedCheckpointHeadSupportsLateJoinWithoutFullHistory(t *testing.T) {
	f := newFixture(t)
	unknownPredecessor := Digest(strings.Repeat("a", 64))
	current := f.sign(t, f.header(t, NodeProfile, "", 200000, unknownPredecessor), `{"name":"current"}`)
	empty := mustState(t, f.book)
	if _, _, err := Apply(context.Background(), empty, current.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
		t.Fatal("unproved late-join head bypassed sequence limit")
	}
	auth := snapshotAuthority(f.auth(), current)
	state, result, err := Apply(context.Background(), empty, current.Bytes(), auth, fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != Applied {
		t.Fatal("verified checkpoint head did not initialize late join", err)
	}
	view, _ := state.Lookup(current.Header().StreamID, f.now)
	if view.Header.Sequence != 200000 || view.Digest != current.Digest() {
		t.Fatal("latest checkpoint head was not retained")
	}
	first := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"old"}`)
	older, _ := f.apply(t, empty, first)
	advanced, _, err := Apply(context.Background(), older, current.Bytes(), auth, fixtureSchema(), f.now, f.limits)
	if err != nil || advanced.Revision() != 2 {
		t.Fatal("checkpoint-authorized snapshot could not advance a compacted history", err)
	}
	if _, _, err := Apply(context.Background(), advanced, first.Bytes(), snapshotAuthority(f.auth(), first), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("snapshot authority rolled back a known watermark")
	}
	for _, mutate := range []func(*HeadAuthorization){
		func(head *HeadAuthorization) { head.Sequence-- },
		func(head *HeadAuthorization) { head.RealmEpoch++ },
		func(head *HeadAuthorization) { head.Digest = Digest(strings.Repeat("b", 64)) },
	} {
		wrong := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
			key, err := auth.Authorize(ctx, r)
			copy := *key.AcceptedSnapshot
			mutate(&copy)
			key.AcceptedSnapshot = &copy
			return key, err
		})
		if _, _, err := Apply(context.Background(), empty, current.Bytes(), wrong, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("mismatched trusted head proof accepted")
		}
	}
}

func TestSnapshotAuthorizationCannotBypassQuarantineDeletionOrRealmEpoch(t *testing.T) {
	f := newFixture(t)
	empty := mustState(t, f.book)
	a := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"a"}`)
	b := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"b"}`)
	state, _ := f.apply(t, empty, a)
	state, _ = f.apply(t, state, b)
	latest := f.sign(t, f.header(t, NodeProfile, "", 5000, Digest(strings.Repeat("a", 64))), `{"name":"latest"}`)
	if _, _, err := Apply(context.Background(), state, latest.Bytes(), snapshotAuthority(f.auth(), latest), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrQuarantined) {
		t.Fatal("checkpoint shortcut cleared a known fork")
	}
	tomb := f.sign(t, f.header(t, NodePresence, "", 1, ""), `{"tombstone":true}`)
	state, _ = f.apply(t, empty, tomb)
	revive := f.sign(t, f.header(t, NodePresence, "", 6000, Digest(strings.Repeat("a", 64))), `{"name":"revive"}`)
	if _, _, err := Apply(context.Background(), state, revive.Bytes(), snapshotAuthority(f.auth(), revive), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrTombstoned) {
		t.Fatal("snapshot revived a tombstone")
	}
	forged := f.header(t, NodeProfile, "", 5000, Digest(strings.Repeat("a", 64)))
	forged.RealmEpoch = 2
	record := f.sign(t, forged, `{"name":"unaccepted epoch"}`)
	if _, _, err := Apply(context.Background(), empty, record.Bytes(), snapshotAuthority(f.auth(), record), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("snapshot bypassed accepted key epoch")
	}
}

func TestIdentityRootCanSignEnvelopeWithoutRawPrivateKey(t *testing.T) {
	f := newFixture(t)
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{0x53}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewIdentitySigner(root)
	if err != nil {
		t.Fatal(err)
	}
	f.owner = root.NodeID().String()
	header := f.header(t, NodeKeySet, "", 1, "")
	record, err := Sign(header, mustPayload(t, `{"name":"keyset-payload-fixture"}`), signer, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	auth := AuthorizerFunc(func(_ context.Context, request AuthorizationRequest) (AuthorizedKey, error) {
		return AuthorizedKey{Scope: request.Scope, PublicKey: signer.PublicKey(), NotBefore: uint64(f.now.Unix() - 100), ExpiresAt: uint64(f.now.Unix() + 1000), MaxSequenceAdvance: 1}, nil
	})
	state, _, err := Apply(context.Background(), mustState(t, f.book), record.Bytes(), auth, fixtureSchema(), f.now, f.limits)
	if err != nil || state.Len() != 1 {
		t.Fatal("public identity signer failed envelope integration", err)
	}
	decoded, _, _, err := decodeEnvelope(record.Bytes(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	body, err := canonicalUnsigned(decoded, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(decoded.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !root.Public().Verify(identity.SignaturePurposeAddressBookRecord, signingFrame(body), signature) {
		t.Fatal("envelope signature did not use existing identity framing")
	}
	if root.Public().Verify(identity.SignaturePurposeIdentityProof, signingFrame(body), signature) ||
		root.Public().Verify(identity.SignaturePurpose("node-keyset/v1"), signingFrame(body), signature) {
		t.Fatal("outer record signature crossed purpose boundary")
	}
	if _, _, err := Apply(context.Background(), mustState(t, f.book), record.Bytes(), nil, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("identity root signing automatically gained admission")
	}
	keyView := signer.PublicKey()
	keyView[0] ^= 1
	if bytes.Equal(keyView, signer.PublicKey()) {
		t.Fatal("root signer exposed a mutable public-key alias")
	}
}

func TestNodeKeySetEnvelopeRejectsOperationalKeyDespiteGenericGrant(t *testing.T) {
	f := newFixture(t)
	operational := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, 32))
	h := f.header(t, NodeKeySet, "", 1, "")
	record, err := Sign(h, mustPayload(t, `{"name":"keyset"}`), testSigner(t, operational), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	auth := AuthorizerFunc(func(_ context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		return AuthorizedKey{Scope: r.Scope, PublicKey: operational.Public().(ed25519.PublicKey), NotBefore: uint64(f.now.Unix() - 1), ExpiresAt: uint64(f.now.Unix() + 1000), MaxSequenceAdvance: 1}, nil
	})
	if _, _, err := Apply(context.Background(), mustState(t, f.book), record.Bytes(), auth, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("NodeKeySet was not identity-root signed")
	}
}
