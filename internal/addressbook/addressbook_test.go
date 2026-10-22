package addressbook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// testMAC stands in for realmkey.DirectoryKey: HMAC-SHA256 from the standard
// library under a per-(realm, epoch) test key.
type testMAC struct {
	realm realm.RealmID
	epoch realm.Epoch
	key   []byte
}

func (k testMAC) Realm() realm.RealmID { return k.realm }
func (k testMAC) Epoch() realm.Epoch   { return k.epoch }
func (k testMAC) MAC(message []byte) ([]byte, error) {
	m := hmac.New(sha256.New, k.key)
	m.Write(message)
	return m.Sum(nil), nil
}
func (k testMAC) Verify(message, mac []byte) bool {
	want, _ := k.MAC(message)
	return hmac.Equal(want, mac)
}

func testRealmID(fill byte) realm.RealmID {
	raw := bytes.Repeat([]byte{fill}, realm.RealmIDSize)
	return realm.RealmID(realm.RealmIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)))
}

func testIdentity(t *testing.T, fill byte) (*identity.Identity, RecordSigner) {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{fill}, 32))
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
	return root, signer
}

type fixture struct {
	home   realm.RealmID
	owner  string
	signer RecordSigner
	secret byte
	epoch  realm.Epoch
	now    time.Time
	limits Limits
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root, signer := testIdentity(t, 0x42)
	return &fixture{home: testRealmID(0x11), owner: root.NodeID().String(), signer: signer, secret: 0x5a, epoch: 1,
		now: time.Unix(1_900_000_000, 0).UTC(), limits: DefaultLimits()}
}
func (f *fixture) mac(epoch realm.Epoch) testMAC {
	return testMAC{realm: f.home, epoch: epoch, key: []byte{f.secret, byte(epoch)}}
}
func (f *fixture) header(t *testing.T, kind Kind, resource string, sequence uint64, previous Digest) Header {
	t.Helper()
	stream, err := StreamID(f.home, kind, f.owner, resource)
	if err != nil {
		t.Fatal(err)
	}
	return Header{Version: Version, Suite: Suite, Purpose: Purpose, RealmID: f.home, Kind: kind, LogicalOwner: f.owner,
		SignerNodeID: f.owner, RealmEpoch: f.epoch, StreamID: stream,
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
	signed, err := Sign(header, mustPayload(t, payload), f.signer, f.mac(header.RealmEpoch), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// auth admits the fixture writer at the fixture's current epoch only, bound
// by the current epoch's MAC key, like the directory authorizer does.
func (f *fixture) auth() Authorizer {
	return AuthorizerFunc(func(_ context.Context, request AuthorizationRequest) (AuthorizedKey, error) {
		if request.Scope.RealmID != f.home || request.Scope.SignerNodeID != f.owner {
			return AuthorizedKey{}, ErrAuthority
		}
		if request.Scope.RealmEpoch != f.epoch {
			return AuthorizedKey{}, ErrBinding
		}
		return AuthorizedKey{Scope: request.Scope, PublicKey: f.signer.PublicKey(), MaxSequenceAdvance: 1024,
			AllowTombstone: true, Binding: f.mac(f.epoch)}, nil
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
func mustState(t *testing.T, home realm.RealmID) State {
	t.Helper()
	state, err := NewState(home)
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
func headOf(t *testing.T, state State, stream Digest, now time.Time) RecordView {
	t.Helper()
	view, ok := state.Lookup(stream, now)
	if !ok {
		t.Fatal("stream head missing")
	}
	return view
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
		`{"a":18446744073709551616}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"\ud800A"}`,
		`{"a":"x"} {"b":1}`, `[]`, `{"é":1}`,
	} {
		if _, err := CanonicalPayload([]byte(raw)); err == nil {
			t.Errorf("invalid canonical candidate accepted: %s", raw)
		}
	}
	if _, err := CanonicalPayload([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	escaped, err := CanonicalPayload([]byte(`{"a":"😀"}`))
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
	header := f.header(t, MemberProfile, "", 1, "")
	first := f.sign(t, header, `{"name":"node-a"}`)
	second := f.sign(t, header, `{"name":"node-a"}`)
	if !bytes.Equal(first.Bytes(), second.Bytes()) || first.Digest() != second.Digest() {
		t.Fatal("standard Ed25519 signing and HMAC binding were not deterministic")
	}
	view := first.Bytes()
	view[0] ^= 1
	if bytes.Equal(view, first.Bytes()) {
		t.Fatal("signed record exposed mutable storage")
	}
	next, _ := f.apply(t, mustState(t, f.home), first)
	record := headOf(t, next, header.StreamID, f.now)
	if record.Digest != first.Digest() {
		t.Fatal("verified record not stored")
	}
	record.Payload[0] ^= 1
	if again := headOf(t, next, header.StreamID, f.now); !bytes.Equal(again.Payload, mustPayload(t, `{"name":"node-a"}`)) {
		t.Fatal("lookup exposed mutable payload")
	}
}

// The v2 vector pins the canonical wire, the MAC frame, the signature
// purpose frame and the stream commitment.
func TestEnvelopeV2GoldenVector(t *testing.T) {
	f := newFixture(t)
	record := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"node-a"}`)
	wireHash := sha256.Sum256(record.Bytes())
	if record.Digest() != "46962d82eddfc1ebaac33e877b61bb57aba4ca1b9a7f495c937364947fae5175" ||
		hex.EncodeToString(wireHash[:]) != "a677b2f1700d94c7a05afae887e752ba104c72fd4622d67e758b091fb69ceef7" ||
		record.Header().StreamID != "f24bc44f3873bd27718762bd6d8d79ba0db477186934eb6cd54b00507aae9762" {
		t.Fatalf("v2 wire changed: digest=%s wire=%x stream=%s", record.Digest(), wireHash, record.Header().StreamID)
	}
}

func TestHeadWireIsDetachedAndDoesNotInventMissingRecords(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	record := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"node-a"}`)
	if data, found := state.HeadWire(record.Header().StreamID); found || data != nil {
		t.Fatal("missing head was invented")
	}
	state, _ = f.apply(t, state, record)
	data, found := state.HeadWire(record.Header().StreamID)
	if !found || !bytes.Equal(data, record.Bytes()) {
		t.Fatal("stored signed envelope was not returned exactly")
	}
	data[0] ^= 1
	if again, _ := state.HeadWire(record.Header().StreamID); !bytes.Equal(again, record.Bytes()) {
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
	signed := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"node-a"}`)
	otherMAC := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, MACSize))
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
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["version"] = json.RawMessage(`1`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) {
			fields["signer_key_id"] = json.RawMessage(`"retired-operational-key"`)
		}),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { delete(fields, "mac") }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["mac"] = json.RawMessage(`"sensitive-mac"`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) { fields["mac"] = json.RawMessage(`"` + otherMAC + `"`) }),
		rewriteWire(t, signed.Bytes(), func(fields map[string]json.RawMessage) {
			fields["signature"] = json.RawMessage(`"sensitive-signature"`)
		}),
	}
	state := mustState(t, f.home)
	for index, wire := range variants {
		next, _, err := Apply(context.Background(), state, wire, f.auth(), fixtureSchema(), f.now, f.limits)
		if err == nil || next.Revision() != 0 {
			t.Fatalf("invalid envelope %d advanced state", index)
		}
		if strings.Contains(err.Error(), "sensitive") {
			t.Fatal("validation error reflected untrusted bytes")
		}
	}
	unknown := f.header(t, MemberProfile, "", 1, "")
	unknown.Kind = "node_key_set"
	if _, err := Sign(unknown, mustPayload(t, `{"name":"a"}`), f.signer, f.mac(1), f.limits); err == nil {
		t.Fatal("retired record kind signed")
	}
}

func TestDeterministicStreamBindingAfterSignature(t *testing.T) {
	f := newFixture(t)
	singleton, _ := StreamID(f.home, MemberProfile, f.owner, "")
	again, _ := StreamID(f.home, MemberProfile, f.owner, "")
	resourceA, _ := StreamID(f.home, InboundLocator, f.owner, "edge-a")
	resourceB, _ := StreamID(f.home, InboundLocator, f.owner, "edge-b")
	otherRealm, _ := StreamID(testRealmID(0x22), MemberProfile, f.owner, "")
	if singleton != again || resourceA == resourceB || singleton == resourceA || singleton == otherRealm {
		t.Fatal("stream commitments collided")
	}
	if _, err := StreamID(f.home, MemberProfile, f.owner, "arbitrary"); err == nil {
		t.Fatal("singleton accepted arbitrary resource ID")
	}
	if _, err := StreamID(f.home, MemberProfile, "not-a-node-id", ""); err == nil {
		t.Fatal("stream owner other than a NodeID accepted")
	}
	h := f.header(t, InboundLocator, "edge-a", 1, "")
	bad := f.sign(t, h, `{"resource_id":"edge-b","name":"locator"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.home), bad.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSchema) {
		t.Fatalf("resource binding error = %v", err)
	}
	h = f.header(t, MemberProfile, "", 1, "")
	h.StreamID = resourceA
	bad = f.sign(t, h, `{"name":"profile"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.home), bad.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSchema) {
		t.Fatal("signed singleton stream override accepted")
	}
}

func TestAuthorityIsMandatoryExactScopedAndCannotSelfAdvanceEpoch(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	h := f.header(t, MemberProfile, "", 1, "")
	signed := f.sign(t, h, `{"name":"a"}`)
	for _, auth := range []Authorizer{nil, AuthorizerFunc(nil), AuthorizerFunc(func(context.Context, AuthorizationRequest) (AuthorizedKey, error) { return AuthorizedKey{}, nil })} {
		if _, _, err := Apply(context.Background(), state, signed.Bytes(), auth, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("unestablished authority accepted")
		}
	}
	// A record whose epoch the receiver has not accepted is refused even
	// though the writer could compute a MAC for it.
	h.RealmEpoch = 2
	forgedEpoch := f.sign(t, h, `{"name":"a"}`)
	if _, _, err := Apply(context.Background(), state, forgedEpoch.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrBinding) {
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
	refusing := AuthorizerFunc(func(context.Context, AuthorizationRequest) (AuthorizedKey, error) {
		return AuthorizedKey{}, errors.New("sensitive authorizer detail")
	})
	if _, _, err := Apply(context.Background(), state, signed.Bytes(), refusing, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) || strings.Contains(err.Error(), "sensitive") {
		t.Fatal("authorizer refusal was not reported as a fixed authority error", err)
	}
}

// Every record is signed by its writer's identity: the authorizer cannot
// hand the engine a key that does not fingerprint the signer's NodeID.
func TestSignerKeyMustFingerprintSignerNodeID(t *testing.T) {
	f := newFixture(t)
	_, other := testIdentity(t, 0x09)
	for _, kind := range Kinds() {
		resource := ""
		payload := `{"name":"record"}`
		if singleton, _ := kindShape(kind); !singleton {
			resource = "resource-a"
			payload = `{"name":"record","resource_id":"resource-a"}`
		}
		record := f.sign(t, f.header(t, kind, resource, 1, ""), payload)
		swapped := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
			key, err := f.auth().Authorize(ctx, r)
			key.PublicKey = other.PublicKey()
			return key, err
		})
		if _, _, err := Apply(context.Background(), mustState(t, f.home), record.Bytes(), swapped, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatalf("%s accepted a key that is not the signer's identity: %v", kind, err)
		}
	}
	if _, err := Sign(f.header(t, MemberProfile, "", 1, ""), mustPayload(t, `{"name":"a"}`), other, f.mac(1), f.limits); !errors.Is(err, ErrSignature) {
		t.Fatal("a node signed a record in another node's name", err)
	}
	// Replacing the signature with the impostor's own signature over the same
	// body still fails: the signer's NodeID pins the key.
	record := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`)
	e, _, _, err := decodeEnvelope(record.Bytes(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := signedBody(e, f.limits)
	signature, _ := other.SignRecord(signingFrame(body))
	forged := rewriteWire(t, record.Bytes(), func(fields map[string]json.RawMessage) {
		fields["signature"] = json.RawMessage(`"` + base64.RawURLEncoding.EncodeToString(signature) + `"`)
	})
	if _, _, err := Apply(context.Background(), mustState(t, f.home), forged, f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSignature) {
		t.Fatal("forged signature accepted", err)
	}
}

func TestSequenceGapLifetimeAndAuthorizedEpochTransition(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	first := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"one"}`)
	state, _ = f.apply(t, state, first)
	before := state
	state, result := f.apply(t, state, first)
	if result.Outcome != Duplicate || state.Revision() != 1 {
		t.Fatal("duplicate advanced state")
	}
	for _, seq := range []uint64{1 + 1024 + 1, math.MaxUint64} {
		record := f.sign(t, f.header(t, MemberProfile, "", seq, first.Digest()), `{"name":"jump"}`)
		if _, _, err := Apply(context.Background(), state, record.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
			t.Fatal("sequence jump beyond the bound poisoned the watermark", err)
		}
	}
	expiredHeader := f.header(t, MemberProfile, "", 2, first.Digest())
	expiredHeader.ValidUntil = uint64(f.now.Unix())
	expired := f.sign(t, expiredHeader, `{"name":"expired"}`)
	if _, _, err := Apply(context.Background(), state, expired.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrLifetime) {
		t.Fatal("expired successor accepted")
	}
	// Sync carries heads only: a later head within the bound is accepted
	// without its intermediate versions.
	gap := f.sign(t, f.header(t, MemberProfile, "", 5, Digest(strings.Repeat("c", 64))), `{"name":"five"}`)
	state, result = f.apply(t, state, gap)
	if result.Outcome != Applied || result.Fork || before.Revision() != 1 {
		t.Fatal("bounded head gap was not accepted cleanly")
	}
	if _, _, err := Apply(context.Background(), state, first.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("old version revived")
	}
	f.epoch = 2
	rotated := f.sign(t, f.header(t, MemberProfile, "", 1, gap.Digest()), `{"name":"new epoch"}`)
	state, _ = f.apply(t, state, rotated)
	if view := headOf(t, state, rotated.Header().StreamID, f.now); view.Header.RealmEpoch != 2 || view.Header.Sequence != 1 {
		t.Fatal("authorized epoch transition compared sequence across epochs")
	}
	late := f.sign(t, func() Header {
		f.epoch = 1
		h := f.header(t, MemberProfile, "", 9, gap.Digest())
		f.epoch = 2
		return h
	}(), `{"name":"late"}`)
	if _, _, err := Apply(context.Background(), state, late.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrBinding) {
		t.Fatal("record bound to a retired epoch was accepted", err)
	}
}

// 12 §3.4: two records at one position keep the smaller digest on every
// node, whatever the arrival order; the fork is reported, nothing is
// quarantined, and the writer's later records still apply.
func TestForkKeepsSmallerDigestAndIsReportedNotQuarantined(t *testing.T) {
	f := newFixture(t)
	a := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`)
	b := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"b"}`)
	low, high := a, b
	if high.Digest() < low.Digest() {
		low, high = high, low
	}
	stream := a.Header().StreamID
	for _, order := range [][]SignedRecord{{low, high}, {high, low}} {
		state := mustState(t, f.home)
		state, first := f.apply(t, state, order[0])
		state, second := f.apply(t, state, order[1])
		if first.Fork || !second.Fork {
			t.Fatal("fork was not reported exactly once")
		}
		if order[1].Digest() == low.Digest() && second.Outcome != Applied || order[1].Digest() == high.Digest() && second.Outcome != Retained {
			t.Fatalf("unexpected fork outcome %s", second.Outcome)
		}
		if headOf(t, state, stream, f.now).Digest != low.Digest() {
			t.Fatal("arrival order decided the fork")
		}
		snapshot, err := EncodeSnapshot(state, f.limits)
		if err != nil {
			t.Fatal(err)
		}
		reopened, err := RestoreSnapshot(snapshot, f.limits)
		if err != nil {
			t.Fatal(err)
		}
		next := f.sign(t, f.header(t, MemberProfile, "", 2, low.Digest()), `{"name":"successor"}`)
		reopened, result := f.apply(t, reopened, next)
		if result.Outcome != Applied || result.Fork {
			t.Fatal("successor after a fork was blocked or misreported")
		}
		if headOf(t, reopened, stream, f.now).Digest != next.Digest() {
			t.Fatal("successor did not become head")
		}
	}
	// A direct successor that does not name the head this node kept is
	// still applied, and reported.
	state := mustState(t, f.home)
	state, _ = f.apply(t, state, low)
	branch := f.sign(t, f.header(t, MemberProfile, "", 2, high.Digest()), `{"name":"other branch"}`)
	if _, result := f.apply(t, state, branch); result.Outcome != Applied || !result.Fork {
		t.Fatal("predecessor mismatch was not reported")
	}
}

func TestForkOnOneStreamLeavesIndependentStreamsUsable(t *testing.T) {
	for _, kind := range []Kind{MemberPresence, RealmInfo, ChildLink} {
		t.Run(string(kind), func(t *testing.T) {
			f := newFixture(t)
			state := mustState(t, f.home)
			a := f.sign(t, f.header(t, kind, "", 1, ""), `{"name":"a"}`)
			b := f.sign(t, f.header(t, kind, "", 1, ""), `{"name":"b"}`)
			state, _ = f.apply(t, state, a)
			f.now = f.now.Add(301 * time.Second)
			state, result := f.apply(t, state, b)
			if !result.Fork {
				t.Fatal("expired contradictory record lost the fork report")
			}
			f.now = f.now.Add(-301 * time.Second)
			profile := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"independent"}`)
			if _, _, err := Apply(context.Background(), state, profile.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); err != nil {
				t.Fatal("fork contaminated an independent stream", err)
			}
		})
	}
}

func TestTombstoneAndExpiredHeadRetainWatermark(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	first := f.sign(t, f.header(t, InboundLocator, "edge", 1, ""), `{"resource_id":"edge","name":"locator"}`)
	state, _ = f.apply(t, state, first)
	deleted := f.sign(t, f.header(t, InboundLocator, "edge", 2, first.Digest()), `{"resource_id":"edge","tombstone":true}`)
	state, _ = f.apply(t, state, deleted)
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	state, err = RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if view := headOf(t, state, first.Header().StreamID, f.now.Add(time.Hour)); !view.Tombstone || !view.Stale || view.Header.Sequence != 2 {
		t.Fatal("tombstone/watermark was discarded on expiry")
	}
	if _, _, err := Apply(context.Background(), state, first.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("deleted old record resurrected")
	}
	// The writer may publish the inbound again at a newer position.
	revive := f.sign(t, f.header(t, InboundLocator, "edge", 3, deleted.Digest()), `{"resource_id":"edge","name":"revive"}`)
	state, _ = f.apply(t, state, revive)
	if headOf(t, state, first.Header().StreamID, f.now).Tombstone {
		t.Fatal("newer record did not replace the tombstone")
	}
	noTombstones := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		key, err := f.auth().Authorize(ctx, r)
		key.AllowTombstone = false
		return key, err
	})
	again := f.sign(t, f.header(t, InboundLocator, "edge", 4, revive.Digest()), `{"resource_id":"edge","tombstone":true}`)
	if _, _, err := Apply(context.Background(), state, again.Bytes(), noTombstones, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("tombstone accepted without authorization")
	}
}

func TestSnapshotFenceRejectsRollbackCorruptionAndPartialLoss(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	a := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`)
	state, _ = f.apply(t, state, a)
	old, _ := EncodeSnapshot(state, f.limits)
	b := f.sign(t, f.header(t, MemberProfile, "", 2, a.Digest()), `{"name":"b"}`)
	state, _ = f.apply(t, state, b)
	current, _ := EncodeSnapshot(state, f.limits)
	for _, bad := range []Snapshot{
		{Data: old.Data, Fence: current.Fence},
		{Data: nil, Fence: current.Fence},
		{Data: append(current.Data, ' '), Fence: current.Fence},
	} {
		if _, err := RestoreSnapshot(bad, f.limits); !errors.Is(err, ErrRollback) {
			t.Fatal("fence accepted rollback/corruption")
		}
	}
	if _, err := RestoreSnapshot(current, f.limits); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRejectsStoredKeyThatIsNotTheSigner(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	state, _ = f.apply(t, state, f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`))
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	_, other := testIdentity(t, 0x31)
	data := bytes.Replace(snapshot.Data, []byte(base64.RawURLEncoding.EncodeToString(f.signer.PublicKey())),
		[]byte(base64.RawURLEncoding.EncodeToString(other.PublicKey())), 1)
	if bytes.Equal(data, snapshot.Data) {
		t.Fatal("fixture did not find the stored key")
	}
	if _, err := RestoreSnapshot(Snapshot{Data: data, Fence: Fence{RealmID: f.home, Revision: snapshot.Fence.Revision, Digest: snapshotDigest(data)}}, f.limits); err == nil {
		t.Fatal("snapshot with a substituted signer key restored")
	}
}

func TestConcurrentIngestConvergesOnSmallerDigest(t *testing.T) {
	f := newFixture(t)
	store := NewMemoryStore()
	a := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`)
	b := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"b"}`)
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
	forks := 0
	for result := range results {
		if result.Fork {
			forks++
		}
	}
	if forks != 1 {
		t.Fatal("concurrent writers lost the equivocation report")
	}
	snapshot, _ := store.Snapshot(f.home)
	state, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if headOf(t, state, a.Header().StreamID, f.now).Digest != min(a.Digest(), b.Digest()) {
		t.Fatal("serialized store did not keep the smaller digest")
	}
}

// 12 §3.2: every record is bound exactly one way, either by the home realm's
// current MAC key or by a vouched source; MAC failures are binding errors.
func TestBindingIsRequiredExclusiveAndChecked(t *testing.T) {
	f := newFixture(t)
	record := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"a"}`)
	with := func(change func(*AuthorizedKey)) Authorizer {
		return AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
			key, err := f.auth().Authorize(ctx, r)
			change(&key)
			return key, err
		})
	}
	apply := func(auth Authorizer, wire []byte) error {
		_, _, err := Apply(context.Background(), mustState(t, f.home), wire, auth, fixtureSchema(), f.now, f.limits)
		return err
	}
	if err := apply(with(func(k *AuthorizedKey) { k.Binding = nil }), record.Bytes()); !errors.Is(err, ErrAuthority) {
		t.Fatal("unbound record accepted", err)
	}
	if err := apply(with(func(k *AuthorizedKey) { k.SourceAttested = true }), record.Bytes()); !errors.Is(err, ErrAuthority) {
		t.Fatal("ambiguous binding accepted", err)
	}
	for _, binding := range []testMAC{
		{realm: f.home, epoch: 1, key: []byte("another realm key")},
		{realm: testRealmID(0x33), epoch: 1, key: f.mac(1).key},
		{realm: f.home, epoch: 2, key: f.mac(1).key},
	} {
		if err := apply(with(func(k *AuthorizedKey) { k.Binding = binding }), record.Bytes()); !errors.Is(err, ErrBinding) {
			t.Fatal("record verified under the wrong directory key", err)
		}
	}
	// A vouched source skips only the MAC: the signature still has to hold.
	attested := with(func(k *AuthorizedKey) { k.Binding, k.SourceAttested = nil, true })
	if err := apply(attested, record.Bytes()); err != nil {
		t.Fatal("source-attested record rejected", err)
	}
	tampered := rewriteWire(t, record.Bytes(), func(fields map[string]json.RawMessage) {
		fields["mac"] = json.RawMessage(`"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, MACSize)) + `"`)
	})
	if err := apply(attested, tampered); !errors.Is(err, ErrSignature) {
		t.Fatal("source attestation accepted a record whose MAC was replaced", err)
	}
	if _, err := Sign(f.header(t, MemberProfile, "", 1, ""), mustPayload(t, `{"name":"a"}`), f.signer, nil, f.limits); !errors.Is(err, ErrBinding) {
		t.Fatal("record signed without a binding key")
	}
	if _, err := Sign(f.header(t, MemberProfile, "", 1, ""), mustPayload(t, `{"name":"a"}`), f.signer, f.mac(2), f.limits); !errors.Is(err, ErrBinding) {
		t.Fatal("record bound with another epoch's key")
	}
}

// A member holding the newer epoch's key cannot move an author's old record
// into the new epoch: the signature covers header and MAC.
func TestRebindingAnotherAuthorsRecordBreaksTheSignature(t *testing.T) {
	f := newFixture(t)
	old := f.sign(t, f.header(t, InboundLocator, "edge", 1, ""), `{"resource_id":"edge","name":"locator"}`)
	e, _, _, err := decodeEnvelope(old.Bytes(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	e.RealmEpoch = 2
	frame, err := macFrame(e, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := f.mac(2).MAC(frame)
	e.MAC = base64.RawURLEncoding.EncodeToString(mac)
	moved, err := canonicalOf(e, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	f.epoch = 2
	if _, _, err := Apply(context.Background(), mustState(t, f.home), moved, f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSignature) {
		t.Fatal("record moved to a new epoch by a key holder was accepted", err)
	}
}

func TestRecordsAndWithoutDropStreams(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	profile := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"profile"}`)
	locator := f.sign(t, f.header(t, InboundLocator, "edge", 1, ""), `{"resource_id":"edge","name":"locator"}`)
	state, _ = f.apply(t, state, profile)
	state, _ = f.apply(t, state, locator)
	records := state.Records(f.now)
	if len(records) != 2 || records[0].Header.StreamID > records[1].Header.StreamID {
		t.Fatal("records are not listed in stream order")
	}
	original := append([]byte(nil), records[0].Payload...)
	records[0].Payload[0] ^= 1
	if !bytes.Equal(state.Records(f.now)[0].Payload, original) {
		t.Fatal("records exposed mutable payload")
	}
	same, err := state.Without(Digest(strings.Repeat("e", 64)))
	if err != nil || same.Revision() != state.Revision() {
		t.Fatal("removing an absent stream changed the state")
	}
	trimmed, err := state.Without(profile.Header().StreamID)
	if err != nil || trimmed.Len() != 1 || trimmed.Revision() != state.Revision()+1 || state.Len() != 2 {
		t.Fatal("stream removal did not produce a new revision")
	}
	if _, ok := trimmed.Lookup(profile.Header().StreamID, f.now); ok {
		t.Fatal("removed stream still present")
	}
}

func TestIdentityRootSignsEnvelopeWithItsOwnPurpose(t *testing.T) {
	f := newFixture(t)
	root, signer := testIdentity(t, 0x53)
	f.owner, f.signer = root.NodeID().String(), signer
	record := f.sign(t, f.header(t, MemberProfile, "", 1, ""), `{"name":"identity-signed"}`)
	state, _, err := Apply(context.Background(), mustState(t, f.home), record.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
	if err != nil || state.Len() != 1 {
		t.Fatal("identity signer failed envelope integration", err)
	}
	decoded, _, _, err := decodeEnvelope(record.Bytes(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	body, err := signedBody(decoded, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(decoded.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !root.Public().Verify(identity.SignaturePurposeAddressBookRecord, signingFrame(body), signature) {
		t.Fatal("envelope signature did not use the identity record framing")
	}
	if root.Public().Verify(identity.SignaturePurposeIdentityProof, signingFrame(body), signature) {
		t.Fatal("record signature crossed purpose boundary")
	}
	if _, _, err := Apply(context.Background(), mustState(t, f.home), record.Bytes(), nil, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("identity signing automatically gained admission")
	}
	keyView := signer.PublicKey()
	keyView[0] ^= 1
	if bytes.Equal(keyView, signer.PublicKey()) {
		t.Fatal("identity signer exposed a mutable public-key alias")
	}
	if text := fmt.Sprintf("%v %+v %#v %s", signer, signer, signer, signer); strings.Count(text, "REDACTED") != 4 {
		t.Fatal("signer formatting is not redacted")
	}
}

func TestRealmIDSyntaxIsCanonical(t *testing.T) {
	good := testRealmID(0x11)
	if !ValidRealmID(good) {
		t.Fatal("canonical realm ID rejected")
	}
	body := strings.TrimPrefix(string(good), realm.RealmIDPrefix)
	for _, bad := range []string{
		"", string(good) + "a", strings.ToUpper(string(good)), "realm_" + body, body,
		realm.RealmIDPrefix + strings.ToUpper(body),
		realm.RealmIDPrefix + body[:25] + "b", // nonzero padding bits
		strings.Repeat("a", 64),
	} {
		if ValidRealmID(realm.RealmID(bad)) {
			t.Errorf("non-canonical realm ID %q accepted", bad)
		}
	}
	if _, err := NewState(realm.RealmID(strings.Repeat("a", 64))); err == nil {
		t.Fatal("state accepted the retired book ID form")
	}
}

// Once realm.ParseRealmID is implemented the two syntax checks must agree.
func TestRealmIDSyntaxAgreesWithRealmPackage(t *testing.T) {
	if _, err := realm.ParseRealmID(string(testRealmID(0x11))); errors.Is(err, errors.ErrUnsupported) {
		t.Skip("realm.ParseRealmID is not implemented on this branch yet")
	}
	for _, candidate := range []realm.RealmID{testRealmID(0x11), testRealmID(0xff), "realm-", realm.RealmID(strings.ToUpper(string(testRealmID(1))))} {
		_, err := realm.ParseRealmID(string(candidate))
		if (err == nil) != ValidRealmID(candidate) {
			t.Errorf("realm.ParseRealmID and ValidRealmID disagree on %q", candidate)
		}
	}
}
