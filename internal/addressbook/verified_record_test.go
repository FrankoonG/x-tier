package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func TestVerifyRecordHighSequenceIsNotVersionAcceptance(t *testing.T) {
	f := newFixture(t)
	for _, sequence := range []uint64{777, 1 << 48} {
		t.Run(strconv.FormatUint(sequence, 10), func(t *testing.T) {
			h := f.header(t, BookCheckpoint, "", sequence, Digest(strings.Repeat("b", 64)))
			signed := f.sign(t, h, `{"name":"fresh signed checkpoint"}`)
			verified, err := VerifyRecord(context.Background(), f.book, signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
			if err != nil {
				t.Fatal("high sequence prevented signature inspection", err)
			}
			if verified.Header() != h || verified.Digest() != signed.Digest() || verified.SigningScope().SignerNodeID != f.owner || !bytes.Equal(verified.Bytes(), signed.Bytes()) {
				t.Fatal("verified artifact differs")
			}
			state := mustState(t, f.book)
			before, err := EncodeSnapshot(state, f.limits)
			if err != nil {
				t.Fatal(err)
			}
			next, _, err := Apply(context.Background(), state, verified.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
			want := ErrPredecessor
			if sequence > f.limits.MaxSequenceAdvance {
				want = ErrSequenceJump
			}
			if !errors.Is(err, want) || next.Revision() != 0 || next.Len() != 0 {
				t.Fatalf("signature inspection became version acceptance: %v", err)
			}
			after, err := EncodeSnapshot(state, f.limits)
			if err != nil || before.Fence != after.Fence || !bytes.Equal(before.Data, after.Data) {
				t.Fatal("verification mutated state or its fence")
			}
		})
	}
	first := f.sign(t, f.header(t, BookCheckpoint, "", 1, ""), `{"name":"accepted checkpoint"}`)
	state, _ := f.apply(t, mustState(t, f.book), first)
	fork := f.sign(t, first.Header(), `{"name":"contradictory signed checkpoint"}`)
	if _, err := VerifyRecord(context.Background(), f.book, fork.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); err != nil {
		t.Fatal(err)
	}
	if _, _, present := state.ForkEvidence(first.Header().StreamID); present {
		t.Fatal("read-only signature check registered a fork")
	}
	next, result := f.apply(t, state, fork)
	if result.Outcome != ForkDetected || next.Revision() != 2 {
		t.Fatal("Apply no longer owns fork registration")
	}
}

func TestVerifyRecordRejectsWrongBookWriterPurposeAndTampering(t *testing.T) {
	f := newFixture(t)
	header := f.header(t, BookCheckpoint, "", 42, Digest(strings.Repeat("b", 64)))
	signed := f.sign(t, header, `{"name":"checkpoint"}`)
	if _, err := VerifyRecord(context.Background(), realm.RealmID(strings.Repeat("c", 64)), signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("trusted authorizer bypassed explicit expected book", err)
	}
	if _, err := VerifyRecord(context.Background(), "", signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
		t.Fatal("empty expected book accepted")
	}
	wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	forged, err := Sign(header, mustPayload(t, `{"name":"checkpoint"}`), testSigner(t, wrongKey), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecord(context.Background(), f.book, forged.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSignature) {
		t.Fatal("untrusted signing key accepted", err)
	}
	for _, variant := range []string{"signer", "key", "epoch", "purpose", "payload", "signature-domain"} {
		t.Run(variant, func(t *testing.T) {
			var value envelope
			if json.Unmarshal(signed.Bytes(), &value) != nil {
				t.Fatal("fixture")
			}
			switch variant {
			case "signer":
				node, _ := identity.NewNodeID(wrongKey.Public().(ed25519.PublicKey))
				value.SignerNodeID = node.String()
			case "key":
				value.SignerKeyID = "untrusted-key"
			case "epoch":
				value.RealmEpoch++
			case "purpose":
				value.Purpose = "identity-proof"
			case "payload":
				value.Payload = mustPayload(t, `{"name":"changed"}`)
			case "signature-domain":
				body, _ := canonicalUnsigned(value, f.limits)
				value.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, body))
			}
			raw, _ := json.Marshal(value)
			raw, _ = canonicalJSON(raw, f.limits.MaxEnvelopeBytes, false)
			if _, err := VerifyRecord(context.Background(), f.book, raw, f.auth(), fixtureSchema(), f.now, f.limits); err == nil {
				t.Fatal("wrong writer/domain or mutation accepted")
			}
		})
	}
}

func TestVerifyRecordChecksCurrentLeaseAndFutureSkew(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		name          string
		issued, until uint64
		valid         bool
	}{
		{"expired", uint64(f.now.Unix() - 60), uint64(f.now.Unix()), false},
		{"at-future-bound", uint64(f.now.Add(f.limits.MaxFutureSkew).Unix()), uint64(f.now.Add(3 * time.Minute).Unix()), true},
		{"beyond-future-bound", uint64(f.now.Add(f.limits.MaxFutureSkew + time.Second).Unix()), uint64(f.now.Add(3 * time.Minute).Unix()), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := f.header(t, BookCheckpoint, "", 200, Digest(strings.Repeat("d", 64)))
			h.IssuedAt = test.issued
			h.ValidUntil = test.until
			signed := f.sign(t, h, `{"name":"checkpoint"}`)
			_, err := VerifyRecord(context.Background(), f.book, signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
			if test.valid && err != nil || !test.valid && !errors.Is(err, ErrLifetime) {
				t.Fatalf("lease check=%v valid=%t", err, test.valid)
			}
		})
	}
	h := f.header(t, BookCheckpoint, "", 1, "")
	signed := f.sign(t, h, `{"name":"checkpoint"}`)
	if _, err := VerifyRecord(context.Background(), f.book, signed.Bytes(), f.auth(), fixtureSchema(), time.Time{}, f.limits); err == nil {
		t.Fatal("zero verification clock accepted")
	}
}

func TestVerifyRecordRequiresSchemaLimitsAndLiveContext(t *testing.T) {
	f := newFixture(t)
	signed := f.sign(t, f.header(t, BookCheckpoint, "", 999, Digest(strings.Repeat("b", 64))), `{"name":"checkpoint"}`)
	badSchema := f.sign(t, signed.Header(), `{"unexpected":"field"}`)
	if _, err := VerifyRecord(context.Background(), f.book, badSchema.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSchema) {
		t.Fatal("invalid business schema accepted", err)
	}
	for _, wire := range [][]byte{nil, bytes.Repeat([]byte("x"), f.limits.MaxEnvelopeBytes+1), append(signed.Bytes(), '\n'), append([]byte(`{"realm_id":"duplicate",`), signed.Bytes()[1:]...)} {
		if _, err := VerifyRecord(context.Background(), f.book, wire, f.auth(), fixtureSchema(), f.now, f.limits); err == nil {
			t.Fatal("oversize/noncanonical/duplicate wire accepted")
		}
	}
	badLimits := f.limits
	badLimits.MaxPayloadBytes = 0
	if _, err := VerifyRecord(context.Background(), f.book, signed.Bytes(), f.auth(), fixtureSchema(), f.now, badLimits); err == nil {
		t.Fatal("invalid limits accepted")
	}
	for _, test := range []struct {
		ctx    context.Context
		auth   Authorizer
		schema PayloadValidator
	}{{nil, f.auth(), fixtureSchema()}, {context.Background(), nil, fixtureSchema()}, {context.Background(), f.auth(), nil}} {
		if _, err := VerifyRecord(test.ctx, f.book, signed.Bytes(), test.auth, test.schema, f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("missing trust boundary accepted", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := VerifyRecord(ctx, f.book, signed.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled call performed verification", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	schema := PayloadValidatorFunc(func(context.Context, SigningScope, json.RawMessage, bool) error { cancel(); return nil })
	if _, err := VerifyRecord(ctx, f.book, signed.Bytes(), f.auth(), schema, f.now, f.limits); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during validation returned successful handle", err)
	}
}

func TestVerifiedRecordDetachedViewsAndOpaqueDecoder(t *testing.T) {
	f := newFixture(t)
	signed := f.sign(t, f.header(t, BookCheckpoint, "", 32, Digest(strings.Repeat("c", 64))), `{"name":"checkpoint"}`)
	input := signed.Bytes()
	validator := PayloadValidatorFunc(func(_ context.Context, _ SigningScope, payload json.RawMessage, _ bool) error {
		clear(payload)
		return nil
	})
	verified, err := VerifyRecord(context.Background(), f.book, input, f.auth(), validator, f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	wire := verified.Bytes()
	clear(wire)
	payload := verified.Payload()
	clear(payload)
	header := verified.Header()
	header.Sequence = 1
	scope := verified.SigningScope()
	scope.RealmID = ""
	if verified.Header() != signed.Header() || verified.SigningScope().RealmID != f.book || verified.Digest() != signed.Digest() || !bytes.Equal(verified.Bytes(), signed.Bytes()) || !bytes.Equal(verified.Payload(), []byte(`{"name":"checkpoint"}`)) {
		t.Fatal("caller or validator modified retained verification evidence")
	}
	var forged VerifiedRecord
	if err := json.Unmarshal(signed.Bytes(), &forged); !errors.Is(err, ErrAuthority) {
		t.Fatal("JSON constructed verified record", err)
	}
	if forged.Digest() != "" || forged.Header() != (Header{}) || forged.SigningScope() != (SigningScope{}) || forged.Bytes() != nil || forged.Payload() != nil {
		t.Fatal("zero handle supplied usable metadata")
	}
	if _, err := json.Marshal(verified); err == nil {
		t.Fatal("trusted in-process handle serialized as authority")
	}
}
