package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type operationalJoinFixture struct {
	root         *identity.Identity
	book         addressbook.BookID
	now, expires time.Time
	limits       Limits
	material     *nodekeys.KeyMaterial
	keys         nodekeys.VerifiedKeySet
	records      OperationalRecords
}

func newOperationalJoinFixture(t *testing.T) *operationalJoinFixture {
	t.Helper()
	f := &operationalJoinFixture{root: testRoot(t, 90), book: addressbook.BookID(strings.Repeat("a", 64)), now: time.Unix(1800000000, 0), limits: testLimits()}
	f.expires = f.now.Add(2 * time.Minute)
	f.limits.MaxJoinBytes = 8 << 10
	material, signed, err := nodekeys.Generate(f.root, nodekeys.GenerationOptions{BookID: string(f.book), Epoch: 1, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.material = material
	f.keys, err = nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: f.root.Public(), ExpectedBookID: string(f.book), ExpectedNodeID: f.root.NodeID(), Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := addressbook.NewIdentitySigner(f.root)
	key, _ := f.keys.Key(nodekeys.PurposeRecordSigning)
	handle, _ := material.Signer(nodekeys.PurposeRecordSigning, f.keys, f.now)
	profileSigner, _ := addressbook.NewOperationalSigner(handle)
	f.records.KeySet = f.sign(t, addressbook.NodeKeySet, "identity-root", signed.Bytes(), rootSigner, nil)
	f.records.Profile = f.sign(t, addressbook.NodeProfile, key.KeyID, []byte(`{"display_name":"Applicant B"}`), profileSigner, nil)
	return f
}
func (f *operationalJoinFixture) sign(t *testing.T, kind addressbook.Kind, keyID string, payload []byte, signer addressbook.RecordSigner, change func(*addressbook.Header)) []byte {
	t.Helper()
	stream, _ := addressbook.StreamID(f.book, kind, string(f.root.NodeID()), "")
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: f.book, Kind: kind, LogicalOwner: string(f.root.NodeID()), SignerNodeID: string(f.root.NodeID()), SignerKeyID: keyID, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(48 * time.Hour).Unix())}
	if change != nil {
		change(&h)
	}
	signed, err := addressbook.Sign(h, payload, signer, operationalRecordLimits())
	if err != nil {
		t.Fatal(err)
	}
	return signed.Bytes()
}
func (f *operationalJoinFixture) join(t *testing.T) (SignedJoin, *PrivateKey, VerifiedJoin) {
	t.Helper()
	signed, key, err := NewOperationalJoin(f.root, f.book, "group-a", f.records, f.now, f.expires, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	verified, err := VerifyJoin(signed.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	return signed, key, verified
}
func resignOperationalJoin(t *testing.T, raw []byte, root *identity.Identity, change func(*joinWire)) []byte {
	t.Helper()
	var wire joinWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	change(&wire)
	body, err := canonical(wire.Join)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := root.Sign(operationalJoinPurpose, body)
	if err != nil {
		t.Fatal(err)
	}
	wire.Signature = base64.RawURLEncoding.EncodeToString(sig)
	encoded, err := canonical(wire)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestOperationalJoinBindsExactInitialRecordsAndPreservesV1(t *testing.T) {
	f := newOperationalJoinFixture(t)
	signed, key, verified := f.join(t)
	if signed.Version() != OperationalJoinVersion || verified.Version() != OperationalJoinVersion || len(signed.Bytes()) > 8<<10 {
		t.Fatal("v2 version/size not explicit")
	}
	records, ok := verified.OperationalRecords()
	if !ok || !bytes.Equal(records.KeySet, f.records.KeySet) || !bytes.Equal(records.Profile, f.records.Profile) {
		t.Fatal("exact public records changed")
	}
	if verified.Digest() != digest("xtier/enrollment/join/v2", signed.Bytes()) || verified.Digest() == digest("xtier/enrollment/join/v1", signed.Bytes()) {
		t.Fatal("v2 digest domain missing")
	}
	records.KeySet[0] ^= 1
	records.Profile[0] ^= 1
	body := verified.Body()
	body.OperationalRecords.KeySet = "changed"
	wire := verified.Bytes()
	wire[0] ^= 1
	again, _ := verified.OperationalRecords()
	if !bytes.Equal(again.KeySet, f.records.KeySet) || !bytes.Equal(again.Profile, f.records.Profile) || verified.Body().OperationalRecords.KeySet == "changed" {
		t.Fatal("accessor mutated verified public records")
	}
	privateWire, err := key.ExportForSecretStore()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateWire)
	imported, err := ImportFromSecretStore(privateWire, verified)
	if err != nil {
		t.Fatal("v2 enrollment private key import failed", err)
	}
	defer imported.Destroy()
	v1, v1key, err := NewJoin(f.root, f.book, "group-a", f.now, f.expires, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer v1key.Destroy()
	old, err := VerifyJoin(v1.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if old.Version() != Version || bytes.Contains(v1.Bytes(), []byte("operational_records")) || v1.Digest() != digest("xtier/enrollment/join/v1", v1.Bytes()) {
		t.Fatal("v1 canonical format changed")
	}
	if _, ok := old.OperationalRecords(); ok {
		t.Fatal("v1 silently promoted")
	}
	if _, ok := (VerifiedJoin{}).OperationalRecords(); ok {
		t.Fatal("zero join has operational records")
	}
	if _, err := ImportFromSecretStore(privateWire, old); err == nil {
		t.Fatal("v2 private key transferred to another request")
	}
}

func TestOperationalJoinRejectsOuterTamperingVersionAndPurposeConfusion(t *testing.T) {
	f := newOperationalJoinFixture(t)
	signed, _, _ := f.join(t)
	for _, variant := range []string{"wrong-root", "record-tamper", "v1-purpose", "unknown-version", "v1-with-records", "v1-strip-records", "missing-records", "null-records", "unknown-record-field", "padded-base64", "missing-profile", "expired", "wrong-book", "wrong-node"} {
		t.Run(variant, func(t *testing.T) {
			var wire joinWire
			_ = json.Unmarshal(signed.Bytes(), &wire)
			now := f.now
			book, node := f.book, f.root.NodeID()
			signer := f.root
			purpose := operationalJoinPurpose
			switch variant {
			case "wrong-root":
				signer = testRoot(t, 91)
			case "record-tamper":
				wire.Join.OperationalRecords.Profile = wire.Join.OperationalRecords.KeySet
			case "v1-purpose":
				purpose = joinPurpose
			case "unknown-version":
				wire.Join.Version = 3
			case "v1-with-records":
				wire.Join.Version = 1
			case "v1-strip-records":
				wire.Join.Version = 1
				wire.Join.OperationalRecords = nil
			case "missing-records", "null-records":
				wire.Join.OperationalRecords = nil
			case "padded-base64":
				wire.Join.OperationalRecords.KeySet += "="
			case "missing-profile":
				wire.Join.OperationalRecords.Profile = ""
			case "expired":
				now = f.expires
			case "wrong-book":
				book = addressbook.BookID(strings.Repeat("b", 64))
			case "wrong-node":
				node = testRoot(t, 92).NodeID()
			}
			body, _ := canonical(wire.Join)
			signature, _ := signer.Sign(purpose, body)
			wire.Signature = base64.RawURLEncoding.EncodeToString(signature)
			raw, _ := canonical(wire)
			if variant == "record-tamper" {
				var original joinWire
				_ = json.Unmarshal(signed.Bytes(), &original)
				wire.Signature = original.Signature
				raw, _ = canonical(wire)
			}
			if variant == "null-records" {
				var generic map[string]any
				_ = json.Unmarshal(raw, &generic)
				generic["join"].(map[string]any)["operational_records"] = nil
				raw, _ = canonical(generic)
			}
			if variant == "unknown-record-field" {
				var generic map[string]any
				_ = json.Unmarshal(raw, &generic)
				generic["join"].(map[string]any)["operational_records"].(map[string]any)["trusted_epoch"] = 1
				raw, _ = canonical(generic)
			}
			if _, err := VerifyJoin(raw, book, node, now, f.limits); err == nil {
				t.Fatal("invalid outer/request accepted", variant)
			}
		})
	}
}

func TestOperationalJoinRejectsWrongRecordAuthorityAndLeases(t *testing.T) {
	f := newOperationalJoinFixture(t)
	signed, _, _ := f.join(t)
	rootSigner, _ := addressbook.NewIdentitySigner(f.root)
	key, _ := f.keys.Key(nodekeys.PurposeRecordSigning)
	handle, _ := f.material.Signer(nodekeys.PurposeRecordSigning, f.keys, f.now)
	opSigner, _ := addressbook.NewOperationalSigner(handle)
	for _, variant := range []string{"keyset-wrong-root", "keyset-wrong-book", "keyset-epoch2", "keyset-envelope-epoch2", "keyset-sequence2", "keyset-predecessor", "keyset-wrong-purpose", "profile-root-signed", "profile-session-signed", "profile-different-material", "profile-other-book", "profile-sequence2", "profile-predecessor", "profile-extra-field", "profile-empty", "profile-untrimmed", "profile-control", "profile-too-long", "keyset-expiry", "profile-expiry", "late-issued", "future-keys"} {
		t.Run(variant, func(t *testing.T) {
			records := OperationalRecords{KeySet: bytes.Clone(f.records.KeySet), Profile: bytes.Clone(f.records.Profile)}
			profilePayload := []byte(`{"display_name":"Applicant B"}`)
			switch variant {
			case "keyset-wrong-root", "keyset-wrong-book", "keyset-epoch2", "keyset-expiry", "future-keys":
				root := f.root
				book := f.book
				epoch := uint64(1)
				previous := ""
				start, end := f.now.Add(-time.Minute), f.now.Add(time.Hour)
				if variant == "keyset-wrong-root" {
					root = testRoot(t, 93)
				}
				if variant == "keyset-wrong-book" {
					book = addressbook.BookID(strings.Repeat("c", 64))
				}
				if variant == "keyset-epoch2" {
					epoch = 2
					previous = f.keys.Digest()
				}
				if variant == "keyset-expiry" {
					end = f.expires.Add(-time.Second)
				}
				if variant == "future-keys" {
					start = f.now.Add(time.Second)
				}
				_, set, err := nodekeys.Generate(root, nodekeys.GenerationOptions{BookID: string(book), Epoch: epoch, PreviousDigest: previous, NotBefore: start, NotAfter: end})
				if err != nil {
					t.Fatal(err)
				}
				records.KeySet = f.sign(t, addressbook.NodeKeySet, "identity-root", set.Bytes(), rootSigner, nil)
			case "keyset-envelope-epoch2", "keyset-sequence2", "keyset-predecessor", "keyset-wrong-purpose":
				var preview struct {
					Payload json.RawMessage `json:"canonical_payload"`
				}
				_ = json.Unmarshal(records.KeySet, &preview)
				if variant == "keyset-wrong-purpose" {
					records.KeySet = f.sign(t, addressbook.NodeKeySet, "wrong-root-purpose", preview.Payload, rootSigner, nil)
				} else {
					records.KeySet = f.sign(t, addressbook.NodeKeySet, "identity-root", preview.Payload, rootSigner, func(h *addressbook.Header) {
						switch variant {
						case "keyset-envelope-epoch2":
							h.KeyEpoch = 2
						case "keyset-sequence2":
							h.Sequence = 2
							h.PreviousDigest = addressbook.Digest(strings.Repeat("b", 64))
						case "keyset-predecessor":
							h.PreviousDigest = addressbook.Digest(strings.Repeat("b", 64))
						}
					})
				}
			case "profile-root-signed":
				records.Profile = f.sign(t, addressbook.NodeProfile, "identity-root", profilePayload, rootSigner, nil)
			case "profile-session-signed":
				h, _ := f.material.Signer(nodekeys.PurposeNodeSession, f.keys, f.now)
				s, _ := addressbook.NewOperationalSigner(h)
				sessionKey, _ := f.keys.Key(nodekeys.PurposeNodeSession)
				records.Profile = f.sign(t, addressbook.NodeProfile, sessionKey.KeyID, profilePayload, s, nil)
			case "profile-different-material":
				material, set, err := nodekeys.Generate(f.root, nodekeys.GenerationOptions{BookID: string(f.book), Epoch: 1, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(48 * time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				other, err := nodekeys.Verify(set.Bytes(), nodekeys.VerificationContext{TrustedRoot: f.root.Public(), ExpectedBookID: string(f.book), ExpectedNodeID: f.root.NodeID(), Now: f.now})
				if err != nil {
					t.Fatal(err)
				}
				handle, _ := material.Signer(nodekeys.PurposeRecordSigning, other, f.now)
				signer, _ := addressbook.NewOperationalSigner(handle)
				otherKey, _ := other.Key(nodekeys.PurposeRecordSigning)
				records.Profile = f.sign(t, addressbook.NodeProfile, otherKey.KeyID, profilePayload, signer, nil)
			case "profile-other-book", "profile-sequence2", "profile-predecessor", "profile-expiry", "late-issued":
				records.Profile = f.sign(t, addressbook.NodeProfile, key.KeyID, profilePayload, opSigner, func(h *addressbook.Header) {
					switch variant {
					case "profile-other-book":
						h.BookID = addressbook.BookID(strings.Repeat("d", 64))
						h.StreamID, _ = addressbook.StreamID(h.BookID, h.Kind, h.LogicalOwner, "")
					case "profile-sequence2":
						h.Sequence = 2
						h.PreviousDigest = addressbook.Digest(strings.Repeat("b", 64))
					case "profile-predecessor":
						h.PreviousDigest = addressbook.Digest(strings.Repeat("b", 64))
					case "profile-expiry":
						h.ValidUntil = uint64(f.expires.Add(-time.Second).Unix())
					case "late-issued":
						h.IssuedAt++
					}
				})
			default:
				profile := map[string]any{"display_name": "Applicant B"}
				switch variant {
				case "profile-extra-field":
					profile["role"] = "admin"
				case "profile-empty":
					profile["display_name"] = ""
				case "profile-untrimmed":
					profile["display_name"] = " B "
				case "profile-control":
					profile["display_name"] = "B\n"
				case "profile-too-long":
					profile["display_name"] = strings.Repeat("名", 129)
				}
				raw, _ := canonical(profile)
				records.Profile = f.sign(t, addressbook.NodeProfile, key.KeyID, raw, opSigner, nil)
			}
			if _, private, err := NewOperationalJoin(f.root, f.book, "group-a", records, f.now, f.expires, f.limits); err == nil {
				private.Destroy()
				t.Fatal("constructor accepted bad child records", variant)
			}
			// A malicious applicant can sign the outer request correctly. Verify
			// must still reject invalid subordinate signatures/roles/validity.
			raw := resignOperationalJoin(t, signed.Bytes(), f.root, func(w *joinWire) {
				w.Join.OperationalRecords = &OperationalRecordWires{KeySet: base64.RawURLEncoding.EncodeToString(records.KeySet), Profile: base64.RawURLEncoding.EncodeToString(records.Profile)}
			})
			if _, err := VerifyJoin(raw, f.book, f.root.NodeID(), f.now, f.limits); err == nil {
				t.Fatal("valid outer root blessed bad child record", variant)
			}
		})
	}
}

func TestOperationalJoinBoundsAndRecordSignatureDomain(t *testing.T) {
	f := newOperationalJoinFixture(t)
	signed, _, _ := f.join(t)
	small := f.limits
	small.MaxJoinBytes = len(signed.Bytes()) - 1
	if _, key, err := NewOperationalJoin(f.root, f.book, "group-a", f.records, f.now, f.expires, small); !errors.Is(err, &Error{Reason: LimitExceeded}) {
		if key != nil {
			key.Destroy()
		}
		t.Fatal("constructor exceeded configured total bound", err)
	}
	if _, err := VerifyJoin(signed.Bytes(), f.book, f.root.NodeID(), f.now, small); !errors.Is(err, &Error{Reason: LimitExceeded}) {
		t.Fatal("decoder exceeded configured total bound", err)
	}
	if _, key, err := NewOperationalJoin(f.root, f.book, "group-a", OperationalRecords{KeySet: bytes.Repeat([]byte{'x'}, 8193), Profile: f.records.Profile}, f.now, f.expires, f.limits); err == nil {
		key.Destroy()
		t.Fatal("oversize child accepted")
	}
	// A root purpose signature is not an addressbook record signature.
	var record map[string]json.RawMessage
	_ = json.Unmarshal(f.records.KeySet, &record)
	fake, _ := f.root.Sign(joinPurpose, []byte("arbitrary-record-sign-input"))
	record["signature"], _ = json.Marshal(base64.RawURLEncoding.EncodeToString(fake))
	bad, _ := canonical(record)
	raw := resignOperationalJoin(t, signed.Bytes(), f.root, func(w *joinWire) { w.Join.OperationalRecords.KeySet = base64.RawURLEncoding.EncodeToString(bad) })
	if _, err := VerifyJoin(raw, f.book, f.root.NodeID(), f.now, f.limits); err == nil {
		t.Fatal("wrong record signing domain accepted")
	}
	// Required test property: public artifact signatures are fixed-size; no
	// private material is exported by constructing or examining Join v2.
	var outer joinWire
	_ = json.Unmarshal(signed.Bytes(), &outer)
	sig, err := raw64(outer.Signature, ed25519.SignatureSize)
	if err != nil || len(sig) != 64 {
		t.Fatal("outer signature missing")
	}
}

func TestOperationalJoinLiveChallengeKeepsExactOpaqueRecipientBinding(t *testing.T) {
	f := newOperationalJoinFixture(t)
	_, key, join := f.join(t)
	privateWire, err := key.ExportForSecretStore()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateWire)
	imported, err := ImportFromSecretStore(privateWire, join)
	if err != nil {
		t.Fatal(err)
	}
	defer imported.Destroy()
	body := join.Body()
	c := map[string]any{"version": 1, "protocol": "xtier-bootstrap", "alpn": "xtier-bootstrap/1", "service": "bootstrap", "hpke_mode": 0, "hpke_kem": 32, "hpke_kdf": 1, "hpke_aead": 1, "book_id": body.BookID, "applicant_node_id": body.Identity.NodeID, "request_id": body.RequestID, "join_digest": join.Digest(), "enrollment_public_key": body.EnrollmentKey, "join_nonce": body.Nonce, "group": body.Group}
	contextRaw, err := canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewBootstrapSecret(bytes.Repeat([]byte{51}, 32), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	sealed, err := SealLiveChallenge(join, contextRaw, secret)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenLiveChallenge(join, imported, contextRaw, sealed)
	if err != nil {
		t.Fatal("verified v2 join could not open its protocol-v1 challenge", err)
	}
	defer opened.Destroy()
	plain, err := opened.CopyForBootstrap()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	if !bytes.Equal(plain, bytes.Repeat([]byte{51}, 32)) {
		t.Fatal("challenge plaintext changed")
	}
	_, otherKey, other := f.join(t)
	if _, err := ImportFromSecretStore(privateWire, other); err == nil {
		t.Fatal("stored key crossed v2 request binding")
	}
	if _, err := OpenLiveChallenge(join, otherKey, contextRaw, sealed); err == nil {
		t.Fatal("other v2 request key opened challenge")
	}
	c["join_digest"] = other.Digest()
	otherContext, _ := canonical(c)
	if _, err := OpenLiveChallenge(join, imported, otherContext, sealed); err == nil {
		t.Fatal("challenge substituted another Join v2 digest")
	}
	imported.Destroy()
	if _, err := OpenLiveChallenge(join, imported, contextRaw, sealed); err == nil {
		t.Fatal("canceled v2 private key remained usable")
	}
}
