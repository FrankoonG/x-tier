package nodekeys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

var fixtureNow = time.Unix(1800000000, 0).UTC()
var fixtureBook = strings.Repeat("a", 64)

func rootFixture(t *testing.T, value byte) *identity.Identity {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{value}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func generationFixture(book string, epoch uint64, previous string) GenerationOptions {
	return GenerationOptions{BookID: book, Epoch: epoch, PreviousDigest: previous, NotBefore: fixtureNow.Add(-time.Minute), NotAfter: fixtureNow.Add(time.Hour)}
}
func contextFixture(root *identity.Identity, book string) VerificationContext {
	return VerificationContext{TrustedRoot: root.Public(), ExpectedBookID: book, ExpectedNodeID: root.NodeID(), Now: fixtureNow}
}
func verifiedFixture(t *testing.T, root *identity.Identity, book string) (*KeyMaterial, SignedKeySet, VerifiedKeySet) {
	t.Helper()
	material, signed, err := Generate(root, generationFixture(book, 1, ""))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(signed.Bytes(), contextFixture(root, book))
	if err != nil {
		t.Fatal(err)
	}
	return material, signed, verified
}
func resignFixture(t *testing.T, root *identity.Identity, set PublicKeySet, purpose identity.SignaturePurpose) []byte {
	t.Helper()
	payload, _ := json.Marshal(set)
	signature, err := root.Sign(purpose, payload)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(signedWire{KeySet: set, RootSignature: base64.RawURLEncoding.EncodeToString(signature)})
	return wire
}

func TestKeySetUsesRealIdentityAndIndependentPurposeKeys(t *testing.T) {
	root := rootFixture(t, 1)
	before := root.Public()
	material, signed, verified := verifiedFixture(t, root, fixtureBook)
	if root.Public() != before || signed.Public().NodeID != before.NodeID {
		t.Fatal("operational generation changed stable identity")
	}
	if verified.Digest() != signed.Digest() {
		t.Fatal("verified keyset digest changed")
	}
	for _, purpose := range []Purpose{PurposeRecordSigning, PurposeKeyAgreement, PurposeNodeSession} {
		key, ok := verified.Key(purpose)
		if !ok || key.KeyID == "" {
			t.Fatal("missing purpose-separated public key")
		}
	}
	if bytes.Equal(material.recordSeed[:], material.exchangePrivate[:]) || bytes.Equal(material.recordSeed[:], material.sessionSeed[:]) || bytes.Equal(material.sessionSeed[:], material.exchangePrivate[:]) {
		t.Fatal("operational private purposes reused one key")
	}
	// Address-book payload canonicalization sorts all object keys. The keyset
	// bytes must already be that representation, including nested key objects.
	decoder := json.NewDecoder(bytes.NewReader(signed.Bytes()))
	decoder.UseNumber()
	var object any
	if decoder.Decode(&object) != nil {
		t.Fatal("public wire is not JSON")
	}
	canonical, _ := json.Marshal(object)
	if !bytes.Equal(canonical, signed.Bytes()) {
		t.Fatal("keyset wire is not lexicographically canonical JSON")
	}
	detached := verified.Public()
	detached.Keys[0].PublicKey = "modified"
	if verified.Public().Keys[0].PublicKey == "modified" {
		t.Fatal("public view aliases verified state")
	}
}

func TestVerifyRequiresTrustedBookRootPurposeAndValidity(t *testing.T) {
	root := rootFixture(t, 2)
	_, signed, _ := verifiedFixture(t, root, fixtureBook)
	for name, mutate := range map[string]func(*VerificationContext){
		"wrong book":       func(c *VerificationContext) { c.ExpectedBookID = strings.Repeat("b", 64) },
		"wrong node":       func(c *VerificationContext) { c.ExpectedNodeID = rootFixture(t, 3).NodeID() },
		"wrong root":       func(c *VerificationContext) { c.TrustedRoot = rootFixture(t, 3).Public() },
		"no time":          func(c *VerificationContext) { c.Now = time.Time{} },
		"before validity":  func(c *VerificationContext) { c.Now = fixtureNow.Add(-2 * time.Minute) },
		"at expiry":        func(c *VerificationContext) { c.Now = fixtureNow.Add(time.Hour) },
		"keyset revoked":   func(c *VerificationContext) { c.KeySetRevoked = true },
		"exchange revoked": func(c *VerificationContext) { c.RevokedKeyIDs = map[string]bool{signed.Public().Keys[0].KeyID: true} },
	} {
		t.Run(name, func(t *testing.T) {
			context := contextFixture(root, fixtureBook)
			mutate(&context)
			if _, err := Verify(signed.Bytes(), context); err == nil {
				t.Fatal("untrusted context accepted")
			}
		})
	}
	wrongPurpose := resignFixture(t, root, signed.Public(), identity.SignaturePurposeIdentityProof)
	if _, err := Verify(wrongPurpose, contextFixture(root, fixtureBook)); !errors.Is(err, ErrSignature) {
		t.Fatal("identity proof signature substituted for keyset signature")
	}
	if _, err := Verify(signed.Bytes(), VerificationContext{}); err == nil {
		t.Fatal("record self-authorized without trusted root")
	}
}

func TestVerifyRejectsRollbackForkSkippedEpochAndWrongPredecessor(t *testing.T) {
	root := rootFixture(t, 4)
	_, first, _ := verifiedFixture(t, root, fixtureBook)
	context := contextFixture(root, fixtureBook)
	context.AcceptedEpoch = 1
	context.AcceptedDigest = first.Digest()
	if _, err := Verify(first.Bytes(), context); err != nil {
		t.Fatal("exact accepted replay failed")
	}
	_, second, err := Generate(root, generationFixture(fixtureBook, 2, first.Digest()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(second.Bytes(), context); err != nil {
		t.Fatal("linked next epoch failed")
	}
	_, fork, err := Generate(root, generationFixture(fixtureBook, 1, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(fork.Bytes(), context); !errors.Is(err, ErrTransition) {
		t.Fatal("same-epoch fork accepted")
	}
	_, skipped, err := Generate(root, generationFixture(fixtureBook, 3, first.Digest()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(skipped.Bytes(), context); !errors.Is(err, ErrTransition) {
		t.Fatal("unverified intermediate epoch skipped")
	}
	_, broken, err := Generate(root, generationFixture(fixtureBook, 2, strings.Repeat("c", 64)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(broken.Bytes(), context); !errors.Is(err, ErrTransition) {
		t.Fatal("wrong predecessor accepted")
	}
	context.AcceptedEpoch = 2
	context.AcceptedDigest = second.Digest()
	if _, err := Verify(first.Bytes(), context); !errors.Is(err, ErrTransition) {
		t.Fatal("epoch rollback accepted")
	}
}

func TestKeySetStrictWireAndPurposeSchema(t *testing.T) {
	root := rootFixture(t, 5)
	_, signed, _ := verifiedFixture(t, root, fixtureBook)
	raw := signed.Bytes()
	for name, invalid := range map[string][]byte{
		"whitespace":     append([]byte(" "), raw...),
		"duplicate":      bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"case alias":     bytes.Replace(raw, []byte(`"book_id"`), []byte(`"Book_ID"`), 1),
		"unknown":        append([]byte(`{"unknown":1,`), raw[1:]...),
		"floating epoch": bytes.Replace(raw, []byte(`"keyset_epoch":1`), []byte(`"keyset_epoch":1.0`), 1),
		"null":           bytes.Replace(raw, []byte(`"previous_keyset_digest":""`), []byte(`"previous_keyset_digest":null`), 1),
		"trailing value": append(append([]byte{}, raw...), []byte(`{}`)...),
		"oversized":      bytes.Repeat([]byte("x"), maxWireBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(invalid, contextFixture(root, fixtureBook)); err == nil {
				t.Fatal("ambiguous keyset wire accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*PublicKeySet){
		"unknown suite":            func(set *PublicKeySet) { set.Suite = "other" },
		"unknown purpose":          func(set *PublicKeySet) { set.Keys[0].Purpose = "record-signing" },
		"wrong algorithm":          func(set *PublicKeySet) { set.Keys[0].Algorithm = "ed25519" },
		"duplicate public":         func(set *PublicKeySet) { set.Keys[1].PublicKey = set.Keys[2].PublicKey },
		"mislabeled key id":        func(set *PublicKeySet) { set.Keys[0].KeyID = set.Keys[1].KeyID },
		"key outside set validity": func(set *PublicKeySet) { set.Keys[0].ExpiresAt++ },
		"zero exchange": func(set *PublicKeySet) {
			key := &set.Keys[0]
			key.PublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			key.KeyID = operationalKeyID(set.BookID, set.NodeID, set.Epoch, key.Purpose, key.Algorithm, key.PublicKey)
		},
	} {
		t.Run(name, func(t *testing.T) {
			set := signed.Public()
			mutate(&set)
			wire := resignFixture(t, root, set, SignaturePurpose)
			if _, err := Verify(wire, contextFixture(root, fixtureBook)); err == nil {
				t.Fatal("root signature bypassed keyset purpose/schema validation")
			}
		})
	}
	if len(signed.wire.RootSignature) == 0 || len(signed.Public().Keys) != 3 || ed25519.SignatureSize != 64 {
		t.Fatal("unexpected keyset suite")
	}
}
