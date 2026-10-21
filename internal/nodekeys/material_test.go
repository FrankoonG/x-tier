package nodekeys

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestSecretMaterialExportIsExplicitAndBoundToVerifiedPublicKeys(t *testing.T) {
	root := rootFixture(t, 6)
	material, _, verified := verifiedFixture(t, root, fixtureBook)
	secret, err := material.ExportForSecretStore()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	restored, err := ImportFromSecretStore(secret, verified)
	if err != nil {
		t.Fatal(err)
	}
	if restored.recordSeed != material.recordSeed || restored.exchangePrivate != material.exchangePrivate || restored.sessionSeed != material.sessionSeed {
		t.Fatal("explicit restore changed secret keys")
	}
	_, _, other := verifiedFixture(t, root, strings.Repeat("b", 64))
	if _, err := ImportFromSecretStore(secret, other); err == nil {
		t.Fatal("secret envelope rebound across book/keyset")
	}
	for _, mutation := range []func(*secretWire){
		func(wire *secretWire) { wire.ExchangePrivate = wire.RecordSeed },
		func(wire *secretWire) { wire.SessionSeed = wire.RecordSeed },
		func(wire *secretWire) { wire.KeySetDigest = strings.Repeat("c", 64) },
		func(wire *secretWire) { wire.Epoch++ },
		func(wire *secretWire) {
			wire.ExchangePrivate = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{77}, 32))
		},
	} {
		var wire secretWire
		_ = json.Unmarshal(secret, &wire)
		mutation(&wire)
		raw, _ := json.Marshal(wire)
		if _, err := ImportFromSecretStore(raw, verified); err == nil {
			t.Fatal("invalid private material matched verified keyset")
		}
		clear(raw)
	}
	duplicate := bytes.Replace(secret, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	defer clear(duplicate)
	if _, err := ImportFromSecretStore(duplicate, verified); err == nil {
		t.Fatal("ambiguous secret envelope accepted")
	}
}

func TestSecretsAndSignersRedactBothPointerAndValueFormatting(t *testing.T) {
	root := rootFixture(t, 7)
	material, signed, verified := verifiedFixture(t, root, fixtureBook)
	signer, err := material.Signer(PurposeRecordSigning, verified, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	leaf := Leaf{initialized: true}
	copy(leaf.value[:], material.exchangePrivate[:])
	for _, value := range []any{material, *material, signer, *signer.(*purposeSigner), leaf, &leaf} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			text := fmt.Sprintf(format, value)
			for _, secret := range [][32]byte{material.recordSeed, material.exchangePrivate, material.sessionSeed} {
				if strings.Contains(text, hex.EncodeToString(secret[:])) || strings.Contains(text, base64.RawURLEncoding.EncodeToString(secret[:])) || strings.Contains(text, fmt.Sprint(secret)) {
					t.Fatal("ordinary formatting disclosed private material")
				}
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("ordinary JSON marshaled secret material")
		}
	}
	public := signed.Bytes()
	for _, secret := range [][32]byte{material.recordSeed, material.exchangePrivate, material.sessionSeed} {
		if bytes.Contains(public, []byte(base64.RawURLEncoding.EncodeToString(secret[:]))) {
			t.Fatal("public keyset contained private seed")
		}
	}
	copyOfLeaf := leaf.Bytes()
	copyOfLeaf[0] ^= 0xff
	if bytes.Equal(copyOfLeaf, leaf.Bytes()) {
		t.Fatal("explicit leaf export aliases secret backing")
	}
}

func TestOperationalSignersRemainPurposeSeparated(t *testing.T) {
	root := rootFixture(t, 8)
	material, _, verified := verifiedFixture(t, root, fixtureBook)
	message := []byte("application-protocol-framed-message")
	record, err := material.Signer(PurposeRecordSigning, verified, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	session, err := material.Signer(PurposeNodeSession, verified, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := record.Sign(nil, message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(record.Public().(ed25519.PublicKey), message, signature) || ed25519.Verify(session.Public().(ed25519.PublicKey), message, signature) {
		t.Fatal("operational signature crossed purpose keys")
	}
	public, err := verified.PublicKeyBytes(PurposeRecordSigning)
	if err != nil || !bytes.Equal(public, record.Public().(ed25519.PublicKey)) {
		t.Fatal("operational signer does not match public certificate")
	}
	if _, err := material.Signer(PurposeKeyAgreement, verified, fixtureNow); err == nil {
		t.Fatal("exchange key exposed as signer")
	}
	if _, err := record.Sign(nil, message, crypto.SHA256); err == nil {
		t.Fatal("unreviewed Ed25519 prehash mode accepted")
	}
	if _, err := material.Signer(PurposeRecordSigning, verified, fixtureNow.Add(2*time.Hour)); err == nil {
		t.Fatal("expired public keyset created signer")
	}
}

func TestNodeSessionSignerWorksWithX509WithoutExposingRoot(t *testing.T) {
	root := rootFixture(t, 13)
	material, _, verified := verifiedFixture(t, root, fixtureBook)
	signer, err := material.Signer(PurposeNodeSession, verified, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := verified.Key(PurposeNodeSession)
	if !ok {
		t.Fatal("missing session public key")
	}
	if verified.Root() != root.Public() {
		t.Fatal("verified root did not retain trusted context identity")
	}
	public, err := verified.PublicKeyBytes(PurposeNodeSession)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: key.KeyID}, NotBefore: fixtureNow.Add(-time.Minute), NotAfter: fixtureNow.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certificate.PublicKey.(ed25519.PublicKey), public) || certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil {
		t.Fatal("session signer failed X509 pure Ed25519 signing")
	}
	first := signer.Public().(ed25519.PublicKey)
	first[0] ^= 0xff
	if bytes.Equal(first, signer.Public().(ed25519.PublicKey)) {
		t.Fatal("crypto.Signer.Public aliases internal key")
	}
	if verified.ValidAt(fixtureNow.Add(time.Hour)) == nil {
		t.Fatal("handshake-time validity did not reject expiry")
	}
}
