package realmkey

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// Known-answer vectors for the frozen label table (11 §4.3, §16). They were
// computed by an independent implementation written from the plan text with
// the Python standard library (HKDF per RFC 5869, the length-prefixed info
// framing of 11 §4.1, the encodings of 11 §8.1, DHKEM(X25519) DeriveKeyPair
// per RFC 9180 §7.1.3 and X25519 per RFC 7748), not by this package:
// testdata/kat_vectors.py, run with "python -I". Any change here changes
// every credential of every realm.
//
// Inputs: K = 00..1f, R = 10..1f at epoch 7, Z = 20..2f at epoch 3 with
// K(Z) = 40..5f, T = NodeID over SHA-256("target node"), i = "node-in", and
// NodeSeed = 41 repeated.
const (
	katRealm     = "realm-caireeyuculbogazdinryhi6d4"
	katGrantee   = "realm-eaqseizeeutcokbjfivsyljof4"
	katTarget    = "xtier-v2-ed25519-aexphc4seh5mxcyzgrtg7skdca4xnnmbrsstdnlha3p3dpju6ijq"
	katInbound   = "node-in"
	katEpoch     = realm.Epoch(7)
	katGranteeEp = realm.Epoch(3)

	katRoot            = "fde843da67406eebd1eebce0d05a38680623738910be5d82dc1c7083a5b37867"
	katFingerprint     = "33d282027c760829bbec"
	katFingerprintText = "gpjieat4oyecto7m"
	katDirectoryKey    = "e31e4767136600067b8acd94ad47440a77076e553fd78ea2ea772317d6eac24f"
	katDirectoryMAC    = "e3b00348cc1a26487b98f4ab061f9aa45b830c8bfcf1784e8f18599dfec9ab36"
	katGrant           = "33e21a0c974fea79c213d5b8ed77b49351db4fa568eb5853cb245e9ddfd826f2"
	katGranteeRoot     = "4beda30810fb26a707d5ccbf342babe20324f2e660d307462b8d388adf094721"
	katGrantWrap       = "f7555891d4590b850456cd6d13a90f7e17f1d5c0a42fea11e1354d06b7c8ed83"
)

var katCredentials = []struct {
	grant    bool
	protocol Protocol
	raw      string
	account  string
}{
	{false, ProtocolVLESS, "dd581c7d259ae94cbb4ec80aebbbc50820d7e13927e14250de5fb2c60046e229", "dd581c7d-259a-894c-bb4e-c80aebbbc508"},
	{false, ProtocolVMess, "4e4ebf30ff2ea7f1d2bb8ebc8bc988c02932a789e84194dbdd02525e4cdd9816", "4e4ebf30-ff2e-87f1-92bb-8ebc8bc988c0"},
	{false, ProtocolTrojan, "5fd5098fd176fe3094207c94c7e402621614501f8d083770fbb64358d3701ef6", "X9UJj9F2_jCUIHyUx-QCYhYUUB-NCDdw-7ZDWNNwHvY"},
	{false, ProtocolHysteria2, "c7592a574ab1e864df919ecacf6c3ba039cee1f98f6e4f6ef34e537f0d58db04", "x1kqV0qx6GTfkZ7Kz2w7oDnO4fmPbk9u805Tfw1Y2wQ"},
	{true, ProtocolVLESS, "4dd9deb7a278eee8650d1483ee4711ebf876de1c26948e9315d72574a4813e4b", "4dd9deb7-a278-8ee8-a50d-1483ee4711eb"},
	{true, ProtocolTrojan, "dbc8737efe1073204202a2399bc408a03bbd0f896397ada8ba10ae6c1b29c801", "28hzfv4QcyBCAqI5m8QIoDu9D4ljl62ouhCubBspyAE"},
}

func sequence(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func katKey(t *testing.T, start byte) Key {
	t.Helper()
	key, err := NewKey(sequence(start, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func katRoots(t *testing.T) (Root, Root) {
	t.Helper()
	root, err := DeriveRoot(katKey(t, 0x00), katRealm, katEpoch)
	if err != nil {
		t.Fatal(err)
	}
	granteeRoot, err := DeriveRoot(katKey(t, 0x40), katGrantee, katGranteeEp)
	if err != nil {
		t.Fatal(err)
	}
	return root, granteeRoot
}

func TestKnownAnswerRealmIDs(t *testing.T) {
	var raw [realm.RealmIDSize]byte
	copy(raw[:], sequence(0x10, realm.RealmIDSize))
	if got := encodeRealmID(raw); got != katRealm {
		t.Fatalf("realm ID text %s, want %s", got, katRealm)
	}
	decoded, err := realmIDBytes(katRealm)
	if err != nil || !bytes.Equal(decoded, raw[:]) {
		t.Fatalf("realmIDBytes = %x, %v", decoded, err)
	}
}

func TestKnownAnswerDerivations(t *testing.T) {
	root, granteeRoot := katRoots(t)
	if got := hex.EncodeToString(root.value.bytes()); got != katRoot {
		t.Errorf("root = %s, want %s", got, katRoot)
	}
	fingerprint, err := root.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(fingerprint[:]) != katFingerprint || fingerprint.String() != katFingerprintText {
		t.Errorf("fingerprint = %x / %s", fingerprint[:], fingerprint)
	}
	directory, err := root.DirectoryKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(directory.value.bytes()); got != katDirectoryKey {
		t.Errorf("directory key = %s, want %s", got, katDirectoryKey)
	}
	mac, err := directory.MAC([]byte("canonical record"))
	if err != nil || hex.EncodeToString(mac) != katDirectoryMAC {
		t.Errorf("directory MAC = %x, %v", mac, err)
	}
	if !directory.Verify([]byte("canonical record"), mac) || directory.Verify([]byte("canonical record."), mac) {
		t.Error("directory MAC verification is wrong")
	}
	grant, err := root.ForwardGrant(katGrantee, katGranteeEp)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(grant.value.bytes()); got != katGrant {
		t.Errorf("grant = %s, want %s", got, katGrant)
	}
	if got := hex.EncodeToString(granteeRoot.value.bytes()); got != katGranteeRoot {
		t.Errorf("grantee root = %s, want %s", got, katGranteeRoot)
	}
	wrapKey, err := granteeRoot.grantWrapKey(katRealm, katEpoch)
	if err != nil || hex.EncodeToString(wrapKey.bytes()) != katGrantWrap {
		t.Errorf("grant wrap key = %x, %v", wrapKey.bytes(), err)
	}

	for _, vector := range katCredentials {
		var source CredentialSource = root
		if vector.grant {
			source = grant
		}
		credential, err := DeriveInboundCredential(source, InboundTarget{Node: katTarget, InboundID: katInbound, Protocol: vector.protocol})
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(credential.value.bytes()); got != vector.raw {
			t.Errorf("credential (grant=%v, %s) = %s, want %s", vector.grant, vector.protocol, got, vector.raw)
		}
		var account string
		if err := credential.WithAccount(func(text string) error { account = text; return nil }); err != nil {
			t.Fatal(err)
		}
		if account != vector.account {
			t.Errorf("account (grant=%v, %s) = %s, want %s", vector.grant, vector.protocol, account, vector.account)
		}
	}
}

// TestRealmIDDecodingMatchesRealmPackage keeps the local decoder in step with
// realm.RealmID.Raw once that exists (WP2.2).
func TestRealmIDDecodingMatchesRealmPackage(t *testing.T) {
	probe := realm.RealmID(katRealm)
	if _, err := probe.Raw(); errors.Is(err, errors.ErrUnsupported) {
		t.Skip("realm.RealmID.Raw is not implemented yet")
	}
	cases := []realm.RealmID{
		katRealm, katGrantee, "realm-aaaaaaaaaaaaaaaaaaaaaaaaaa", "realm-77777777777777777777777774",
		"realm-77777777777777777777777777", "REALM-caireeyuculbogazdinryhi6d4", "realm-CAIREEYUCULBOGAZDINRYHI6D4",
		"realm-caireeyuculbogazdinryhi6d", "realm-caireeyuculbogazdinryhi6d4a", "realm-caireeyuculbogazdinryhi6d1",
		"caireeyuculbogazdinryhi6d4", "",
	}
	for _, id := range cases {
		local, localErr := realmIDBytes(id)
		shared, sharedErr := id.Raw()
		if (localErr == nil) != (sharedErr == nil) || (localErr == nil && !bytes.Equal(local, shared[:])) {
			t.Errorf("%q: local %x/%v, realm.Raw %x/%v", id, local, localErr, shared, sharedErr)
		}
	}
}

func TestRealmIDDecodingIsStrict(t *testing.T) {
	for _, id := range []realm.RealmID{
		"realm-77777777777777777777777777", // non-zero trailing bits
		"realm-CAIREEYUCULBOGAZDINRYHI6D4", "REALM-caireeyuculbogazdinryhi6d4",
		"realm-caireeyuculbogazdinryhi6d", "realm-caireeyuculbogazdinryhi6d4a",
		"realm-caireeyuculbogazdinryhi6d1", "realm-caireeyuculbogazdinryhi6\n4", "",
	} {
		if _, err := realmIDBytes(id); !errors.Is(err, realm.ErrInvalidRealmID) {
			t.Errorf("realmIDBytes(%q) accepted a non-canonical ID", id)
		}
	}
	// Every canonical ID round-trips through its raw form.
	for start := 0; start < 256; start += 17 {
		var raw [realm.RealmIDSize]byte
		copy(raw[:], sequence(byte(start), realm.RealmIDSize))
		id := encodeRealmID(raw)
		decoded, err := realmIDBytes(id)
		if err != nil || !bytes.Equal(decoded, raw[:]) {
			t.Fatalf("%s did not round-trip", id)
		}
		if strings.ToUpper(string(id)) == string(id) || len(id) != realm.RealmIDTextLength {
			t.Fatalf("%s is not canonical text", id)
		}
	}
}
