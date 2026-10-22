package realmkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
)

func testRealmID(n byte) realm.RealmID {
	var raw [realm.RealmIDSize]byte
	for i := range raw {
		raw[i] = n ^ byte(i*7)
	}
	return encodeRealmID(raw)
}

func testNodeID(name string) identity.NodeID {
	sum := sha256.Sum256([]byte(name))
	return identity.NodeID(identity.NodeIDPrefix + strings.ToLower(realmIDEncoding.EncodeToString(sum[:])))
}

func mustGenerate(t *testing.T) Key {
	t.Helper()
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustRoot(t *testing.T, key Key, id realm.RealmID, epoch realm.Epoch) Root {
	t.Helper()
	root, err := DeriveRoot(key, id, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func mustCredential(t *testing.T, source CredentialSource, target InboundTarget) InboundCredential {
	t.Helper()
	credential, err := DeriveInboundCredential(source, target)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func credentialHex(c InboundCredential) string { return hex.EncodeToString(c.value.bytes()) }

func TestGeneratedKeysAreFreshAndValid(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		key := mustGenerate(t)
		if key.IsZero() || len(key.Bytes()) != KeySize {
			t.Fatal("generated key is empty")
		}
		text := hex.EncodeToString(key.Bytes())
		if seen[text] {
			t.Fatal("GenerateKey repeated a key")
		}
		seen[text] = true
	}
	for _, raw := range [][]byte{nil, make([]byte, KeySize), make([]byte, KeySize-1), make([]byte, KeySize+1)} {
		if _, err := NewKey(raw); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("NewKey(%d bytes, zero) accepted", len(raw))
		}
	}
	var zero Key
	if !zero.IsZero() || zero.Bytes() != nil || !zero.Equal(Key{}) || zero.Equal(mustGenerate(t)) {
		t.Fatal("zero Key behaves as a key")
	}
	key := mustGenerate(t)
	copyKey, _ := NewKey(key.Bytes())
	if !key.Equal(copyKey) || key.Equal(mustGenerate(t)) {
		t.Fatal("Key.Equal is wrong")
	}
	// Bytes is a copy: changing it leaves the key alone.
	raw := key.Bytes()
	raw[0] ^= 0xff
	if !key.Equal(copyKey) {
		t.Fatal("Bytes exposed the key's own storage")
	}
}

// TestDerivationsNeverCollide is the property test of 11 §16: outputs differ
// across realm, epoch, target, inbound, protocol, label and source, and a
// grant changes with either epoch.
func TestDerivationsNeverCollide(t *testing.T) {
	key, otherKey := mustGenerate(t), mustGenerate(t)
	realms := []realm.RealmID{testRealmID(1), testRealmID(2)}
	epochs := []realm.Epoch{1, 2, 1 << 40}
	nodes := []identity.NodeID{testNodeID("a"), testNodeID("b")}
	inbounds := []string{"in-1", "in-2", "in-10"}
	protocols := []Protocol{ProtocolVLESS, ProtocolVMess, ProtocolTrojan, ProtocolHysteria2}

	seen := map[string]string{}
	record := func(name string, value []byte) {
		t.Helper()
		text := hex.EncodeToString(value)
		if previous, exists := seen[text]; exists {
			t.Fatalf("%s collides with %s", name, previous)
		}
		seen[text] = name
	}
	for keyIndex, k := range []Key{key, otherKey} {
		for _, id := range realms {
			for _, epoch := range epochs {
				root := mustRoot(t, k, id, epoch)
				where := fmt.Sprintf("K%d/%s/%d", keyIndex, id, epoch)
				record("root "+where, root.value.bytes())
				fingerprint, _ := root.Fingerprint()
				record("fingerprint "+where, fingerprint[:])
				directory, _ := root.DirectoryKey()
				record("directory "+where, directory.value.bytes())
				wrap, _ := root.grantWrapKey(testRealmID(9), 1)
				record("wrap "+where, wrap.bytes())
				for _, grantee := range []realm.RealmID{testRealmID(3), testRealmID(4)} {
					for _, granteeEpoch := range epochs {
						grant, err := root.ForwardGrant(grantee, granteeEpoch)
						if err != nil {
							t.Fatal(err)
						}
						grantWhere := fmt.Sprintf("%s→%s/%d", where, grantee, granteeEpoch)
						record("grant "+grantWhere, grant.value.bytes())
						for _, node := range nodes {
							credential := mustCredential(t, grant, InboundTarget{Node: node, InboundID: "in-1", Protocol: ProtocolVLESS})
							record("cred_grant "+grantWhere+"/"+string(node), credential.value.bytes())
						}
					}
				}
				for _, node := range nodes {
					for _, inbound := range inbounds {
						for _, protocol := range protocols {
							credential := mustCredential(t, root, InboundTarget{Node: node, InboundID: inbound, Protocol: protocol})
							record(fmt.Sprintf("cred_realm %s/%s/%s/%s", where, node, inbound, protocol), credential.value.bytes())
						}
					}
				}
			}
		}
	}
}

// Length prefixes keep field boundaries: shifting bytes between the inbound
// ID and the protocol, or between target and inbound, changes the output.
func TestFramingKeepsFieldBoundaries(t *testing.T) {
	a, err := frame("l", []byte("ab"), []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := frame("l", []byte("a"), []byte("bc"))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) == string(b) {
		t.Fatal("frame is ambiguous across field boundaries")
	}
	if _, err := frame("l", make([]byte, 1<<16)); err == nil {
		t.Fatal("frame accepted a field longer than its uint16 prefix")
	}
	for _, label := range []string{labelRealmRoot, labelCredRealm, labelCredGrant, labelForwardGrant, labelGrantWrap, labelDirectoryKey, labelFingerprint, labelKeyDelivery, labelTokenCheck} {
		if strings.ContainsRune(label, 0) || !strings.HasPrefix(label, "xtier/v3/") {
			t.Errorf("label %q breaks the label rules of 11 §4.3", label)
		}
	}
}

func TestCredentialPrincipalsAndEncodings(t *testing.T) {
	id, grantee := testRealmID(1), testRealmID(2)
	root := mustRoot(t, mustGenerate(t), id, 5)
	grant, err := root.ForwardGrant(grantee, 9)
	if err != nil {
		t.Fatal(err)
	}
	target := InboundTarget{Node: testNodeID("t"), InboundID: "node-in", Protocol: ProtocolVLESS}

	realmAccount := mustCredential(t, root, target)
	want := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: 5, Tier: realm.TierFullControl}
	if realmAccount.Principal() != want || realmAccount.Target() != target {
		t.Fatalf("realm principal %+v", realmAccount.Principal())
	}
	grantAccount := mustCredential(t, &grant, target)
	wantGrant := realm.Principal{
		Class: realm.ClassGrant, Tree: realm.TreeOf(id), Realm: id, Grantee: grantee,
		Epoch: 5, GranteeEpoch: 9, Tier: realm.TierDirectForward,
	}
	if grantAccount.Principal() != wantGrant {
		t.Fatalf("grant principal %+v", grantAccount.Principal())
	}
	if credentialHex(realmAccount) == credentialHex(grantAccount) {
		t.Fatal("cred_grant equals cred_realm")
	}
	for _, principal := range []realm.Principal{realmAccount.Principal(), grantAccount.Principal()} {
		if err := principal.Validate(); err != nil && !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("credential principal %+v fails Validate: %v", principal, err)
		}
	}

	var uuid string
	if err := realmAccount.WithUUID(func(text string) error { uuid = text; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(uuid) != 36 || uuid[14] != '8' || !strings.ContainsRune("89ab", rune(uuid[19])) || strings.ToLower(uuid) != uuid {
		t.Fatalf("UUID %s lacks the version 8 / RFC 9562 variant form", uuid)
	}
	if _, err := xraycredential.VLESSKey(uuid); err != nil {
		t.Fatalf("derived UUID is not canonical for Xray: %v", err)
	}
	if err := realmAccount.WithPassword(func(string) error { return nil }); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("VLESS WithPassword: %v", err)
	}

	trojan := mustCredential(t, root, InboundTarget{Node: target.Node, InboundID: "node-in", Protocol: ProtocolTrojan})
	var password string
	if err := trojan.WithPassword(func(text string) error { password = text; return nil }); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(password)
	if len(password) != 43 || err != nil || hex.EncodeToString(raw) != credentialHex(trojan) {
		t.Fatalf("password %q is not unpadded base64url of the credential", password)
	}
	if err := trojan.WithUUID(func(string) error { return nil }); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("Trojan WithUUID: %v", err)
	}
	consumeErr := errors.New("consumer failed")
	if err := trojan.WithAccount(func(string) error { return consumeErr }); !errors.Is(err, consumeErr) {
		t.Fatalf("consumer error lost: %v", err)
	}
	var zero InboundCredential
	if err := zero.WithAccount(func(string) error { return nil }); !errors.Is(err, ErrInvalidCredential) || !zero.IsZero() {
		t.Fatalf("zero credential: %v", err)
	}
	if err := realmAccount.WithUUID(nil); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("nil consumer: %v", err)
	}
}

func TestDerivationRejectsInvalidInputs(t *testing.T) {
	key := mustGenerate(t)
	id := testRealmID(1)
	if _, err := DeriveRoot(Key{}, id, 1); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("zero key: %v", err)
	}
	if _, err := DeriveRoot(key, "realm-nope", 1); !errors.Is(err, realm.ErrInvalidRealmID) {
		t.Errorf("bad realm ID: %v", err)
	}
	if _, err := DeriveRoot(key, id, 0); err == nil {
		t.Error("epoch 0 accepted")
	}
	root := mustRoot(t, key, id, 1)
	if _, err := root.ForwardGrant(id, 1); err == nil {
		t.Error("a realm granted to itself")
	}
	if _, err := root.ForwardGrant(testRealmID(2), 0); err == nil {
		t.Error("grant at epoch 0 accepted")
	}
	var zeroRoot Root
	if _, err := zeroRoot.Fingerprint(); !errors.Is(err, ErrInvalidKey) {
		t.Error("zero root has a fingerprint")
	}
	if _, err := zeroRoot.DirectoryKey(); !errors.Is(err, ErrInvalidKey) {
		t.Error("zero root has a directory key")
	}
	if _, err := zeroRoot.ForwardGrant(testRealmID(2), 1); !errors.Is(err, ErrInvalidKey) {
		t.Error("zero root issued a grant")
	}
	var zeroDirectory DirectoryKey
	if _, err := zeroDirectory.MAC([]byte("x")); !errors.Is(err, ErrInvalidKey) || zeroDirectory.Verify([]byte("x"), make([]byte, 32)) {
		t.Error("zero directory key MACs")
	}

	good := InboundTarget{Node: testNodeID("t"), InboundID: "node-in", Protocol: ProtocolVLESS}
	for name, target := range map[string]InboundTarget{
		"legacy node":     {Node: "node-0123456789abcdef0123456789abcdef", InboundID: "node-in", Protocol: ProtocolVLESS},
		"upper node":      {Node: identity.NodeID(strings.ToUpper(string(good.Node))), InboundID: "node-in", Protocol: ProtocolVLESS},
		"empty inbound":   {Node: good.Node, Protocol: ProtocolVLESS},
		"inbound w/ NUL":  {Node: good.Node, InboundID: "in\x00", Protocol: ProtocolVLESS},
		"long inbound":    {Node: good.Node, InboundID: strings.Repeat("a", 65), Protocol: ProtocolVLESS},
		"shadowsocks":     {Node: good.Node, InboundID: "node-in", Protocol: "shadowsocks-2022"},
		"wireguard":       {Node: good.Node, InboundID: "node-in", Protocol: "wireguard"},
		"upper protocol":  {Node: good.Node, InboundID: "node-in", Protocol: "VLESS"},
		"hysteria v1 tag": {Node: good.Node, InboundID: "node-in", Protocol: "hysteria"},
	} {
		if _, err := DeriveInboundCredential(root, target); err == nil {
			t.Errorf("%s: derivation accepted", name)
		}
	}
	var nilRoot *Root
	var nilGrant *Grant
	for name, source := range map[string]CredentialSource{
		"nil interface": nil, "nil *Root": nilRoot, "nil *Grant": nilGrant, "zero Root": Root{}, "zero Grant": Grant{},
	} {
		if _, err := DeriveInboundCredential(source, good); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Derived accounts of one realm on one inbound never collide in Xray's eyes,
// across many targets and grants; this is the check WP2.4's compiler runs.
func TestDerivedAccountsDoNotCollideForXray(t *testing.T) {
	root := mustRoot(t, mustGenerate(t), testRealmID(1), 1)
	for _, protocol := range []Protocol{ProtocolVLESS, ProtocolVMess, ProtocolTrojan, ProtocolHysteria2} {
		set, err := xraycredential.NewCollisionSet(string(protocol))
		if err != nil {
			t.Fatal(err)
		}
		for n := range 200 {
			var source CredentialSource = root
			if n%2 == 1 {
				grant, err := root.ForwardGrant(testRealmID(byte(2+n)), realm.Epoch(1+n))
				if err != nil {
					t.Fatal(err)
				}
				source = grant
			}
			credential := mustCredential(t, source, InboundTarget{Node: testNodeID("t"), InboundID: fmt.Sprintf("in-%d", n), Protocol: protocol})
			if err := credential.WithAccount(func(account string) error { return set.Add(fmt.Sprint(n), account) }); err != nil {
				t.Fatalf("%s account %d: %v", protocol, n, err)
			}
		}
	}
}
