package realmkey

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

type testNode struct {
	id        identity.NodeID
	recipient RecipientKey
}

func newTestNode(t *testing.T) testNode {
	t.Helper()
	seed, err := identity.GenerateNodeSeed()
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := DeriveRecipientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return testNode{id: root.NodeID(), recipient: recipient}
}

func deliveryContext(id realm.RealmID, epoch realm.Epoch, recipient identity.NodeID, digest byte) DeliveryContext {
	ctx := DeliveryContext{Realm: id, Epoch: epoch, Recipient: recipient}
	ctx.HeaderDigest[0] = digest
	return ctx
}

func TestRecipientKeyIsDeterministicPerSeed(t *testing.T) {
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{7}, identity.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	first, err := DeriveRecipientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	second, err := DeriveRecipientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if first.Public() != second.Public() || first.IsZero() {
		t.Fatal("recipient key is not a function of the seed")
	}
	if newTestNode(t).recipient.Public() == first.Public() {
		t.Fatal("two seeds share a recipient key")
	}
	if _, err := DeriveRecipientKey(identity.NodeSeed{}); err == nil {
		t.Fatal("zero seed derived a recipient key")
	}
}

func TestSealedKeyOpensOnlyForItsRecipientAndContext(t *testing.T) {
	alice, bob := newTestNode(t), newTestNode(t)
	id := testRealmID(1)
	key := mustGenerate(t)
	ctx := deliveryContext(id, 4, alice.id, 1)
	sealed, err := SealKey(alice.recipient.Public(), ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealedKeySize || bytes.Contains(sealed, key.Bytes()) {
		t.Fatalf("sealed copy is %d bytes or carries the key in clear", len(sealed))
	}
	opened, err := OpenKey(alice.recipient, ctx, sealed)
	if err != nil || !opened.Equal(key) {
		t.Fatalf("recipient cannot open its copy: %v", err)
	}
	// Two seals of the same key differ (fresh ephemeral key each time).
	again, err := SealKey(alice.recipient.Public(), ctx, key)
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatal("sealing is deterministic")
	}

	mismatches := map[string]func() (RecipientKey, DeliveryContext, []byte){
		"other recipient key": func() (RecipientKey, DeliveryContext, []byte) { return bob.recipient, ctx, sealed },
		"copy moved to bob": func() (RecipientKey, DeliveryContext, []byte) {
			return bob.recipient, deliveryContext(id, 4, bob.id, 1), sealed
		},
		"other realm": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, deliveryContext(testRealmID(2), 4, alice.id, 1), sealed
		},
		"other epoch": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, deliveryContext(id, 5, alice.id, 1), sealed
		},
		"other record": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, deliveryContext(id, 4, alice.id, 2), sealed
		},
		"named for bob": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, deliveryContext(id, 4, bob.id, 1), sealed
		},
		"truncated": func() (RecipientKey, DeliveryContext, []byte) { return alice.recipient, ctx, sealed[:len(sealed)-1] },
		"extended": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, ctx, append(bytes.Clone(sealed), 0)
		},
		"zero recipient": func() (RecipientKey, DeliveryContext, []byte) { return RecipientKey{}, ctx, sealed },
		"bad context": func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, DeliveryContext{Realm: "x", Epoch: 4, Recipient: alice.id}, sealed
		},
	}
	for index := range sealed {
		tampered := bytes.Clone(sealed)
		tampered[index] ^= 0x01
		mismatches["flipped byte "+hex.EncodeToString([]byte{byte(index)})] = func() (RecipientKey, DeliveryContext, []byte) {
			return alice.recipient, ctx, tampered
		}
	}
	for name, mismatch := range mismatches {
		recipient, context, copyBytes := mismatch()
		if got, err := OpenKey(recipient, context, copyBytes); !errors.Is(err, ErrOpen) || !got.IsZero() {
			t.Errorf("%s: opened (%v)", name, err)
		}
	}
}

func TestSealKeyRejectsInvalidInput(t *testing.T) {
	alice := newTestNode(t)
	ctx := deliveryContext(testRealmID(1), 2, alice.id, 0)
	if _, err := SealKey(alice.recipient.Public(), ctx, Key{}); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("zero key: %v", err)
	}
	if _, err := SealKey(alice.recipient.Public(), DeliveryContext{Realm: testRealmID(1), Recipient: alice.id}, mustGenerate(t)); err == nil {
		t.Error("epoch 0 accepted")
	}
	if _, err := SealKey(alice.recipient.Public(), DeliveryContext{Realm: testRealmID(1), Epoch: 2, Recipient: "nobody"}, mustGenerate(t)); err == nil {
		t.Error("non-canonical recipient accepted")
	}
	// The all-zero point is a low-order X25519 key; HPKE must refuse it.
	if _, err := SealKey(RecipientPublicKey{}, ctx, mustGenerate(t)); err == nil {
		t.Error("sealed to the all-zero public key")
	}
}

// A kicked node holds the old key and the whole record, but no copy is sealed
// to it, so it cannot open any of them (11 §10.3, §16).
func TestKickedNodeCannotOpenAnyCopy(t *testing.T) {
	members := []testNode{newTestNode(t), newTestNode(t), newTestNode(t)}
	kicked := newTestNode(t)
	key := mustGenerate(t)
	id := testRealmID(1)
	var copies [][]byte
	for _, member := range members {
		sealed, err := SealKey(member.recipient.Public(), deliveryContext(id, 9, member.id, 3), key)
		if err != nil {
			t.Fatal(err)
		}
		copies = append(copies, sealed)
	}
	for index, sealed := range copies {
		for _, ctx := range []DeliveryContext{deliveryContext(id, 9, members[index].id, 3), deliveryContext(id, 9, kicked.id, 3)} {
			if _, err := OpenKey(kicked.recipient, ctx, sealed); !errors.Is(err, ErrOpen) {
				t.Fatalf("kicked node opened copy %d", index)
			}
		}
	}
}

func TestGrantWrapRoundTripAndBinding(t *testing.T) {
	ancestor, grantee := testRealmID(1), testRealmID(2)
	ancestorRoot := mustRoot(t, mustGenerate(t), ancestor, 3)
	granteeKey := mustGenerate(t)
	granteeRoot := mustRoot(t, granteeKey, grantee, 5)
	grant, err := ancestorRoot.ForwardGrant(grantee, 5)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := WrapGrant(granteeRoot, grant)
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped.Ciphertext) != WrappedGrantSize || bytes.Contains(wrapped.Ciphertext, grant.value.bytes()) {
		t.Fatal("wrapped grant has the wrong size or carries the grant in clear")
	}
	if wrapped.Ancestor != ancestor || wrapped.AncestorEpoch != 3 || wrapped.Grantee != grantee || wrapped.GranteeEpoch != 5 {
		t.Fatalf("wrapped header %+v", wrapped)
	}
	// The record payload is public JSON and round-trips.
	payload, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	var decoded WrappedGrant
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	unwrapped, err := UnwrapGrant(granteeRoot, decoded)
	if err != nil || !unwrapped.Equal(grant) {
		t.Fatalf("unwrap: %v", err)
	}
	// Both sides derive the same grant account from it.
	target := InboundTarget{Node: testNodeID("ancestor node"), InboundID: "node-in", Protocol: ProtocolTrojan}
	if credentialHex(mustCredential(t, unwrapped, target)) != credentialHex(mustCredential(t, grant, target)) {
		t.Fatal("unwrapped grant derives a different account")
	}

	otherEpochRoot := mustRoot(t, granteeKey, grantee, 6)
	kickedRoot := mustRoot(t, mustGenerate(t), grantee, 5) // a key the grantee no longer uses
	mismatches := map[string]func() (Root, WrappedGrant){
		"next grantee epoch": func() (Root, WrappedGrant) { return otherEpochRoot, wrapped },
		"wrong grantee key":  func() (Root, WrappedGrant) { return kickedRoot, wrapped },
		"ancestor root":      func() (Root, WrappedGrant) { return ancestorRoot, wrapped },
		"relabelled ancestor epoch": func() (Root, WrappedGrant) {
			w := wrapped
			w.AncestorEpoch = 4
			return granteeRoot, w
		},
		"relabelled ancestor": func() (Root, WrappedGrant) {
			w := wrapped
			w.Ancestor = testRealmID(3)
			return granteeRoot, w
		},
		"self grant": func() (Root, WrappedGrant) {
			w := wrapped
			w.Ancestor = grantee
			return granteeRoot, w
		},
		"short": func() (Root, WrappedGrant) {
			w := wrapped
			w.Ciphertext = w.Ciphertext[:WrappedGrantSize-1]
			return granteeRoot, w
		},
		"zero root": func() (Root, WrappedGrant) { return Root{}, wrapped },
	}
	for index := range wrapped.Ciphertext {
		w := wrapped
		w.Ciphertext = bytes.Clone(wrapped.Ciphertext)
		w.Ciphertext[index] ^= 0x80
		mismatches["flipped byte "+hex.EncodeToString([]byte{byte(index)})] = func() (Root, WrappedGrant) { return granteeRoot, w }
	}
	for name, mismatch := range mismatches {
		root, w := mismatch()
		if got, err := UnwrapGrant(root, w); !errors.Is(err, ErrOpen) || !got.IsZero() {
			t.Errorf("%s: unwrapped (%v)", name, err)
		}
	}

	if _, err := WrapGrant(otherEpochRoot, grant); err == nil {
		t.Error("wrapped under a root of another grantee epoch")
	}
	if _, err := WrapGrant(granteeRoot, Grant{}); !errors.Is(err, ErrInvalidKey) {
		t.Error("wrapped a zero grant")
	}
}

// A grant wrapped by an earlier build must keep opening: the wrap key and AAD
// are pinned by the independent vectors, and this frozen ciphertext pins the
// AES-256-GCM layout (nonce ‖ ciphertext ‖ tag).
func TestFrozenWrappedGrantOpens(t *testing.T) {
	_, granteeRoot := katRoots(t)
	wrapped := WrappedGrant{
		Ancestor: katRealm, AncestorEpoch: katEpoch, Grantee: katGrantee, GranteeEpoch: katGranteeEp,
		Ciphertext: mustHex(t, frozenWrappedGrant),
	}
	grant, err := UnwrapGrant(granteeRoot, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(grant.value.bytes()); got != katGrant {
		t.Fatalf("frozen wrapped grant opened to %s, want %s", got, katGrant)
	}
}

const frozenWrappedGrant = "e941dc0bdacbaf3b54a2b1cd140a90e8c8a1314f7b3b7cc2749e4c695e92da409a870ac7add903bf3d8d10a0be84d39a82f8cdd2f694f308b3484631"

// Known answers for delivery (see kat_test.go for provenance).
const (
	katGrantWrapAAD    = "0010101112131415161718191a1b1c1d1e1f000800000000000000070010202122232425262728292a2b2c2d2e2f00080000000000000003"
	katRecipientIKM    = "4237e0f9eed1e4649b39146ee315592d111f53c8e0177a6c850e2ff1717dd544"
	katRecipientPublic = "abc5a29961ede8c142f812517192c62a7108aa19eb0e4abad58a328ceac8be16"
	katDeliveryInfo    = "78746965722f76332f7265616c6d2d6b65792d64656c6976657279000010101112131415161718191a1b1c1d1e1f00080000000000000008004578746965722d76322d656432353531392d61657870686334736568356d7863797a6772746737736b64636134786e6e6d6272737374646e6c686133703364706a7536696a710020808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
)

func TestKnownAnswerGrantWrapAAD(t *testing.T) {
	aad, err := WrappedGrant{Ancestor: katRealm, AncestorEpoch: katEpoch, Grantee: katGrantee, GranteeEpoch: katGranteeEp}.aad()
	if err != nil || hex.EncodeToString(aad) != katGrantWrapAAD {
		t.Errorf("grant wrap AAD = %x, %v", aad, err)
	}
}

func TestKnownAnswerDeliveryInfo(t *testing.T) {
	var digest [32]byte
	copy(digest[:], sequence(0x80, 32))
	info, err := DeliveryContext{Realm: katRealm, Epoch: katEpoch + 1, Recipient: katTarget, HeaderDigest: digest}.info()
	if err != nil || hex.EncodeToString(info) != katDeliveryInfo {
		t.Fatalf("delivery info = %x, %v", info, err)
	}
}

func TestKnownAnswerRecipientKey(t *testing.T) {
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{0x41}, identity.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	key, err := DeriveRecipientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key.ikm.bytes()); got != katRecipientIKM {
		t.Errorf("recipient IKM = %s, want %s", got, katRecipientIKM)
	}
	public := key.Public()
	if got := hex.EncodeToString(public[:]); got != katRecipientPublic {
		t.Errorf("recipient public key = %s, want %s", got, katRecipientPublic)
	}
}

// TestHPKESuiteMatchesRFC9180 checks the delivery suite against the public
// RFC 9180 vector for base mode, DHKEM(X25519), HKDF-SHA256 and
// ChaCha20-Poly1305 (Appendix A.2.1, as shipped in Go's crypto/hpke test
// data): DeriveKeyPair reproduces the recipient key, and the recipient
// context set up from the vector's encapsulated key reproduces the vector's
// accumulated exports, which covers decapsulation and the key schedule.
func TestHPKESuiteMatchesRFC9180(t *testing.T) {
	ikmR := mustHex(t, "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")
	private, err := deliveryKEM.DeriveKeyPair(ikmR)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(private.PublicKey().Bytes()); got != "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a" {
		t.Fatalf("pkRm = %s", got)
	}
	if deliveryKEM.ID() != 0x0020 || deliveryKDF.ID() != 0x0001 || deliveryAEAD.ID() != 0x0003 {
		t.Fatalf("suite IDs %#x/%#x/%#x", deliveryKEM.ID(), deliveryKDF.ID(), deliveryAEAD.ID())
	}
	enc := mustHex(t, "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
	info := mustHex(t, "4f6465206f6e2061204772656369616e2055726e")
	recipient, err := hpke.NewRecipient(enc, private, deliveryKDF, deliveryAEAD, info)
	if err != nil {
		t.Fatal(err)
	}
	source, sink := sha3.NewSHAKE128(), sha3.NewSHAKE128()
	for length := range 1000 {
		var size [1]byte
		_, _ = source.Read(size[:])
		context := make([]byte, size[0])
		_, _ = source.Read(context)
		value, err := recipient.Export(string(context), length)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sink.Write(value)
	}
	accumulated := make([]byte, 16)
	_, _ = sink.Read(accumulated)
	if got := hex.EncodeToString(accumulated); got != "54e2189c04100b583c84452f94eb9a4a" {
		t.Fatalf("accumulated exports = %s", got)
	}
}
