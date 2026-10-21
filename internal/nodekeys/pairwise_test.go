package nodekeys

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func bindingFixture(source, target VerifiedKeySet) PairwiseBinding {
	a, _ := source.Key(PurposeKeyAgreement)
	b, _ := target.Key(PurposeKeyAgreement)
	return PairwiseBinding{BookID: source.Public().BookID, Protocol: "vless", SourceKeyID: a.KeyID, SourceEpoch: source.Public().Epoch, SourceNodeID: source.Public().NodeID, TargetAuthEpoch: 1, TargetKeyID: b.KeyID, TargetInboundID: "ingress-main", TargetEpoch: target.Public().Epoch, TargetNodeID: target.Public().NodeID}
}

func TestPairwiseRFC7748AndFrozenHKDFVector(t *testing.T) {
	// RFC 7748 section 6.1; also pinned in Go crypto/ecdh's test vectors.
	private, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	public, _ := hex.DecodeString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	wantShared, _ := hex.DecodeString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
	key, _ := ecdh.X25519().NewPrivateKey(private)
	peer, _ := ecdh.X25519().NewPublicKey(public)
	shared, err := key.ECDH(peer)
	if err != nil || !bytes.Equal(shared, wantShared) {
		t.Fatal("RFC 7748 vector failed")
	}
	binding := PairwiseBinding{BookID: strings.Repeat("a", 64), Protocol: "vless", SourceKeyID: "source-key", SourceEpoch: 3, SourceNodeID: "source-A", TargetAuthEpoch: 9, TargetKeyID: "target-key", TargetInboundID: "ingress-main", TargetEpoch: 5, TargetNodeID: "target-B"}
	leaf, err := deriveLeaf(private, public, binding)
	if err != nil {
		t.Fatal(err)
	}
	// Independently calculated with Python stdlib HMAC Extract/Expand over
	// sorted compact JSON info and the plan's literal salt, not this function.
	if hex.EncodeToString(leaf.Bytes()) != "4aaecd6e7c552e1742d76aa559dba73ef1fe61f9541f2eda2a681052c3add41f" {
		t.Fatal("model-A canonical KDF vector changed")
	}
	for _, lowOrder := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		if _, err := deriveLeaf(private, lowOrder, binding); !errors.Is(err, ErrSharedSecret) {
			t.Fatal("low-order X25519 public key reached HKDF")
		}
	}
}

func TestPairwiseBothEndpointsAgreeAndEveryBindingSeparates(t *testing.T) {
	rootA, rootB := rootFixture(t, 9), rootFixture(t, 10)
	materialA, _, a := verifiedFixture(t, rootA, fixtureBook)
	materialB, _, b := verifiedFixture(t, rootB, fixtureBook)
	binding := bindingFixture(a, b)
	leafA, err := DerivePairwise(materialA, a, b, binding, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	leafB, err := DerivePairwise(materialB, a, b, binding, fixtureNow)
	if err != nil || !bytes.Equal(leafA.Bytes(), leafB.Bytes()) {
		t.Fatal("endpoints derived different directional leaf")
	}
	for _, mutate := range []func(*PairwiseBinding){func(b *PairwiseBinding) { b.Protocol = "trojan" }, func(b *PairwiseBinding) { b.TargetInboundID = "ingress-backup" }, func(b *PairwiseBinding) { b.TargetAuthEpoch++ }} {
		changed := binding
		mutate(&changed)
		left, err := DerivePairwise(materialA, a, b, changed, fixtureNow)
		if err != nil {
			t.Fatal(err)
		}
		right, err := DerivePairwise(materialB, a, b, changed, fixtureNow)
		if err != nil || !bytes.Equal(left.Bytes(), right.Bytes()) || bytes.Equal(left.Bytes(), leafA.Bytes()) {
			t.Fatal("valid binding change did not isolate both endpoint leaves")
		}
	}
	reverse, err := DerivePairwise(materialB, b, a, bindingFixture(b, a), fixtureNow)
	if err != nil || bytes.Equal(reverse.Bytes(), leafA.Bytes()) {
		t.Fatal("reverse direction reused source-to-target leaf")
	}
	for _, mutate := range []func(*PairwiseBinding){func(b *PairwiseBinding) { b.BookID = strings.Repeat("b", 64) }, func(b *PairwiseBinding) { b.SourceEpoch++ }, func(b *PairwiseBinding) { b.TargetEpoch++ }, func(b *PairwiseBinding) { b.SourceKeyID = b.TargetKeyID }, func(b *PairwiseBinding) { b.TargetKeyID = b.SourceKeyID }, func(b *PairwiseBinding) { b.SourceNodeID = b.TargetNodeID }, func(b *PairwiseBinding) { b.TargetInboundID = "../escape" }, func(b *PairwiseBinding) { b.TargetAuthEpoch = 0 }} {
		changed := binding
		mutate(&changed)
		if _, err := DerivePairwise(materialA, a, b, changed, fixtureNow); err == nil {
			t.Fatal("mismatched explicit binding was accepted")
		}
	}
	if _, err := DerivePairwise(materialA, a, b, binding, fixtureNow.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatal("expired keys derived new credentials")
	}
	otherA, _, otherVerifiedA := verifiedFixture(t, rootA, strings.Repeat("b", 64))
	otherB, _, otherVerifiedB := verifiedFixture(t, rootB, strings.Repeat("b", 64))
	otherBinding := bindingFixture(otherVerifiedA, otherVerifiedB)
	otherLeafA, err := DerivePairwise(otherA, otherVerifiedA, otherVerifiedB, otherBinding, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	otherLeafB, err := DerivePairwise(otherB, otherVerifiedA, otherVerifiedB, otherBinding, fixtureNow)
	if err != nil || !bytes.Equal(otherLeafA.Bytes(), otherLeafB.Bytes()) || bytes.Equal(otherLeafA.Bytes(), leafA.Bytes()) {
		t.Fatal("book-specific operational keys did not isolate credentials")
	}
}

func TestRotatedPeerKeysAgreeWithoutReusingOldLeaf(t *testing.T) {
	rootA, rootB := rootFixture(t, 11), rootFixture(t, 12)
	materialA, _, a := verifiedFixture(t, rootA, fixtureBook)
	materialB, signedB, b := verifiedFixture(t, rootB, fixtureBook)
	old, err := DerivePairwise(materialA, a, b, bindingFixture(a, b), fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	rotated, wire, err := Generate(rootB, generationFixture(fixtureBook, 2, signedB.Digest()))
	if err != nil {
		t.Fatal(err)
	}
	context := contextFixture(rootB, fixtureBook)
	context.AcceptedEpoch = 1
	context.AcceptedDigest = b.Digest()
	newB, err := Verify(wire.Bytes(), context)
	if err != nil {
		t.Fatal(err)
	}
	binding := bindingFixture(a, newB)
	left, err := DerivePairwise(materialA, a, newB, binding, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	right, err := DerivePairwise(rotated, a, newB, binding, fixtureNow)
	if err != nil || !bytes.Equal(left.Bytes(), right.Bytes()) || bytes.Equal(old.Bytes(), left.Bytes()) {
		t.Fatal("rotated endpoints failed to agree on a fresh leaf")
	}
	if _, err := DerivePairwise(materialB, a, newB, binding, fixtureNow); !errors.Is(err, ErrMaterial) {
		t.Fatal("old private key selected for new epoch")
	}
}
