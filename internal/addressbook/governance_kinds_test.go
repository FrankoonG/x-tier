package addressbook

import (
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func TestGovernanceStreamsKeepIssuerAndGrantIdentitiesDistinct(t *testing.T) {
	seed, err := identity.GenerateNodeSeed()
	if err != nil {
		t.Fatal(err)
	}
	first, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	otherSeed, err := identity.GenerateNodeSeed()
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.FromSeed(otherSeed)
	if err != nil {
		t.Fatal(err)
	}
	book := realm.RealmID(strings.Repeat("a", 64))
	for _, kind := range []Kind{CapabilityGrant, MembershipGrant} {
		a, err := StreamID(book, kind, first.NodeID().String(), "grant-one")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := StreamID(book, kind, other.NodeID().String(), "grant-one")
		c, _ := StreamID(book, kind, first.NodeID().String(), "grant-two")
		if a == b || a == c {
			t.Fatal("distinct issuer/grant pairs aliased one record stream")
		}
		if _, err := StreamID(book, kind, first.NodeID().String(), ""); err == nil {
			t.Fatal("grant was treated as an issuer singleton")
		}
	}
	a, err := StreamID(book, Revocation, first.NodeID().String(), "governance")
	if err != nil {
		t.Fatal(err)
	}
	b, err := StreamID(book, Revocation, first.NodeID().String(), "sponsor")
	if err != nil || a == b {
		t.Fatal("independent role epochs share a frontier", err)
	}
	if _, err := StreamID(book, Revocation, first.NodeID().String(), ""); err == nil {
		t.Fatal("ambiguous revocation role accepted")
	}
	if _, err := StreamID(book, Revocation, first.NodeID().String(), "fresh-alias"); err == nil {
		t.Fatal("a new resource alias could hide an existing revocation frontier")
	}
}
