package realmdir

import (
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// A rotation of D that cuts P, with no last-layer mark between them in d1's
// view, shows that P lost C on the way up (a release or a detach, 11
// §11.3): d1, which does not hold C's key, stops counting P's link to C
// and no longer sees P above (15 tree/release-detach). When the cut was a
// mark that reaches d1 after the rotation, the mark is a newer version of
// the link and puts P back above C (10 §6). The voided link survives a
// restart.
func TestARotationThatCutsAnAncestorVoidsItsLinkUntilANewerOne(t *testing.T) {
	x := exampleTree(t)
	unmark, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	x.d1.ingest(t, FromServedPeer(realmPrincipal(x.D)), bundleOf(unmark))
	if c, _ := x.d1.view(t).Realm(x.C); c.Parent != x.P || c.LastLayer {
		t.Fatalf("fixture: d1 sees C as %+v", c)
	}
	next, err := x.d1.dir.ApplyRotations(x.d1.env(), []Rotation{{Realm: x.D, From: 1, To: 2, Cut: []realm.RealmID{x.P}}, {Realm: x.E, From: 1, To: 2, Cut: []realm.RealmID{x.P}}}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	x.d1.dir = next
	x.d1.keys.held[x.D], x.d1.keys.held[x.E] = 2, 2
	// What leaves the view is pruned, but not the records of P that a late
	// mark needs to be verified (signed by a member of P).
	if x.d1.dir, _, err = x.d1.dir.Prune(x.d1.env()); err != nil {
		t.Fatal(err)
	}
	if got := viewRealms(x.d1.view(t)); slices.Contains(got, x.P) || slices.Contains(got, x.S) {
		t.Fatalf("d1 still sees P's side after the cut: %v", got)
	}
	data, err := x.d1.dir.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if x.d1.dir, err = Decode(data); err != nil {
		t.Fatal(err)
	}
	if got := viewRealms(x.d1.view(t)); slices.Contains(got, x.P) {
		t.Fatalf("d1 sees P again after a restart: %v", got)
	}
	mark, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	atTwo := realmPrincipal(x.D)
	atTwo.Epoch = 2
	x.d1.ingest(t, FromServedPeer(atTwo), bundleOf(mark))
	if c, _ := x.d1.view(t).Realm(x.C); c.Parent != x.P || !c.LastLayer {
		t.Fatalf("the late mark did not put P back above C: %+v", c)
	}
}
