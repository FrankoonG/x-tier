package realmdir

import (
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// cutBelowC applies on n the rotations of D and E that cut P (a release
// of C, or a last-layer mark on C), as the members of D hold them, and
// moves n's keyring to the new epochs.
func (x *example) cutBelowC(t *testing.T, n *node) {
	t.Helper()
	next, err := n.dir.ApplyRotations(n.env(), []Rotation{{Realm: x.D, From: 1, To: 2, Cut: []realm.RealmID{x.P}}, {Realm: x.E, From: 1, To: 2, Cut: []realm.RealmID{x.P}}}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	n.dir = next
	n.keys.held[x.D], n.keys.held[x.E] = 2, 2
	if n.dir, _, err = n.dir.Prune(n.env()); err != nil {
		t.Fatal(err)
	}
}

// restart encodes and decodes n's directory.
func restart(t *testing.T, n *node) {
	t.Helper()
	data, err := n.dir.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if n.dir, err = Decode(data); err != nil {
		t.Fatal(err)
	}
}

// atEpoch is the realm account of id at epoch.
func atEpoch(id realm.RealmID, epoch realm.Epoch) realm.Principal {
	p := realmPrincipal(id)
	p.Epoch = epoch
	return p
}

// A rotation of D that cuts P, with no last-layer mark between them in d1's
// view, may show that P lost C on the way up (a release or a detach, 11
// §11.3). What ends the link rotates C itself, so once d1, which does not
// hold C's key, sees C at the next epoch it stops counting P's link to C
// and no longer sees P above (15 tree/release-detach). The voided link
// survives a restart, and a newer version (P adopting C again) takes
// effect.
func TestARotationThatCutsAnAncestorVoidsItsLinkOnceTheRealmMovedOn(t *testing.T) {
	x := exampleTree(t)
	unmark, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	x.d1.ingest(t, FromServedPeer(realmPrincipal(x.D)), bundleOf(unmark))
	if c, _ := x.d1.view(t).Realm(x.C); c.Parent != x.P || c.LastLayer {
		t.Fatalf("fixture: d1 sees C as %+v", c)
	}
	x.cutBelowC(t, x.d1)
	// C released: its member republishes under C's next epoch, which P,
	// cut, cannot write under.
	x.c1.keys.held[x.C] = 2
	card := x.c1.publish(t, x.C, x.c1.profile())
	x.d1.ingest(t, FromServedPeer(atEpoch(x.D, 2)), bundleOf(card))
	if x.d1.dir, _, err = x.d1.dir.Prune(x.d1.env()); err != nil {
		t.Fatal(err)
	}
	if got := viewRealms(x.d1.view(t)); slices.Contains(got, x.P) || slices.Contains(got, x.S) {
		t.Fatalf("d1 still sees P's side after C moved on: %v", got)
	}
	restart(t, x.d1)
	if got := viewRealms(x.d1.view(t)); slices.Contains(got, x.P) {
		t.Fatalf("d1 sees P again after a restart: %v", got)
	}
	// P adopts C again: a newer link, under C's new epoch.
	x.p2.keys.held[x.C] = 2
	again, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	x.d1.ingest(t, FromServedPeer(atEpoch(x.D, 2)), bundleOf(again))
	if c, _ := x.d1.view(t).Realm(x.C); c.Parent != x.P || c.LastLayer {
		t.Fatalf("the new adoption did not put P back above C: %+v", c)
	}
}

// 15 last/unmark: p1 marks C last layer, C's member rotates D and E with P
// cut (cause last_layer), and p1 lifts the mark right after. A member of D
// or E that takes the mark's rotation only after the lift (it was behind
// and caught up, 11 §10.6) must not take that rotation for a release: C
// never rotated, so the lift stays in force and P and S stay in view, in
// whichever order the lift, the mark and the rotation arrive, and across a
// restart.
func TestALateRotationForALiftedMarkKeepsTheLift(t *testing.T) {
	type step int
	const (
		mark step = iota
		unmark
		rotate
	)
	orders := [][]step{
		{mark, unmark, rotate}, // the failure seen on the VM: the rotation comes last
		{mark, rotate, unmark},
		{rotate, mark, unmark},
		{rotate, unmark, mark},
		{unmark, rotate, mark},
		{unmark, mark, rotate},
	}
	for _, order := range orders {
		x := exampleTree(t)
		// The fixture's link (version 1) is already a mark; this mark and
		// its lift are versions 2 and 3, written by the two members of P.
		marked, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 2})
		if err != nil {
			t.Fatal(err)
		}
		lifted, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", Version: 3})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []*node{x.d1, x.e1} {
			for _, s := range order {
				// Before the rotation the source holds n's realm at epoch 1,
				// after it at epoch 2.
				epoch := n.keys.held[n.realm]
				switch s {
				case mark:
					n.ingest(t, FromServedPeer(atEpoch(n.realm, epoch)), bundleOf(marked))
				case unmark:
					n.ingest(t, FromServedPeer(atEpoch(n.realm, epoch)), bundleOf(lifted))
				case rotate:
					if n == x.d1 {
						x.cutBelowC(t, n)
						continue
					}
					next, err := n.dir.ApplyRotations(n.env(), []Rotation{{Realm: x.E, From: 1, To: 2, Cut: []realm.RealmID{x.P}}}, testNow)
					if err != nil {
						t.Fatal(err)
					}
					n.dir = next
					n.keys.held[x.E] = 2
					if n.dir, _, err = n.dir.Prune(n.env()); err != nil {
						t.Fatal(err)
					}
				}
			}
			check := func(when string) {
				t.Helper()
				v := n.view(t)
				c, _ := v.Realm(x.C)
				got := viewRealms(v)
				if c.Parent != x.P || c.LastLayer || !slices.Contains(got, x.P) || !slices.Contains(got, x.S) {
					t.Fatalf("order %v, %s %s: C has parent %q (last layer %v), view %v; want C under P, unmarked, with P and S in view",
						order, n.name, when, c.Parent, c.LastLayer, got)
				}
			}
			check("")
			restart(t, n)
			check("after a restart")
		}
	}
}
