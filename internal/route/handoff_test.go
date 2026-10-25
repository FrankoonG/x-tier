package route

import (
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// handoffTree is the example tree of 10 §4.4 in full, P > C[last] > D > E
// with S under P, plus F, a second child of C, so that D has a realm under
// the last layer it does not reach.
type handoffTree struct {
	realms   map[string]realm.RealmID
	snapshot realm.TreeSnapshot
}

func newHandoffTree(links map[string]string, marked ...string) handoffTree {
	x := handoffTree{realms: map[string]realm.RealmID{}}
	for name := range links {
		x.realms[name] = testRealmID("handoff-" + name)
	}
	isMarked := map[string]bool{}
	for _, name := range marked {
		isMarked[name] = true
	}
	for name, parent := range links {
		entry := realm.TreeRealm{ID: x.realms[name], Epoch: 1, LastLayer: isMarked[name],
			Members: []identity.NodeID{identity.NodeID(name + "1"), identity.NodeID(name + "2")}}
		if parent != "" {
			entry.Parent = x.realms[parent]
		}
		x.snapshot.Realms = append(x.snapshot.Realms, entry)
	}
	return x
}

// at is the snapshot as a member of realm self keys it.
func (x handoffTree) at(self string) realm.TreeSnapshot {
	snapshot := x.snapshot
	snapshot.Tree = realm.TreeOf(x.realms[self])
	return snapshot
}

// grant is the grant account self's nodes compile for grantee.
func (x handoffTree) grant(self, grantee string) realm.Principal {
	return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(x.realms[self]), Realm: x.realms[self],
		Grantee: x.realms[grantee], Epoch: 1, GranteeEpoch: 1, Tier: realm.TierDirectForward}
}

func (x handoffTree) member(self string) realm.Principal {
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(x.realms[self]), Realm: x.realms[self], Epoch: 1, Tier: realm.TierFullControl}
}

func nodes(names ...string) []identity.NodeID {
	out := make([]identity.NodeID, len(names))
	for i, name := range names {
		out[i] = identity.NodeID(name)
	}
	return out
}

func exampleHandoffTree() handoffTree {
	return newHandoffTree(map[string]string{"P": "", "S": "P", "C": "P", "D": "C", "E": "D", "F": "C"}, "C")
}

// The three hand-off rules of 12 §10.2 on the example tree: only a grant
// account, only towards a via-forward node, only at the grantee's first hop.
func TestCheckHandoffRules(t *testing.T) {
	x := exampleHandoffTree()
	check := func(self string, principal realm.Principal, exit ...string) error {
		return CheckHandoff(x.at(self), x.realms[self], principal, nodes(exit...))
	}
	// D and E hand off at C towards P: D → C1 ⇒ P1, and on along P.
	for _, allowed := range []struct {
		grantee string
		exit    []string
	}{
		{"D", []string{"P1"}},
		{"D", []string{"P2", "P1"}},
		{"E", []string{"P1"}},
	} {
		if err := check("C", x.grant("C", allowed.grantee), allowed.exit...); err != nil {
			t.Errorf("grant to %s, exit %v: %v", allowed.grantee, allowed.exit, err)
		}
	}

	stale := x.grant("C", "D")
	stale.Class, stale.Tier = realm.ClassStale, ""
	otherTree := x.grant("C", "D")
	otherTree.Tree = realm.TreeOf(testRealmID("handoff-elsewhere"))
	for name, refused := range map[string]error{
		// Rule 1: P's member holds C's key and nests end to end; it may
		// not borrow C1 to reach D, below the last layer.
		"realm principal to D":  check("C", x.member("C"), "D1"),
		"realm principal to P":  check("C", x.member("C"), "P1"),
		"stale grant":           check("C", stale, "P1"),
		"grant of another tree": check("C", otherTree, "P1"),
		"grant of another node": CheckHandoff(x.at("C"), x.realms["C"], x.grant("D", "E"), nodes("P1")),
		// Rule 2: S, a sibling, uses P1 to reach C, which it only sees.
		"sibling through P": check("P", x.grant("P", "S"), "C1"),
		// D asks C1 for D's sibling realm S, for F under C, for C itself.
		"D to sibling S":       check("C", x.grant("C", "D"), "S1"),
		"D to F under C":       check("C", x.grant("C", "D"), "F1"),
		"D to its first hop":   check("C", x.grant("C", "D"), "C2"),
		"D to P, then S":       check("C", x.grant("C", "D"), "P1", "S1"),
		"D to P, then back D":  check("C", x.grant("C", "D"), "P1", "D2"),
		"unknown node":         check("C", x.grant("C", "D"), "Q1"),
		"repeated node":        check("C", x.grant("C", "D"), "P1", "P1"),
		"no hand-off at all":   check("C", x.grant("C", "D")),
		// Rule 3: E's first hop towards P is C, not D.
		"E hands off at D": check("D", x.grant("D", "E"), "P1"),
	} {
		if !errors.Is(refused, ErrHandoffRefused) {
			t.Errorf("%s: err = %v, want ErrHandoffRefused", name, refused)
		}
	}
}

// Above a second last layer the hand-off node is itself via-forward to the
// exit and hands off again, further up: P > B[last] > C[last] > D. Every
// hand-off moves strictly up the tree, so none can loop.
func TestCheckHandoffChainsUpTheTree(t *testing.T) {
	x := newHandoffTree(map[string]string{"P": "", "B": "P", "C": "B", "D": "C"}, "B", "C")
	// D → C1 ⇒ P1 (C is D's nearest last layer) ...
	if err := CheckHandoff(x.at("C"), x.realms["C"], x.grant("C", "D"), nodes("P1")); err != nil {
		t.Fatal(err)
	}
	// ... and B1 for C, whose nearest last layer above is B.
	if err := CheckHandoff(x.at("B"), x.realms["B"], x.grant("B", "C"), nodes("P1")); err != nil {
		t.Fatal(err)
	}
	// D's first hop is C: B refuses a grant to D (it does not recognise D
	// and would not compile one) asking for P.
	if err := CheckHandoff(x.at("B"), x.realms["B"], x.grant("B", "D"), nodes("P1")); !errors.Is(err, ErrHandoffRefused) {
		t.Fatalf("err = %v", err)
	}
	// B is above C's mark too: D reaches it via-forward at C, and may write
	// D2 / C1 / B1 / P1 so that C1 hands off at B1.
	if err := CheckHandoff(x.at("C"), x.realms["C"], x.grant("C", "D"), nodes("B1", "P1")); err != nil {
		t.Fatal(err)
	}
	// C1 is not asked back to its own realm, before or after the climb.
	for _, exit := range [][]string{{"C2"}, {"P1", "C2"}} {
		if err := CheckHandoff(x.at("C"), x.realms["C"], x.grant("C", "D"), nodes(exit...)); !errors.Is(err, ErrHandoffRefused) {
			t.Fatalf("exit %v: err = %v", exit, err)
		}
	}
	// Each allowed exit node's realm is a strict ancestor of the hand-off
	// node's realm.
	for _, node := range nodes("P1", "B1") {
		r, _ := x.snapshot.RealmOf(node)
		if decision := realm.Evaluate(x.realms["C"], r, x.at("C")); decision.Tier != realm.TierDirectForward && decision.Tier != realm.TierViaForward {
			t.Fatalf("%s is not above C: %+v", node, decision)
		}
	}
}
