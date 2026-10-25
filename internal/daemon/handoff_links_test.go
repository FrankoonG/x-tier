package daemon

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// The members the link samples did not reach are a route input (an
// automatic hand-off passes over them, 13 §8.1): their generation moves,
// and the reconcile loop is woken, only when that set changes.
func TestUnreachedMembersMoveTheirGeneration(t *testing.T) {
	var l linkSamples
	woken := 0
	l.setChanged(func() { woken++ })
	a, b := identity.NodeID("a"), identity.NodeID("b")
	l.set(map[identity.NodeID]linkSample{a: {healthy: true}, b: {healthy: true}})
	if _, generation := l.unreachable(); generation != 0 || woken != 0 {
		t.Fatalf("all reached: generation %d, woken %d", generation, woken)
	}
	l.merge(map[identity.NodeID]linkSample{b: {healthy: false}})
	set, generation := l.unreachable()
	if generation != 1 || woken != 1 || !set[b] || set[a] {
		t.Fatalf("b unreached: set %v generation %d woken %d", set, generation, woken)
	}
	l.set(map[identity.NodeID]linkSample{a: {healthy: true}, b: {healthy: false}})
	if _, generation := l.unreachable(); generation != 1 || woken != 1 {
		t.Fatalf("the same set moved the generation to %d", generation)
	}
	l.set(nil)
	if set, generation := l.unreachable(); generation != 2 || woken != 2 || len(set) != 0 {
		t.Fatalf("cleared: set %v generation %d woken %d", set, generation, woken)
	}
}

// Only the members of a realm that hands off some node this node uses
// via-forward are hand-off hops: on P > C[last] > D seen from D they are
// C's members; seen from C, none (C reaches P directly).
func TestHandoffHopsAreTheFirstHopRealmsMembers(t *testing.T) {
	ids := map[string]realm.RealmID{}
	for _, name := range []string{"P", "C", "D"} {
		id, err := realm.NewRealmID()
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	tree := realm.TreeSnapshot{Realms: []realm.TreeRealm{
		{ID: ids["P"], Epoch: 1, Members: []identity.NodeID{"p1"}},
		{ID: ids["C"], Parent: ids["P"], LastLayer: true, Epoch: 1, Members: []identity.NodeID{"c1", "c2"}},
		{ID: ids["D"], Parent: ids["C"], Epoch: 1, Members: []identity.NodeID{"d1"}},
	}}
	fromD := tree
	fromD.Tree = realm.TreeOf(ids["D"])
	hops := handoffHopsOf([]realmdir.View{{Self: ids["D"], Tree: fromD}})
	if len(hops) != 2 || !hops["c1"] || !hops["c2"] {
		t.Fatalf("hops from D = %v, want c1 and c2", hops)
	}
	fromC := tree
	fromC.Tree = realm.TreeOf(ids["C"])
	if hops := handoffHopsOf([]realmdir.View{{Self: ids["C"], Tree: fromC}}); len(hops) != 0 {
		t.Fatalf("hops from C = %v, want none", hops)
	}
	if digestNodes(nil) != 0 || digestNodes(map[identity.NodeID]bool{"c1": true}) == digestNodes(map[identity.NodeID]bool{"c2": true}) {
		t.Fatal("the digest does not tell node sets apart")
	}
}
