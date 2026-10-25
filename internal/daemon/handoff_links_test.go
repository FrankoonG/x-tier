package daemon

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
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
