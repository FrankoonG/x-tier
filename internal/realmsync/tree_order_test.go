package realmsync

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// The example tree of 10 §4.4 built top down, as an operator builds it
// (15 F-tree5): P adopts C and S, C adopts D, D adopts E, and P marks C
// as a last layer right after the last adoption, before the hand-over of
// E's key reached C.
type topDownTree struct {
	n                                  *network
	p1, p2, s1, c1, c2, d1, d2, e1, e2 *testNode
	P, S, C, D, E                      realm.RealmID
}

func (x *topDownTree) all() []*testNode {
	return []*testNode{x.p1, x.p2, x.s1, x.c1, x.c2, x.d1, x.d2, x.e1, x.e2}
}

func (x *topDownTree) settle(rounds int) {
	for range rounds {
		x.n.syncAll(x.all()...)
		for _, node := range x.all() {
			node.wait()
		}
	}
}

func buildTopDown(t *testing.T) *topDownTree {
	t.Helper()
	n := newNetwork(t)
	x := &topDownTree{n: n, p1: n.node("p1"), p2: n.node("p2"), s1: n.node("s1"), c1: n.node("c1"), c2: n.node("c2"),
		d1: n.node("d1"), d2: n.node("d2"), e1: n.node("e1"), e2: n.node("e2")}
	x.P, x.S, x.C = create(t, x.p1, "P"), create(t, x.s1, "S"), create(t, x.c1, "C")
	x.D, x.E = create(t, x.d1, "D"), create(t, x.e1, "E")
	join(t, x.p1, x.p2, x.P)
	join(t, x.c1, x.c2, x.C)
	join(t, x.d1, x.d2, x.D)
	join(t, x.e1, x.e2, x.E)
	x.settle(1)
	return x
}

// adoptNoWait adopts like adopt but leaves the adopter's background work
// (the hand-over to the other holders) running.
func adoptNoWait(t *testing.T, sponsor, adopter *testNode, parent, child realm.RealmID) {
	t.Helper()
	text, err := sponsor.svc.Token(child)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	sponsor.net.clock.Advance(SummaryInterval + 1)
	if _, err := adopter.svc.Adopt(context.Background(), parent, mustParse(t, text.Bytes()), false); err != nil {
		t.Fatalf("%s adopts: %v", adopter.name, err)
	}
}

func TestAMarkRightAfterAnAdoptionBelowItConverges(t *testing.T) {
	x := buildTopDown(t)
	ctx := context.Background()
	adopt(t, x.c1, x.p1, x.P, x.C)
	adopt(t, x.s1, x.p1, x.P, x.S)
	adopt(t, x.d1, x.c1, x.C, x.D)
	adoptNoWait(t, x.e1, x.d1, x.D, x.E)
	if _, err := x.p1.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, true); err != nil {
		t.Fatal(err)
	}
	for _, node := range x.all() {
		node.wait()
	}
	for range 4 {
		x.settle(2)
		x.n.clock.Advance(realmstate.CascadeGrace + 1)
	}
	x.settle(3)
	holders := []*testNode{x.c1, x.c2, x.d1, x.d2, x.e1, x.e2}
	for _, node := range holders {
		if !holds(node, x.E) {
			t.Errorf("%s does not hold E's current key", node.name)
		}
	}
	for _, node := range []*testNode{x.p1, x.p2, x.s1} {
		if holds(node, x.E) || holds(node, x.D) {
			t.Errorf("%s holds a key below the last layer", node.name)
		}
	}
	if t.Failed() {
		return
	}
	epochAgree(t, x.E, "E", holders...)
	epochAgree(t, x.D, "D", x.c1, x.c2, x.d1, x.d2)
	// Past the grace only one holder of each realm below writes a cascade
	// it was not handed: two members of D rotating E at once forked it
	// (15 tier/matrix).
	for _, id := range []realm.RealmID{x.D, x.E} {
		writers := map[realm.Epoch][]string{}
		for _, node := range holders {
			events, err := node.store.Events(id)
			if err != nil {
				continue
			}
			for _, e := range events {
				if e.Kind == realmstate.EventRotated && e.Actor == node.id() {
					writers[e.FromEpoch] = append(writers[e.FromEpoch], node.name)
				}
			}
		}
		for from, names := range writers {
			if len(names) > 1 {
				t.Errorf("%s rotated from epoch %d by %v", id, from, names)
			}
		}
	}
}

// An ancestor member that missed a descendant's rotation, and cannot reach
// the descendant's own members to catch up, is handed the new key by a
// holder below it: the copy the rotation sealed to it is not taken as proof
// that it holds the key (15 last/*: C kept E's old epoch for good).
func TestAnAncestorThatMissedARotationIsHandedTheNewKey(t *testing.T) {
	n := newNetwork(t)
	c1, c2, d1, d2, e1 := n.node("c1"), n.node("c2"), n.node("d1"), n.node("d2"), n.node("e1")
	all := []*testNode{c1, c2, d1, d2, e1}
	settle := func(nodes []*testNode, rounds int) {
		for range rounds {
			n.syncAll(nodes...)
			for _, node := range nodes {
				node.wait()
			}
		}
	}
	C, D, E := create(t, c1, "C"), create(t, d1, "D"), create(t, e1, "E")
	join(t, c1, c2, C)
	join(t, d1, d2, D)
	settle(all, 1)
	adopt(t, d1, c1, C, D)
	settle(all, 2)
	adopt(t, e1, d1, D, E)
	settle(all, 2)
	for _, node := range []*testNode{c1, c2, d1, d2} {
		if !holds(node, E) {
			t.Fatalf("%s does not hold E before the kick", node.name)
		}
	}
	// C is away while d1 kicks d2: D and, by cascade, E rotate, and the
	// pushes do not reach C.
	c1.offline.Store(true)
	c2.offline.Store(true)
	if _, err := d1.svc.Kick(D, []identity.NodeID{d2.id()}); err != nil {
		t.Fatal(err)
	}
	for _, node := range all {
		node.wait()
	}
	if got := epochAgree(t, E, "E", d1, e1); got != 2 {
		t.Fatalf("E at %d after the cascade", got)
	}
	// E's own member is away now: C cannot fetch E's chain from it.
	e1.offline.Store(true)
	c1.offline.Store(false)
	c2.offline.Store(false)
	settle([]*testNode{c1, c2, d1, d2}, 3)
	for _, node := range []*testNode{c1, c2} {
		if !holds(node, E) {
			t.Errorf("%s does not hold E's current key", node.name)
		}
	}
	if t.Failed() {
		return
	}
	epochAgree(t, E, "E", c1, c2, d1)
	epochAgree(t, D, "D", c1, c2, d1)
}
