package realmsync

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// After a child realm rotates, its members' cards reach the parent only up
// the tree, with the forward grant of the new epoch, which the parent
// pushes down. Until the cards arrive the parent sees every member of the
// child behind; a grant that could not be pushed when it was issued must
// still reach them later, or neither direction ever opens again (15
// last/direct-refused: C never saw D's new cards, nor E below).
func TestAParentPushesDownToChildMembersItSeesBehind(t *testing.T) {
	x := buildTopDown(t)
	adopt(t, x.d1, x.c1, x.C, x.D)
	x.settle(2)
	nodes := []*testNode{x.c1, x.c2, x.d1, x.d2}
	settle := func(rounds int) {
		for range rounds {
			x.n.syncAll(nodes...)
			for _, node := range nodes {
				node.wait()
			}
		}
	}
	// C misses the kick in D, and learns of it while d1 is away: the grant
	// it issues for D's new epoch reaches nobody.
	x.c1.offline.Store(true)
	x.c2.offline.Store(true)
	if _, err := x.d1.svc.Kick(x.D, []identity.NodeID{x.d2.id()}); err != nil {
		t.Fatal(err)
	}
	x.d1.wait()
	x.c1.offline.Store(false)
	x.c2.offline.Store(false)
	x.d1.offline.Store(true)
	for _, node := range []*testNode{x.c1, x.c2} {
		for _, record := range x.d1.store.Chain(x.D, 1) {
			if _, err := node.svc.applyRotation(context.Background(), record); err != nil {
				t.Fatal(err)
			}
		}
		node.wait()
	}
	settle(3)
	for _, node := range []*testNode{x.c1, x.c2} {
		if info, _ := node.store.Realm(x.D); info.Epoch != 2 {
			t.Fatalf("fixture: %s did not catch up with D: %+v", node.name, info)
		}
	}
	x.d1.offline.Store(false)
	settle(3)
	for _, node := range []*testNode{x.c1, x.c2} {
		members, err := node.store.Members(x.D)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			if m.Behind {
				t.Errorf("%s still sees %s behind in D", node.name, m.Node)
			}
		}
	}
}
