package realmsync

import (
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Two last-layer marks in a row rotate D twice before its members hear of
// either (15 via/double-handoff): A marks B, so a B member cuts A out of C
// and D (D 1 -> 2); B marks C, so c1 cuts B out of D (D 2 -> 3). Every
// push down to D then carries an epoch d1 and d2 do not run yet, the grant
// they hold from C is stale on c1, and D's own members are all stuck at
// the old epoch, so a catch-up among them finds nothing. A member that
// syncs up with a grant the parent no longer takes as current must still
// get its realm's chain through it (11 §10.6), whatever epoch of its own
// realm it reached in between.
func TestAMemberBehindOnAStaleParentGrantCatchesUpThroughIt(t *testing.T) {
	for _, variant := range []string{"away-during-the-marks", "slow-listeners"} {
		t.Run(variant, func(t *testing.T) {
			x := buildChain4(t)
			ctx := context.Background()
			upper := []*testNode{x.a1, x.a2, x.b1, x.b2, x.c1}
			settleUpper := func() {
				for range 6 {
					for range 2 {
						x.n.syncAll(upper...)
						for _, node := range x.all() {
							node.wait()
						}
					}
					x.n.clock.Advance(realmstate.CascadeGrace + time.Second)
				}
			}
			switch variant {
			case "away-during-the-marks":
				// Nothing reaches D's members while the tree rotates.
				x.d1.offline.Store(true)
				x.d2.offline.Store(true)
			case "slow-listeners":
				// D's members hear what comes on the epoch their listeners
				// run, but take no new epoch's account until told to.
				x.d1.gate()
				x.d2.gate()
			}
			// One after the other, so each mark rotates D once: a B member
			// cuts A out of D, then c1 cuts B out.
			if _, err := x.a1.svc.SetLastLayer(ctx, x.A, []realm.RealmID{x.B}, true); err != nil {
				t.Fatal(err)
			}
			settleUpper()
			if _, err := x.b1.svc.SetLastLayer(ctx, x.B, []realm.RealmID{x.C}, true); err != nil {
				t.Fatal(err)
			}
			settleUpper()
			want := x.c1.info(t, x.D).Epoch
			if want < 3 {
				t.Fatalf("fixture: c1 holds D at epoch %d, want two rotations past 1 (holds %v)", want, heldSummary(x.c1))
			}
			for _, node := range []*testNode{x.d1, x.d2} {
				if got := node.info(t, x.D).Epoch; got >= want {
					t.Fatalf("fixture: %s already holds D at epoch %d", node.name, got)
				}
			}
			switch variant {
			case "away-during-the-marks":
				x.d1.offline.Store(false)
				x.d2.offline.Store(false)
			case "slow-listeners":
				x.d1.install()
				x.d2.install()
			}
			for range 4 {
				x.settle(2)
				if variant == "slow-listeners" {
					x.d1.install()
					x.d2.install()
				}
			}
			for _, node := range []*testNode{x.d1, x.d2} {
				info := node.info(t, x.D)
				if info.Epoch != want || info.Status != realmstate.StatusCurrent {
					t.Errorf("%s holds D at epoch %d (%s), want %d current", node.name, info.Epoch, info.Status, want)
				}
				view := node.svc.stateView(treeOfNode(node)).Tree
				if listed, ok := view.Realm(x.C); !ok || !listed.LastLayer {
					t.Errorf("%s sees C as last layer: %v (listed %v)", node.name, listed.LastLayer, ok)
				}
			}
			x.holders(t, x.D, "D", x.c1, x.d1, x.d2)
			if t.Failed() {
				for _, node := range x.all() {
					t.Logf("%s holds %v", node.name, heldSummary(node))
				}
			}
		})
	}
}

// A cut written above a realm reaches its members through the parent: a
// member of the parent that takes the record passes it on, on the epoch
// it leaves, which the members still run (relayDown). Here the writer, a
// B member, reaches neither C nor D when it cuts A out of both; c1 takes
// the records later, and d1 and d2 hold D's new epoch without any round
// of their own.
func TestAParentRelaysACutWrittenAboveItToTheChild(t *testing.T) {
	x := buildChain4(t)
	ctx := context.Background()
	for _, node := range []*testNode{x.c1, x.d1, x.d2} {
		node.offline.Store(true)
	}
	if _, err := x.a1.svc.SetLastLayer(ctx, x.A, []realm.RealmID{x.B}, true); err != nil {
		t.Fatal(err)
	}
	for _, node := range []*testNode{x.a1, x.a2, x.b1, x.b2} {
		node.wait()
	}
	var writer *testNode
	for _, node := range []*testNode{x.b1, x.b2} {
		if node.info(t, x.D).Epoch == 2 {
			writer = node
		}
	}
	if writer == nil {
		t.Fatalf("fixture: no B member rotated D (b1 %v, b2 %v)", heldSummary(x.b1), heldSummary(x.b2))
	}
	records := append(writer.store.Chain(x.C, 1), writer.store.Chain(x.D, 1)...)
	if len(records) != 2 || len(records[1].Header.Removed) != 0 {
		t.Fatalf("fixture: %d records of C and D, want one cut each", len(records))
	}
	// Nothing of their own runs meanwhile: d1 and d2 learn of the cut from
	// c1 alone.
	for _, node := range []*testNode{x.c1, x.d1, x.d2} {
		node.wait()
		node.dropPendingPushes()
	}
	for _, node := range []*testNode{x.c1, x.d1, x.d2} {
		node.offline.Store(false)
	}
	if taken := x.c1.svc.applyRotations(ctx, treeOfNode(x.c1), records); taken != 2 {
		t.Fatalf("c1 took %d of the records, want 2", taken)
	}
	x.c1.wait()
	for _, node := range []*testNode{x.d1, x.d2} {
		node.wait()
		if info := node.info(t, x.D); info.Epoch != 2 {
			t.Errorf("%s holds D at epoch %d after c1 took the cut, want 2", node.name, info.Epoch)
		}
	}
}
