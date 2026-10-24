package realmsync

import (
	"context"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// fourMembers builds realm R with members t1, r1, r2 and a, as in 15
// F-relay: a reaches r1 and r2 only, t1 sits in a private site.
func fourMembers(t *testing.T) (*network, realm.RealmID, *testNode, *testNode, *testNode, *testNode) {
	t.Helper()
	n := newNetwork(t)
	t1, r1, r2, a := n.node("t"), n.node("r1"), n.node("r2"), n.node("a")
	created, err := t1.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	join(t, t1, r1, created.ID)
	join(t, t1, r2, created.ID)
	join(t, t1, a, created.ID)
	n.syncAll(t1, r1, r2, a)
	for _, node := range []*testNode{t1, r1, r2, a} {
		if got := members(t, node, created.ID); len(got) != 4 {
			t.Fatalf("%s sees roster %v, want all four", node.name, got)
		}
	}
	return n, created.ID, t1, r1, r2, a
}

// kickWhileAway has t1 kick r1 while a cannot be reached (a member behind
// a NAT gets no push), then takes t1 out of a's reach.
func kickWhileAway(t *testing.T, n *network, id realm.RealmID, t1, r1, r2, a *testNode) {
	t.Helper()
	a.offline.Store(true)
	if _, err := t1.svc.Kick(id, []identity.NodeID{r1.id()}); err != nil {
		t.Fatal(err)
	}
	for _, node := range []*testNode{t1, r1, r2} {
		node.wait()
	}
	if got := r1.info(t, id); got.Status != realmstate.StatusKicked {
		t.Fatalf("r1 after the kick: %+v", got)
	}
	t1.offline.Store(true)
	a.offline.Store(false)
	n.clock.Advance(SummaryInterval * 2)
}

// A member behind a NAT that reaches only the kicked relay and one other
// member catches up: the removed node still holds the old key for the fork
// window and answers catchup like any former member, with the record that
// removed it, so the chain comes from two former members (11 §10.5). The
// kicked node learns nothing it did not hold: its accounts there are stale,
// catchup only (15 fault/relay-kicked).
func TestAMemberCatchesUpFromTheRemovedNodeAndOneOther(t *testing.T) {
	n, id, t1, r1, r2, a := fourMembers(t)
	kickWhileAway(t, n, id, t1, r1, r2, a)
	if removed := r1.svc.NodeRealms().Removed; !slices.Equal(removed, []realm.RealmID{id}) {
		t.Fatalf("the kicked node serves no catchup for the realm: %v", removed)
	}
	if slices.Contains(r1.svc.NodeRealms().Realms, id) {
		t.Fatal("the kicked node still serves the realm's current accounts")
	}
	// On the kicked node a's old account reaches catchup only.
	held := openWith(t, a, r1, id, realm.FirstEpoch)
	var summary SummaryResponse
	if err := held.call(context.Background(), PathSummary, SummaryRequest{View: id}, &summary); !IsForbidden(err) {
		t.Fatalf("summary on the kicked node: %v", err)
	}
	var chain CatchupResponse
	if err := held.call(context.Background(), PathCatchup, struct{}{}, &chain); err != nil || !movedPast(chain, realm.FirstEpoch) {
		t.Fatalf("catchup on the kicked node: %d records at %d, %v", len(chain.Records), chain.Epoch, err)
	}
	a.svc.SyncNow(context.Background()) // refused at epoch 1: behind, then catch up
	a.wait()
	if got := a.info(t, id); got.Status != realmstate.StatusCurrent || got.Epoch != 2 {
		a.svc.SyncNow(context.Background())
		a.wait()
	}
	if got := a.info(t, id); got.Status != realmstate.StatusCurrent || got.Epoch != 2 {
		t.Fatalf("a after catching up from r1 and r2: %+v", got)
	}
	if got := members(t, a, id); !slices.Equal(got, ids(t1, r2, a)) {
		t.Fatalf("a's roster %v, want r1 gone", got)
	}
}

// The kicked node alone is not enough (11 §16: a member catching up only
// from the kicked node stays behind): it could hide the record that removed
// it.
func TestTheRemovedNodeAloneDoesNotCatchAMemberUp(t *testing.T) {
	n, id, t1, r1, r2, a := fourMembers(t)
	kickWhileAway(t, n, id, t1, r1, r2, a)
	r2.offline.Store(true)
	for range 2 {
		n.clock.Advance(SummaryInterval * 2)
		a.svc.SyncNow(context.Background())
		a.wait()
	}
	if got := a.info(t, id); got.Status != realmstate.StatusBehind || got.Epoch != realm.FirstEpoch {
		t.Fatalf("a caught up from the kicked node alone: %+v", got)
	}
}
