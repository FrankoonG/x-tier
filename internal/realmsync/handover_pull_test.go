package realmsync

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// A member nobody can dial still comes to hold the key of a realm another
// member of its realm adopted, by asking for it (15 transit/via-plus-transit:
// d2 adopted E, and d1, at home behind a NAT, never held K(E) nor saw E).
//
//	C (c1) > D (d2, d1: unreachable) > E (e1)
func TestUnreachableMemberCollectsAnAdoptedKey(t *testing.T) {
	n := newNetwork(t)
	c1, d2, d1, e1 := n.node("c1"), n.node("d2"), n.node("d1"), n.node("e1")
	all := []*testNode{c1, d2, d1, e1}
	settle := func(rounds int) {
		for range rounds {
			n.syncAll(all...)
			for _, node := range all {
				node.wait()
			}
		}
	}
	C, D, E := create(t, c1, "C"), create(t, d2, "D"), create(t, e1, "E")
	join(t, d2, d1, D)
	settle(1)
	d1.unreachable.Store(true)
	adopt(t, d2, c1, C, D)
	settle(2)
	adopt(t, e1, d2, D, E)
	settle(4)
	if !holds(d1, E) {
		t.Fatalf("d1 does not hold K(E): %v", heldSummary(d1))
	}
	if !viewHas(d1, E) {
		t.Fatal("d1 does not see E")
	}
	// d2 recorded the delivery d1 confirmed: it hands d1 nothing more.
	if missing := d2.store.Missing(treeOfNode(d2), d2.svc.stateView(treeOfNode(d2)))[E]; len(missing) > 0 {
		for _, r := range missing {
			if r.Node == d1.id() {
				t.Fatalf("d2 still counts d1 as lacking K(E)")
			}
		}
	}
}

// The serving node seals only to the node the request names, as a member of
// the realm the account proves: an account of C never collects the copy a
// member of D is owed.
func TestCollectedHandoversFollowTheAccount(t *testing.T) {
	n := newNetwork(t)
	c1, c2, d1 := n.node("c1"), n.node("c2"), n.node("d1")
	C, D := create(t, c1, "C"), create(t, d1, "D")
	join(t, c1, c2, C)
	c2.unreachable.Store(true)
	adopt(t, d1, c1, C, D)
	for range 2 {
		n.syncAll(c1, d1)
		c1.wait()
		d1.wait()
	}
	if holds(c2, D) {
		t.Fatal("fixture: c2 already holds K(D)")
	}
	// The adoption sealed c2 a copy c2 never took: past the grace c1 owes
	// it a hand-over.
	n.clock.Advance(realmstate.UnconfirmedGrace + time.Second)
	// d1 asks c1 for c2's copy on C's grant to D: the account proves D, not
	// C, so nothing comes.
	locator := c1.local().Inbounds[0]
	locator.NodeID = c1.id()
	sess, err := d1.svc.openTo(context.Background(), treeOfNode(d1), C, 0, peer{node: c1.id(), inbounds: []realmdir.InboundLocator{locator}})
	if err != nil {
		t.Fatalf("d1 cannot reach c1 on its grant: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	var response HandoversResponse
	if err := sess.call(context.Background(), PathHandovers, HandoversRequest{Node: c2.id()}, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Handovers) != 0 {
		t.Fatalf("an account of D collected c2's copy: %+v", response.Handovers)
	}
	// With C's key, c2's copy comes, sealed to c2 alone.
	other := openWith(t, c2, c1, C, 1)
	if err := other.call(context.Background(), PathHandovers, HandoversRequest{Node: c2.id()}, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Handovers) != 1 {
		t.Fatalf("c2 collected %d records", len(response.Handovers))
	}
	for _, c := range response.Handovers[0].Sealed {
		if c.Recipient != c2.id() || c.As != C || c.Realm != D {
			t.Fatalf("copy %s/%s as %s in a collected record", c.Recipient, c.Realm, c.As)
		}
	}
	// A malformed node is refused.
	err = other.call(context.Background(), PathHandovers, json.RawMessage(`{"node_id":"nope"}`), &response)
	if remote, ok := err.(*ErrRemote); !ok || remote.Status != http.StatusBadRequest {
		t.Fatalf("malformed node: %v", err)
	}
}
