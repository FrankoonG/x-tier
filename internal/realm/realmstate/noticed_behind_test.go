package realmstate

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// A member that hears of the next epoch from a peer a moment before the
// rotation itself reaches it is current once it takes that rotation (15
// web/kicked-and-behind: n2 stayed behind at the epoch it had taken, never
// republished, and its peers saw it behind for good).
func TestTakingTheNoticedRotationEndsBehind(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	record, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("c").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	b := c.node("b").store
	if err := b.ObserveEpoch(id, 2); err != nil {
		t.Fatal(err)
	}
	if info := c.info("b", id); info.Status != StatusBehind {
		t.Fatalf("fixture: b after hearing of epoch 2: %+v", info)
	}
	applied, err := b.ApplyRotation(record, View{})
	if err != nil {
		t.Fatal(err)
	}
	if info := c.info("b", id); applied.Status != StatusCurrent || info.Status != StatusCurrent || info.Epoch != 2 {
		t.Fatalf("b after taking the rotation it heard of: %+v (applied %+v)", info, applied)
	}
}

// One told of an epoch past the rotation it takes is still behind.
func TestTakingARotationShortOfTheNoticedEpochStaysBehind(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	record, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("c").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	b := c.node("b").store
	if err := b.ObserveEpoch(id, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ApplyRotation(record, View{}); err != nil {
		t.Fatal(err)
	}
	if info := c.info("b", id); info.Status != StatusBehind || info.Epoch != 2 {
		t.Fatalf("b after taking epoch 2 while it heard of 3: %+v", info)
	}
}
