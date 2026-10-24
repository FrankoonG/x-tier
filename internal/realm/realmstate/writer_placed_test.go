package realmstate

import (
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// A rotation written by an ancestor member the view does not place yet (an
// adoption just made: the adopted realm sees its new parent, not the realms
// above it) is not judged: ErrWriterNotPlaced, no security event. Once the
// view places the writer in a realm recognising this one, the same record
// is checked in full; placed outside the holders, it is refused as before.
func TestARotationByAWriterNotPlacedYetWaitsForTheView(t *testing.T) {
	c := newCluster(t, "a", "b", "writer", "p")
	id := c.create("a", "b")
	record, err := c.node("a").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	cascade := record
	cascade.Header.Initiator = c.node("writer").identity.Public()
	remac(t, c.node("a"), id, &cascade)
	resign(t, c.node("writer"), &cascade)
	b := c.node("b").store
	members := []identity.NodeID{c.node("a").identity.NodeID(), c.node("b").identity.NodeID()}
	parent, top := c.create("p"), c.create("writer")
	partial := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id), Realms: []realm.TreeRealm{
		{ID: id, Parent: parent, Epoch: 1, Members: members},
		{ID: parent, Epoch: 1},
	}}}
	before, _ := b.Events(id)
	if _, err := b.ApplyRotation(cascade, partial); !errors.Is(err, ErrWriterNotPlaced) {
		t.Fatalf("unplaced writer: %v", err)
	}
	if after, _ := b.Events(id); len(after) != len(before) {
		t.Fatalf("an unplaced writer was recorded as a security event: %+v", after[len(after)-1])
	}
	// Placed in a realm that does not hold the key (here an unrelated
	// top-level realm), the writer is refused as an insider.
	elsewhere := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id), Realms: []realm.TreeRealm{
		{ID: id, Parent: parent, Epoch: 1, Members: members},
		{ID: parent, Epoch: 1},
		{ID: top, Epoch: 1, Members: []identity.NodeID{c.node("writer").identity.NodeID()}},
	}}}
	if _, err := b.ApplyRotation(cascade, elsewhere); !errors.Is(err, ErrRejected) {
		t.Fatalf("a writer placed outside the holders: %v", err)
	}
	if events, _ := b.Events(id); events[len(events)-1].Code != "not_a_holder" {
		t.Fatalf("event = %+v", events[len(events)-1])
	}
	// A top-level realm's holders are all known: an unknown writer there
	// is refused at once.
	if _, err := b.ApplyRotation(cascade, View{}); !errors.Is(err, ErrRejected) {
		t.Fatalf("an unknown writer of a top-level realm: %v", err)
	}
}
