package realmsync

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// hasTreeEvent reports whether node's events of id hold kind naming other.
func hasTreeEvent(t *testing.T, node *testNode, id realm.RealmID, kind realmstate.EventKind, other realm.RealmID) bool {
	t.Helper()
	events, err := node.store.Events(id)
	if err != nil {
		t.Fatalf("%s's events of %s: %v", node.name, id, err)
	}
	for _, e := range events {
		if e.Kind == kind && e.Realm == other {
			return true
		}
	}
	return false
}

// Every member of both realms records an adoption, release and detach,
// not only the member that made it (15 tree/adopt, tree/release-detach).
func TestTreeChangesAreRecordedOnEverySide(t *testing.T) {
	x := buildExample(t)
	// p2 adopted C with c2's token: p1 and c1 record it too.
	for _, check := range []struct {
		node  *testNode
		realm realm.RealmID
		kind  realmstate.EventKind
		other realm.RealmID
	}{
		{x.p1, x.P, realmstate.EventAdopted, x.C},
		{x.p2, x.P, realmstate.EventAdopted, x.C},
		{x.c1, x.C, realmstate.EventAdoptedBy, x.P},
		{x.c2, x.C, realmstate.EventAdoptedBy, x.P},
		{x.d1, x.D, realmstate.EventAdoptedBy, x.C},
	} {
		if !hasTreeEvent(t, check.node, check.realm, check.kind, check.other) {
			t.Errorf("%s has no %s %s", check.node.name, check.kind, check.other)
		}
	}
	// p1 releases S: s1 records the release from P, p2 the release of S.
	if _, err := x.p1.svc.Release(context.Background(), x.P, x.S); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	if !hasTreeEvent(t, x.s1, x.S, realmstate.EventReleasedFrom, x.P) {
		t.Error("s1 does not record its release from P")
	}
	if !hasTreeEvent(t, x.p2, x.P, realmstate.EventReleased, x.S) {
		t.Error("p2 does not record that P released S")
	}
	// c2 detaches C: c1 records the detach from P, p1 the detach of C.
	if _, err := x.c2.svc.Detach(context.Background(), x.C); err != nil {
		t.Fatal(err)
	}
	x.c2.wait()
	x.settle(3)
	if !hasTreeEvent(t, x.c1, x.C, realmstate.EventDetached, x.P) {
		t.Error("c1 does not record that C detached from P")
	}
	if !hasTreeEvent(t, x.p1, x.P, realmstate.EventDetached, x.C) {
		t.Error("p1 does not record that C detached")
	}
}
