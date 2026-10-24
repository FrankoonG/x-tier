package xrayconfig

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// A node removed from its realm still compiles the route with what it
// holds, so a new connection reaches the exit and is refused there, but
// the route's authority changes: the sessions it carried end with the
// removal (11 §10.7, 15 fault/kick-mid-session).
func TestARemovalEndsTheSessionsOfARouteThroughTheTree(t *testing.T) {
	f := newRouteFixture(t)
	_, first := f.compile(t)
	realms := f.realms()
	realms.Removed = []realm.TreeID{realm.TreeOf(f.realm)}
	_, removed, err := compileRouteIntentWith(f.cfg, "via-b", realms)
	if err != nil {
		t.Fatal(err)
	}
	if removed.State != RouteStateReady || len(removed.Lanes) == 0 {
		t.Fatalf("the removed node's route no longer compiles: %+v", removed)
	}
	if removed.SecurityDigest == first.SecurityDigest {
		t.Fatal("the removal kept the route's authority: its sessions live on")
	}
	realms.Removed = []realm.TreeID{realm.TreeOf("realm-" + "x234567abcdefghijklmnopqrs")}
	_, other, err := compileRouteIntentWith(f.cfg, "via-b", realms)
	if err != nil {
		t.Fatal(err)
	}
	if other.SecurityDigest != first.SecurityDigest {
		t.Fatal("a removal from another tree changed this route's authority")
	}
}
