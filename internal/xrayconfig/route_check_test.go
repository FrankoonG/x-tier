package xrayconfig

import (
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
)

// handoffFixture is P > C (last layer) > D seen from d1: P is via forward
// with C as the first hop (10 §4.2 rule 4).
func handoffFixture(t *testing.T) (*routeFixture, *RouteRealms, map[string]identity.NodeID) {
	t.Helper()
	f := newRouteFixture(t)
	ids := map[string]identity.NodeID{"d1": f.a, "d2": routeNode(t, 51), "c1": routeNode(t, 52), "p1": routeNode(t, 53)}
	D := f.realm
	P, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	C, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := realm.TreeSnapshot{Tree: realm.TreeOf(P), Realms: []realm.TreeRealm{
		{ID: P, Epoch: realm.FirstEpoch, Members: []identity.NodeID{ids["p1"]}},
		{ID: C, Parent: P, LastLayer: true, Epoch: realm.FirstEpoch, Members: []identity.NodeID{ids["c1"]}},
		{ID: D, Parent: C, Epoch: f.epoch, Members: []identity.NodeID{ids["d1"], ids["d2"]}},
	}}
	view := realmdir.View{Self: D, Tree: snapshot, Realms: []realmdir.RealmView{
		{ID: D, Parent: C, Epoch: f.epoch, Held: true, Members: []realmdir.Member{
			routeMember(ids["d1"], D, f.epoch, true), routeMember(ids["d2"], D, f.epoch, true, realityLocator(t, ids["d2"], "node-in", "203.0.113.22:443"))}},
		{ID: C, Parent: P, Epoch: realm.FirstEpoch, Members: []realmdir.Member{
			routeMember(ids["c1"], C, realm.FirstEpoch, true, realityLocator(t, ids["c1"], "node-in", "203.0.113.31:443"))}},
		{ID: P, Epoch: realm.FirstEpoch, Members: []realmdir.Member{
			routeMember(ids["p1"], P, realm.FirstEpoch, true, realityLocator(t, ids["p1"], "node-in", "203.0.113.41:443"))}},
	}}
	return f, &RouteRealms{Self: ids["d1"], Trees: []realmdir.View{view}, Keys: f.keys}, ids
}

// A hand-written path below a last layer whose first hop above it does not
// follow a member of the last-layer realm is refused when it is saved with
// route.handoff_invalid (13 §8.1, 16 §6.2); a path the directory merely
// cannot derive yet is not.
func TestCheckRouteIntentRefusesAnInvalidHandoff(t *testing.T) {
	f, realms, ids := handoffFixture(t)
	f.setPaths([]identity.NodeID{ids["d2"], ids["p1"]})
	err := CheckRouteIntent(f.cfg, "via-b", realms)
	var compile *route.CompileError
	if !errors.As(err, &compile) || compile.Code != route.CodeHandoffInvalid || compile.Node != route.NodeID(ids["p1"]) {
		t.Fatalf("err = %v, want route.handoff_invalid at p1", err)
	}
	// The hand-off at a C member is the path's shape, accepted.
	f.setPaths([]identity.NodeID{ids["c1"], ids["p1"]})
	if err := CheckRouteIntent(f.cfg, "via-b", realms); err != nil {
		t.Fatalf("d1 / c1 / p1: %v", err)
	}
	// A node the directory does not know is the route's state, not a save
	// refusal: it may simply not have synced yet.
	f.setPaths([]identity.NodeID{routeNode(t, 60)})
	if err := CheckRouteIntent(f.cfg, "via-b", realms); err != nil {
		t.Fatalf("unknown node: %v", err)
	}
	// Without realm state nothing is checked.
	f.setPaths([]identity.NodeID{ids["d2"], ids["p1"]})
	if err := CheckRouteIntent(f.cfg, "via-b", nil); err != nil {
		t.Fatalf("no realms: %v", err)
	}
}

// Explain plans every route as a compile would and names the refusal, also
// for a route no user chooses (15 path/refuse-hop): a node outside the
// directory is route.hop_unknown at that hop.
func TestPlanRouteIntentNamesTheRefusedHop(t *testing.T) {
	f, realms, ids := handoffFixture(t)
	stranger := routeNode(t, 61)
	f.setPaths([]identity.NodeID{stranger, ids["p1"]})
	var compile *route.CompileError
	if err := PlanRouteIntent(f.cfg, "via-b", realms); !errors.As(err, &compile) || compile.Code != route.CodeHopUnknown || compile.Node != route.NodeID(stranger) {
		t.Fatalf("err = %v", err)
	}
	// d2, a member of d1's realm, plans.
	f.setPaths([]identity.NodeID{ids["d2"]})
	if err := PlanRouteIntent(f.cfg, "via-b", realms); err != nil {
		t.Fatalf("d1 / d2: %v", err)
	}
}
