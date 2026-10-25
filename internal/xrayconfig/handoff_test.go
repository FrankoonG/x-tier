package xrayconfig

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
)

// installGrant gives keys the forward grant ancestor issues to grantee at
// both epochs, derived from a fresh ancestor key as its members would.
func installGrant(t *testing.T, keys *realmkey.KeyRing, ancestor realm.RealmID, ancestorEpoch realm.Epoch, grantee realm.RealmID, granteeEpoch realm.Epoch) realmkey.Grant {
	t.Helper()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	root, err := realmkey.DeriveRoot(key, ancestor, ancestorEpoch)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := root.ForwardGrant(grantee, granteeEpoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.InstallGrant(grant); err != nil {
		t.Fatal(err)
	}
	return grant
}

// D's route to P is handed off at C1 (13 §8): the route is ready, its only
// outbound dials C1 with the grant C issued to D, and every session names
// P1 in its OPEN. Route explain reads D → C1 ⇒ P1.
func TestRouteHandedOffAtALastLayerMember(t *testing.T) {
	f, realms, ids := handoffFixture(t)
	C := realms.Trees[0].Tree.Realms[1].ID
	grant := installGrant(t, f.keys, C, realm.FirstEpoch, f.realm, f.epoch)
	for name, hops := range map[string][]identity.NodeID{
		"hand-written": {ids["c1"], ids["p1"]},
		"automatic":    {ids["p1"]},
	} {
		f.setPaths(hops)
		outbounds, binding, err := compileRouteIntentWith(f.cfg, "via-b", realms)
		if err != nil {
			t.Fatal(err)
		}
		if binding.State != RouteStateReady || binding.Error != nil {
			t.Fatalf("%s: state %s, error %+v", name, binding.State, binding.Error)
		}
		if !slices.Equal(binding.Exit, []identity.NodeID{ids["p1"]}) || binding.Plan.RendrTerminal != route.NodeID(ids["c1"]) {
			t.Fatalf("%s: exit %v, rendr terminal %s", name, binding.Exit, binding.Plan.RendrTerminal)
		}
		if _, err := xrayrt.NewGenerationConfig(outbounds); err != nil {
			t.Fatal(err)
		}
		address, port, account := vlessUser(t, outbounds[0])
		want := grantCredentialAccount(t, grant, realmkey.InboundTarget{Node: ids["c1"], InboundID: "node-in", Protocol: realmkey.ProtocolVLESS})
		if address != "203.0.113.31" || port != 443 || account != want {
			t.Fatalf("%s: outbound dials %s:%d with another account", name, address, port)
		}
		segments := binding.Plan.Paths[0].Segments
		if len(segments) != 2 || segments[0].To != route.NodeID(ids["c1"]) || segments[1].Method != route.MethodHandoff ||
			segments[1].From != route.NodeID(ids["c1"]) || segments[1].To != route.NodeID(ids["p1"]) {
			t.Fatalf("%s: segments %+v, want d1 → c1 ⇒ p1", name, segments)
		}
	}
	// The sequence after the hand-off is part of what sessions depend on:
	// another one retires them.
	f.setPaths([]identity.NodeID{ids["c1"], ids["p1"]})
	_, binding, err := compileRouteIntentWith(f.cfg, "via-b", realms)
	if err != nil {
		t.Fatal(err)
	}
	intent := f.cfg.RouteIntents["via-b"]
	other := clonePlan(*binding.Plan)
	other.Paths[0].Exit = []route.NodeID{route.NodeID(ids["d2"])}
	first, second := binding, binding
	if sealRouteBinding(&first, intent, binding.Plan, nil, nil, nil) != nil || sealRouteBinding(&second, intent, &other, nil, nil, nil) != nil {
		t.Fatal("seal failed")
	}
	if first.SecurityDigest == second.SecurityDigest {
		t.Fatal("the security digest does not bind the hand-off sequence")
	}
}

// handOffNode is the example tree seen from c1, the hand-off node: P >
// C[last] > D, and S under P. c1 holds C's key and the grant P issued to C.
type handOffNode struct {
	f          *routeFixture
	realms     *RouteRealms
	ids        map[string]identity.NodeID
	P, S, C, D realm.RealmID
	grant      realmkey.Grant
	tree       realm.TreeID
}

func newHandOffNode(t *testing.T) handOffNode {
	t.Helper()
	x := handOffNode{f: newRouteFixture(t), ids: map[string]identity.NodeID{
		"c1": routeNode(t, 52), "p1": routeNode(t, 53), "p2": routeNode(t, 56), "s1": routeNode(t, 54), "d1": routeNode(t, 55)}}
	for _, id := range []*realm.RealmID{&x.P, &x.S, &x.C, &x.D} {
		var err error
		if *id, err = realm.NewRealmID(); err != nil {
			t.Fatal(err)
		}
	}
	keys := realmkey.NewKeyRing()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Install(x.C, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	x.grant = installGrant(t, keys, x.P, realm.FirstEpoch, x.C, realm.FirstEpoch)
	x.tree = realm.TreeOf(x.C)
	snapshot := realm.TreeSnapshot{Tree: x.tree, Realms: []realm.TreeRealm{
		{ID: x.P, Epoch: realm.FirstEpoch, Members: []identity.NodeID{x.ids["p1"], x.ids["p2"]}},
		{ID: x.S, Parent: x.P, Epoch: realm.FirstEpoch, Members: []identity.NodeID{x.ids["s1"]}},
		{ID: x.C, Parent: x.P, LastLayer: true, Epoch: realm.FirstEpoch, Members: []identity.NodeID{x.ids["c1"]}},
		{ID: x.D, Parent: x.C, Epoch: realm.FirstEpoch, Members: []identity.NodeID{x.ids["d1"]}},
	}}
	member := func(name string, home realm.RealmID, address string) realmdir.Member {
		return routeMember(x.ids[name], home, realm.FirstEpoch, true, realityLocator(t, x.ids[name], "node-in", address))
	}
	view := realmdir.View{Self: x.C, Tree: snapshot, Realms: []realmdir.RealmView{
		{ID: x.C, Parent: x.P, LastLayer: true, Epoch: realm.FirstEpoch, Held: true, Members: []realmdir.Member{routeMember(x.ids["c1"], x.C, realm.FirstEpoch, true)}},
		{ID: x.D, Parent: x.C, Epoch: realm.FirstEpoch, Members: []realmdir.Member{member("d1", x.D, "203.0.113.51:443")}},
		{ID: x.P, Epoch: realm.FirstEpoch, Members: []realmdir.Member{member("p1", x.P, "203.0.113.41:443"), member("p2", x.P, "203.0.113.42:443")}},
		{ID: x.S, Parent: x.P, Epoch: realm.FirstEpoch, Members: []realmdir.Member{member("s1", x.S, "203.0.113.61:443")}},
	}}
	x.realms = &RouteRealms{Self: x.ids["c1"], Trees: []realmdir.View{view}, Keys: keys}
	return x
}

// c1 compiles the onward leg of a hand-off as a route of its own: planned
// in the principal's tree over c1's directory, dialled with the grant P
// issued to C, so P sees C's traffic (13 §8.3). A leg c1 itself may not
// use, or one in another tree, compiles refused.
func TestHandoffLegsAreRoutesOfTheHandOffNode(t *testing.T) {
	x := newHandOffNode(t)
	up := Handoff{Tree: x.tree, Exit: []identity.NodeID{x.ids["p1"]}}
	along := Handoff{Tree: x.tree, Exit: []identity.NodeID{x.ids["p2"], x.ids["p1"]}}
	sibling := Handoff{Tree: x.tree, Exit: []identity.NodeID{x.ids["s1"]}}
	elsewhere := Handoff{Tree: realm.TreeOf(x.D), Exit: []identity.NodeID{x.ids["p1"]}}
	x.realms.Handoffs = []Handoff{up, along, sibling, elsewhere, up, {Tree: x.tree}}
	legs, outbounds, err := compileHandoffs(x.f.cfg, x.realms)
	if err != nil {
		t.Fatal(err)
	}
	if len(legs) != 4 {
		t.Fatalf("legs = %d, want 4 (duplicates and empty legs dropped)", len(legs))
	}
	if _, err := xrayrt.NewGenerationConfig(outbounds); err != nil {
		t.Fatal(err)
	}
	leg := legs[up.Key()]
	if leg.State != RouteStateReady || leg.OutboundTag != handoffRouteTag(up.Key()) || !slices.Equal(leg.Networks, []string{"tcp", "udp"}) || len(leg.Exit) != 0 {
		t.Fatalf("leg up = %+v", leg)
	}
	var dialled bool
	for _, outbound := range outbounds {
		if outbound.Tag != leg.OutboundTag {
			continue
		}
		address, port, account := vlessUser(t, outbound)
		want := grantCredentialAccount(t, x.grant, realmkey.InboundTarget{Node: x.ids["p1"], InboundID: "node-in", Protocol: realmkey.ProtocolVLESS})
		if address != "203.0.113.41" || port != 443 || account != want {
			t.Fatalf("leg up dials %s:%d with another account", address, port)
		}
		dialled = true
	}
	if !dialled {
		t.Fatal("no outbound carries leg up")
	}
	if leg := legs[along.Key()]; leg.State != RouteStateReady || len(leg.Plan.Paths[0].Hops) != 2 {
		t.Fatalf("leg along = %+v", leg)
	}
	if leg := legs[sibling.Key()]; leg.State != RouteStateUnavailable || leg.Error == nil || leg.Error.Code != route.CodeTerminalTierDenied {
		t.Fatalf("leg to the sibling = %+v", leg)
	}
	if leg := legs[elsewhere.Key()]; leg.State != RouteStateUnavailable || leg.Error == nil || leg.Error.Code != route.CodePathCrossesTrees {
		t.Fatalf("leg in another tree = %+v", leg)
	}
	if handoffRouteTag(up.Key()) == handoffRouteTag(along.Key()) || handoffRouteID(up.Key()) == "" {
		t.Fatal("legs share a tag")
	}
}

// A compile builds at most MaxHandoffs legs.
func TestHandoffLegsAreBounded(t *testing.T) {
	x := newHandOffNode(t)
	for index := range MaxHandoffs + 6 {
		x.realms.Handoffs = append(x.realms.Handoffs, Handoff{Tree: realm.TreeID("tree-" + strconv.Itoa(index)), Exit: []identity.NodeID{x.ids["p1"]}})
	}
	legs, _, err := compileHandoffs(x.f.cfg, x.realms)
	if err != nil {
		t.Fatal(err)
	}
	if len(legs) != MaxHandoffs {
		t.Fatalf("legs = %d, want %d", len(legs), MaxHandoffs)
	}
}
