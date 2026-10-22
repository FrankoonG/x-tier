package localview

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
)

func testRealm(name string) realm.RealmID {
	raw := sha256.Sum256([]byte(name))
	return realm.RealmID(realm.RealmIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:realm.RealmIDSize])))
}

func testNode(t *testing.T, name string) identity.NodeID {
	t.Helper()
	seed := sha256.Sum256([]byte(name))
	id, err := identity.NewNodeID(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func member(id identity.NodeID, home realm.RealmID, name string, online bool, addresses ...string) realmdir.Member {
	m := realmdir.Member{Node: id, Realm: home, Profile: &realmdir.MemberProfile{NodeID: id, DisplayName: name,
		Software: realmdir.Software{Rendr: "2.0.0"}}, ProfileEpoch: 1}
	if online {
		m.Presence = &realmdir.MemberPresence{NodeID: id}
	}
	if len(addresses) > 0 {
		inbound := realmdir.InboundLocator{NodeID: id, InboundID: "node-main"}
		for _, address := range addresses {
			inbound.Locators = append(inbound.Locators, realmdir.Locator{Address: address})
		}
		m.Inbounds = []realmdir.InboundLocator{inbound}
	}
	return m
}

// tiers stands in for realm.Evaluate: a fixed table per target realm.
func tiers(table map[realm.RealmID]realm.Decision) realmdir.Evaluator {
	return func(_, target realm.RealmID, _ realm.TreeSnapshot) realm.Decision {
		if decision, ok := table[target]; ok {
			return decision
		}
		return realm.Decision{Tier: realm.TierInvisible}
	}
}

func TestTopologyCarriesTiersAndOnlyUsableEdges(t *testing.T) {
	P, S, X := testRealm("P"), testRealm("S"), testRealm("X")
	self, peer, parent, sibling, quiet, stale := testNode(t, "self"), testNode(t, "peer"), testNode(t, "parent"), testNode(t, "sibling"), testNode(t, "quiet"), testNode(t, "stale")
	expired := member(stale, X, "stale", true, "198.51.100.9:443")
	expired.ProfileExpired = true
	behind := member(quiet, X, "quiet", true, "198.51.100.8:443")
	behind.Behind, behind.Inbounds = true, nil
	view := realmdir.View{Self: X, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(X)}, Realms: []realmdir.RealmView{
		{ID: X, Parent: P, Members: []realmdir.Member{member(self, X, "self", true), member(peer, X, "peer", true, "127.0.0.1:443", "203.0.113.5:443"), behind, expired}},
		{ID: P, Members: []realmdir.Member{member(parent, P, "parent", false, "203.0.113.6:443")}},
		{ID: S, Parent: P, Members: []realmdir.Member{member(sibling, S, "sibling", true, "203.0.113.7:443")}},
	}}
	evaluate := tiers(map[realm.RealmID]realm.Decision{
		X: {Tier: realm.TierFullControl, SameRealm: true},
		P: {Tier: realm.TierDirectForward},
		S: {Tier: realm.TierVisible},
	})
	v, err := build(evaluate, self, view)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[identity.NodeID]Node{}
	for _, n := range v.Nodes {
		byID[n.ID] = n
	}
	if _, ok := byID[stale]; ok {
		t.Fatal("node with an expired profile entered the topology")
	}
	if got := byID[peer].Decision.DisplayTier(); got != "member" {
		t.Fatalf("same-realm peer reads %q", got)
	}
	if byID[sibling].Usable() || byID[sibling].Decision.Tier != realm.TierVisible {
		t.Fatal("sibling became usable")
	}
	if len(byID[peer].Inbounds) != 1 || len(byID[peer].Inbounds[0].Locators) != 1 || byID[peer].Inbounds[0].Locators[0].Address != "203.0.113.5:443" {
		t.Fatal("undialable locator kept")
	}
	raw, err := json.Marshal(byID[parent])
	if err != nil || !strings.Contains(string(raw), `"tier":{"tier":"direct_forward"`) {
		t.Fatalf("node JSON = %s, %v", raw, err)
	}

	topo := v.Topology()
	if topo.Local != route.NodeID(self) || len(topo.Nodes) != 5 {
		t.Fatalf("topology has %d nodes", len(topo.Nodes))
	}
	edges := map[route.NodeID]route.Edge{}
	for _, e := range topo.Edges {
		if e.From != topo.Local {
			t.Fatal("edge between other nodes invented")
		}
		edges[e.To] = e
	}
	if e := edges[route.NodeID(peer)]; !e.Enabled {
		t.Fatal("usable online peer has no enabled edge")
	}
	if e := edges[route.NodeID(parent)]; e.Enabled || e.DisabledCause != "realm.offline" {
		t.Fatalf("offline parent edge = %+v", e)
	}
	if e := edges[route.NodeID(quiet)]; e.Enabled || e.DisabledCause != "realm.member_behind" {
		t.Fatalf("behind member edge = %+v", e)
	}
	if _, ok := edges[route.NodeID(sibling)]; ok {
		t.Fatal("visible-only sibling got an edge")
	}
}

func TestInvisibleRealmsAndForeignViewsAreRejected(t *testing.T) {
	X, Y := testRealm("X"), testRealm("Y")
	self, other := testNode(t, "self"), testNode(t, "other")
	view := realmdir.View{Self: X, Realms: []realmdir.RealmView{
		{ID: X, Members: []realmdir.Member{member(self, X, "self", true)}},
		{ID: Y, Members: []realmdir.Member{member(other, Y, "other", true, "203.0.113.9:443")}},
	}}
	v, err := build(tiers(map[realm.RealmID]realm.Decision{X: {Tier: realm.TierFullControl, SameRealm: true}}), self, view)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range v.Nodes {
		if n.ID == other {
			t.Fatal("invisible node listed")
		}
	}
	if _, err := build(tiers(nil), other, view); !errors.Is(err, ErrInvalid) {
		t.Fatal("view of another node's tree accepted")
	}
}

func TestStandaloneIsTheLocalNodeAlone(t *testing.T) {
	self := testNode(t, "alone")
	topo := Standalone(self, "alone").Topology()
	if topo.Local != route.NodeID(self) || len(topo.Nodes) != 1 || len(topo.Edges) != 0 || topo.Nodes[route.NodeID(self)].DisplayName != "alone" {
		t.Fatalf("standalone topology = %+v", topo)
	}
}

func TestNodeInTwoTreesGetsOneEdgePreferringTheUsableOne(t *testing.T) {
	X, Y := testRealm("X"), testRealm("Y")
	self, shared := testNode(t, "self"), testNode(t, "shared")
	treeX := realmdir.View{Self: X, Realms: []realmdir.RealmView{{ID: X, Members: []realmdir.Member{member(self, X, "self", true), member(shared, X, "shared", false, "203.0.113.1:443")}}}}
	treeY := realmdir.View{Self: Y, Realms: []realmdir.RealmView{{ID: Y, Members: []realmdir.Member{member(self, Y, "self", true), member(shared, Y, "shared", true, "203.0.113.1:443")}}}}
	same := tiers(map[realm.RealmID]realm.Decision{X: {Tier: realm.TierFullControl, SameRealm: true}, Y: {Tier: realm.TierFullControl, SameRealm: true}})
	v, err := build(same, self, treeX, treeY)
	if err != nil {
		t.Fatal(err)
	}
	topo := v.Topology()
	if len(topo.Edges) != 1 || !topo.Edges[0].Enabled {
		t.Fatalf("edges = %+v", topo.Edges)
	}
}
