package configops_test

import (
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// exampleTree is 10 §4.4: P > S, P > C (last layer) > D > E.
func exampleTree(t *testing.T) (*realmtest.Tree, map[string]*realmtest.Realm) {
	t.Helper()
	tree := realmtest.New(t)
	p := tree.Realm("P", 2)
	s := tree.Realm("S", 1, realmtest.Parent(p))
	c := tree.Realm("C", 1, realmtest.Parent(p))
	d := tree.Realm("D", 1, realmtest.Parent(c))
	e := tree.Realm("E", 1, realmtest.Parent(d))
	tree.MarkLastLayer(c)
	return tree, map[string]*realmtest.Realm{"P": p, "S": s, "C": c, "D": d, "E": e}
}

func nodesByName(tree *realmtest.Tree, view configops.TreeView) map[string]configops.TreeNodeView {
	out := map[string]configops.TreeNodeView{}
	for _, node := range view.Nodes {
		for _, fixture := range tree.Nodes() {
			if fixture.ID == node.NodeID {
				out[fixture.Name] = node
			}
		}
	}
	return out
}

// The map's data (16 §4.7) from D: every realm D's view recognises, each
// node with D's tier over it and the reason chain, the top-level realm the
// map is named after, and the same tree whichever of its realms names it.
func TestRealmTreeGivesEachNodeItsTierAndReasons(t *testing.T) {
	tree, realms := exampleTree(t)
	rt := realmfake.New(t, tree, "d1")
	list, err := configops.RealmTrees(rt, "")
	if err != nil || len(list.Trees) != 1 {
		t.Fatalf("trees=%+v err=%v", list, err)
	}
	view := list.Trees[0]
	if view.Top != realms["P"].ID || view.SelfRealm != realms["D"].ID || len(view.Realms) != 5 {
		t.Fatalf("tree=%+v", view)
	}
	nodes := nodesByName(tree, view)
	want := map[string]struct {
		tier, firstHop string
		reason         realm.ReasonCode
		about          realm.RealmID
	}{
		"p1": {"via_forward", string(realms["C"].ID), realm.ReasonLastLayerBetween, realms["C"].ID},
		"s1": {"visible", "", realm.ReasonNoLineage, realms["S"].ID},
		"c1": {"direct_forward", "", realm.ReasonRecognisingAncestor, realms["C"].ID},
		"d1": {"member", "", realm.ReasonSameRealm, realms["D"].ID},
		"e1": {"full_control", "", realm.ReasonRecognisedDescendant, realms["E"].ID},
	}
	for name, w := range want {
		node, ok := nodes[name]
		if !ok || node.TierView == nil || node.Tier != w.tier || string(node.FirstHopRealm) != w.firstHop || len(node.Reasons) == 0 ||
			node.Reasons[0].Code != w.reason || node.Reasons[0].Realm != w.about {
			t.Fatalf("%s=%+v (tier %+v)", name, node, node.TierView)
		}
	}
	// p1 is above C's last layer: whatever was sampled, the way to it is a
	// hand-off at a member of C (13 §8).
	if !nodes["d1"].Self || nodes["p1"].Link.Shape != configops.LinkHandoff || nodes["p1"].Link.Via != "" {
		t.Fatalf("d1=%+v p1 link=%+v", nodes["d1"], nodes["p1"].Link)
	}
	for _, name := range []string{"P", "E", "D"} {
		one, err := configops.RealmTrees(rt, realms[name].ID)
		if err != nil || len(one.Trees) != 1 || one.Trees[0].Tree != view.Tree {
			t.Fatalf("tree of %s=%+v err=%v", name, one, err)
		}
	}

	// P's view stops at the last layer: D and E are not in it at all.
	top := realmfake.New(t, tree, "p1")
	list, err = configops.RealmTrees(top, realms["P"].ID)
	if err != nil || len(list.Trees) != 1 || len(list.Trees[0].Realms) != 3 || len(list.Trees[0].Nodes) != 4 || list.Trees[0].Top != realms["P"].ID {
		t.Fatalf("P's tree=%+v err=%v", list, err)
	}
	if _, err := configops.RealmTrees(top, realms["D"].ID); err == nil {
		t.Fatal("P was answered about D, which it does not recognise")
	} else {
		expectCode(t, "D from P", err, configops.CodeRealmUnknown)
	}
}

// The ways come from the planner per tree: a planned mapped way names its
// relay and port and replaces the direct sample; a planned direct way keeps
// the sample's health and latency; a sample alone still shows; a node
// without either stays unobserved. A node this node reaches only by
// forwarding is handed off whatever was sampled or planned for it.
func TestRealmTreeShowsObservedWays(t *testing.T) {
	tree, realms := exampleTree(t)
	rt := realmfake.New(t, tree, "d1")
	decided := time.Date(2026, 10, 24, 1, 2, 3, 0, time.UTC)
	mapped, ok := configops.PlannedLink(configops.LinkMapped, tree.Node("c1").ID, "198.51.100.4:41234", decided)
	if !ok {
		t.Fatal("a mapped way was refused")
	}
	direct, _ := configops.PlannedLink(configops.LinkDirect, "", "", time.Time{})
	treeID := realm.TreeOf(realms["D"].ID)
	rt.Ways = map[realm.TreeID]map[identity.NodeID]configops.LinkView{
		treeID:                          {tree.Node("e1").ID: mapped, tree.Node("c1").ID: direct},
		realm.TreeID("realm-elsewhere"): {tree.Node("p1").ID: direct},
	}
	healthy, unhealthy, latency, sampled := true, false, 12.5, decided.Add(time.Minute)
	rt.Links = map[identity.NodeID]configops.LinkView{
		tree.Node("c1").ID: {Shape: "direct", Healthy: &healthy, LatencyMS: &latency, SampledAt: &sampled},
		tree.Node("e1").ID: {Shape: "direct", Healthy: &unhealthy, SampledAt: &sampled},
		tree.Node("s1").ID: {Shape: "direct", Healthy: &unhealthy, SampledAt: &sampled},
		tree.Node("p1").ID: {Shape: "direct", Healthy: &healthy, LatencyMS: &latency, SampledAt: &sampled},
	}
	list, err := configops.RealmTrees(rt, "")
	if err != nil {
		t.Fatal(err)
	}
	nodes := nodesByName(tree, list.Trees[0])
	if e1 := nodes["e1"].Link; e1.Shape != "mapped" || e1.Via != tree.Node("c1").ID || e1.Port != 41234 || e1.SampledAt == nil || !e1.SampledAt.Equal(decided) ||
		e1.Healthy != nil || e1.LatencyMS != nil {
		t.Fatalf("e1 link=%+v", e1)
	}
	if c1 := nodes["c1"].Link; c1.Shape != "direct" || c1.Via != "" || c1.Healthy == nil || !*c1.Healthy || c1.LatencyMS == nil || *c1.LatencyMS != 12.5 ||
		c1.SampledAt == nil || !c1.SampledAt.Equal(sampled) {
		t.Fatalf("c1 link=%+v", c1)
	}
	if s1 := nodes["s1"].Link; s1.Shape != "direct" || s1.Healthy == nil || *s1.Healthy {
		t.Fatalf("s1 link=%+v", s1)
	}
	if p1 := nodes["p1"].Link; p1.Shape != configops.LinkHandoff || p1.Healthy != nil || p1.LatencyMS != nil || p1.SampledAt != nil {
		t.Fatalf("p1 is above the last layer, yet its link is %+v", p1)
	}
	members, err := configops.RealmMembers(rt, tree.NodeConfig("d1").Config, realms["E"].ID)
	if err != nil || len(members.Members) != 1 || members.Members[0].Link.Shape != "mapped" {
		t.Fatalf("members of E=%+v err=%v", members, err)
	}
	members, err = configops.RealmMembers(rt, tree.NodeConfig("d1").Config, realms["P"].ID)
	if err != nil || len(members.Members) == 0 {
		t.Fatalf("members of P=%+v err=%v", members, err)
	}
	for _, member := range members.Members {
		if member.Link.Shape != configops.LinkHandoff {
			t.Fatalf("member %s of P, above the last layer, has link %+v", member.NodeID, member.Link)
		}
	}
}

func TestPlannedLinkRefusesWhatTheMapCannotShow(t *testing.T) {
	relay := identity.NodeID("node-relay")
	for label, c := range map[string]struct {
		shape  string
		via    identity.NodeID
		listen string
	}{
		"nested without its relay": {configops.LinkNested, "", ""},
		"mapped without its relay": {configops.LinkMapped, "", "198.51.100.4:41234"},
		"an unknown shape":         {"teleport", relay, ""},
		"a hop shape":              {"relay", relay, ""},
	} {
		if link, ok := configops.PlannedLink(c.shape, c.via, c.listen, time.Time{}); ok {
			t.Fatalf("%s=%+v", label, link)
		}
	}
	nested, ok := configops.PlannedLink(configops.LinkNested, relay, "198.51.100.4:41234", time.Time{})
	if !ok || nested.Via != relay || nested.Port != 0 {
		t.Fatalf("nested=%+v", nested)
	}
	none, ok := configops.PlannedLink(configops.LinkNone, "", "", time.Time{})
	if !ok || none.Shape != "none" {
		t.Fatalf("none=%+v", none)
	}
}
