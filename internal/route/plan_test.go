package route

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func testRealmID(name string) realm.RealmID {
	raw := sha256.Sum256([]byte(name))
	return realm.RealmID(realm.RealmIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:realm.RealmIDSize])))
}

// exampleTree is 10 §4.4 cut down: P > C (last layer) > D, and S under P.
// Every realm has two members named after it.
type exampleTree struct {
	snapshot realm.TreeSnapshot
	realms   map[string]realm.RealmID
}

func newExampleTree() exampleTree {
	P, S, C, D := testRealmID("P"), testRealmID("S"), testRealmID("C"), testRealmID("D")
	members := func(name string) []identity.NodeID {
		return []identity.NodeID{identity.NodeID(name + "1"), identity.NodeID(name + "2")}
	}
	return exampleTree{
		snapshot: realm.TreeSnapshot{Tree: realm.TreeOf(D), Realms: []realm.TreeRealm{
			{ID: P, Epoch: 1, Members: members("P")},
			{ID: S, Parent: P, Epoch: 1, Members: members("S")},
			{ID: C, Parent: P, LastLayer: true, Epoch: 1, Members: members("C")},
			{ID: D, Parent: C, Epoch: 1, Members: members("D")},
		}},
		realms: map[string]realm.RealmID{"P": P, "S": S, "C": C, "D": D},
	}
}

func nodeInbound(id string, addresses ...string) Inbound {
	return Inbound{ID: id, Protocol: "vless", Stream: true, Addresses: addresses}
}

// topologyFrom builds the topology node selfNode (in realm self) sees: the
// tier of every member comes from realm.Evaluate on the example tree.
func (x exampleTree) topologyFrom(selfNode string, self realm.RealmID) Topology {
	t := Topology{Local: NodeID(selfNode)}
	t.AddTree(x.snapshot)
	for _, r := range x.snapshot.Realms {
		decision := realm.Evaluate(self, r.ID, x.snapshot)
		if decision.Tier == realm.TierInvisible {
			continue
		}
		for _, member := range r.Members {
			if string(member) == selfNode {
				continue
			}
			t.AddNode(Node{ID: NodeID(member), RendrCapable: true, Memberships: []Membership{{
				Tree: x.snapshot.Tree, Realm: r.ID, Decision: decision, Online: true, Relay: true,
				Inbounds: []Inbound{nodeInbound("node-main", "203.0.113.10:443")},
			}}})
		}
	}
	return t
}

func codeOf(t *testing.T, err error) (string, NodeID) {
	t.Helper()
	var compile *CompileError
	if !errors.As(err, &compile) {
		t.Fatalf("expected a CompileError, got %v", err)
	}
	return compile.Code, compile.Node
}

func expectCode(t *testing.T, err error, code string, node NodeID) {
	t.Helper()
	got, gotNode := codeOf(t, err)
	if got != code || gotNode != node {
		t.Fatalf("got %s at %q, want %s at %q", got, gotNode, code, node)
	}
}

func single(terminal NodeID, paths ...PathIntent) Intent {
	return Intent{Terminal: terminal, Strategy: StrategySelector, Paths: paths}
}

func path(id string, hops ...NodeID) PathIntent { return PathIntent{ID: id, Hops: hops} }

func TestPlanDerivesTheDirectHopFromTheDirectory(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	node := topo.Nodes["D2"]
	node.Memberships[0].Inbounds = []Inbound{
		nodeInbound("z-public", "198.51.100.20:443"),
		nodeInbound("a-private", "10.0.0.2:443", "192.168.1.2:443"),
		nodeInbound("b-mixed", "100.64.0.9:443", "node.example:443", "203.0.113.2:443"),
		{ID: "a-packet", Protocol: "hysteria2", Stream: false, Addresses: []string{"198.51.100.1:443"}},
	}
	topo.AddNode(node)
	plan, err := PlanRoute(topo, single("D2", path("auto", "D2")), Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	if plan.RendrTerminal != "D2" || len(plan.Paths) != 1 || !plan.Paths[0].Automatic || plan.Paths[0].Transit() || plan.Paths[0].Handoff() {
		t.Fatalf("plan=%+v", plan)
	}
	hop := plan.Paths[0].Hops[0]
	// Public before private, then inbound ID, then published order; the
	// packet-only inbound never carries a rendr carrier.
	if hop.InboundID != "b-mixed" || hop.Address != "node.example:443" || hop.Shape != ShapeDirect || !hop.Decision.SameRealm || !hop.Online {
		t.Fatalf("hop=%+v", hop)
	}

	// Accept removes what this node cannot dial or has no credential for.
	plan, err = PlanRoute(topo, single("D2", path("auto", "D2")), Options{MaxHops: 5, Accept: func(c Candidate) bool {
		return c.Inbound.ID == "a-private" && c.Address != "10.0.0.2:443"
	}})
	if err != nil {
		t.Fatal(err)
	}
	if hop := plan.Paths[0].Hops[0]; hop.InboundID != "a-private" || hop.Address != "192.168.1.2:443" {
		t.Fatalf("hop=%+v", hop)
	}

	_, err = PlanRoute(topo, single("D2", path("auto", "D2")), Options{MaxHops: 5, Accept: func(Candidate) bool { return false }})
	expectCode(t, err, CodeHopNoUsableInbound, "D2")
}

func TestPlanUsesOnlyTheEvaluatorsTier(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	// D directly uses its own realm and C (a recognising ancestor).
	for _, terminal := range []NodeID{"D2", "C1"} {
		plan, err := PlanRoute(topo, single(terminal, path("auto", terminal)), Options{MaxHops: 5})
		if err != nil {
			t.Fatalf("%s: %v", terminal, err)
		}
		hop := plan.Paths[0].Hops[0]
		if hop.Decision.Tier != realm.Evaluate(x.realms["D"], hop.Realm, x.snapshot).Tier {
			t.Fatalf("%s: decision %+v does not match the evaluator", terminal, hop.Decision)
		}
	}
	// S is only visible from D.
	_, err := PlanRoute(topo, single("S1", path("auto", "S1")), Options{MaxHops: 5})
	expectCode(t, err, CodeTerminalTierDenied, "S1")
	_, err = PlanRoute(topo, single("C1", path("via-s", "S1", "C1")), Options{MaxHops: 5})
	expectCode(t, err, CodeHopTierDenied, "S1")
	// P is via_forward from D: only through a member of C, the last layer.
	// Automatic, the planner picks that member itself (13 §8.1).
	plan, err := PlanRoute(topo, single("P1", path("auto", "P1")), Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Paths[0]; got.RendrTerminal != "C1" || len(got.Hops) != 1 || got.Hops[0].Node != "C1" || !slices.Equal(got.Exit, []NodeID{"P1"}) {
		t.Fatalf("automatic via-forward path = %+v", got)
	}
	_, err = PlanRoute(topo, single("P1", path("skip", "D2", "P1")), Options{MaxHops: 5})
	expectCode(t, err, CodeHandoffInvalid, "P1")
}

// An automatic path to a via-forward terminal hands off at the first member
// of the last-layer realm, by NodeID, that this node can use: one that runs
// rendr and publishes an inbound it can dial (13 §8.1).
func TestPlanAutomaticHandOffPicksAUsableLastLayerMember(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	c1 := topo.Nodes["C1"]
	c1.RendrCapable = false
	topo.AddNode(c1)
	plan, err := PlanRoute(topo, single("P2", path("auto", "P2")), Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	got := plan.Paths[0]
	if !got.Automatic || got.RendrTerminal != "C2" || got.Hops[0].Shape != ShapeDirect || !slices.Equal(got.Exit, []NodeID{"P2"}) {
		t.Fatalf("plan = %+v", got)
	}
	segments := got.SegmentsFrom("D1")
	if len(segments) != 2 || segments[0].To != "C2" || segments[0].Method != MethodDirect ||
		segments[1].From != "C2" || segments[1].To != "P2" || segments[1].Method != MethodHandoff {
		t.Fatalf("segments = %+v, want D1 → C2 ⇒ P2", segments)
	}
	// C2 publishes nothing this node can dial either: no member hands off.
	_, err = PlanRoute(topo, single("P2", path("auto", "P2")), Options{MaxHops: 5, Accept: func(c Candidate) bool { return c.Node != "C2" }})
	expectCode(t, err, CodeNoPath, "P2")
}

// Every node after a hand-off must be one the same last-layer realm hands
// off for this node, and every path of a route hands off along the same
// nodes: one rendr session carries one OPEN.
func TestPlanHandOffTailAndSharedExit(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	// S is a sibling: visible from D, never carried on for it.
	_, err := PlanRoute(topo, single("S1", path("via-p", "C1", "P1", "S1")), Options{MaxHops: 5})
	expectCode(t, err, CodeHandoffInvalid, "S1")
	// D2 is D's own realm; C1 has full control of it, D2 is not above C.
	_, err = PlanRoute(topo, single("D2", path("back-down", "C1", "P1", "D2")), Options{MaxHops: 5})
	expectCode(t, err, CodeHandoffInvalid, "D2")
	// Two paths through different C members end on different rendr nodes.
	_, err = PlanRoute(topo, single("P1", path("a", "C1", "P1"), path("b", "C2", "P1")), Options{MaxHops: 5})
	expectCode(t, err, CodePathsTerminalMismatch, "C2")
	// The same hand-off node, but along different nodes after it.
	_, err = PlanRoute(topo, single("P1", path("a", "C1", "P1"), path("b", "C1", "P2", "P1")), Options{MaxHops: 5})
	expectCode(t, err, CodePathsTerminalMismatch, "C1")
	// The same hand-off along two ways to C1 is one route.
	plan, err := PlanRoute(topo, single("P1", path("a", "C1", "P1"), path("b", "D2", "C1", "P1")), Options{MaxHops: 5})
	if err != nil || plan.RendrTerminal != "C1" {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
}

// Options.Tree keeps a path in one tree: a hand-off node plans only in the
// tree of the principal that handed the flow over.
func TestPlanTreeOption(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("C1", x.realms["C"])
	if _, err := PlanRoute(topo, single("P1", path("up", "P1")), Options{MaxHops: 5, Tree: x.snapshot.Tree}); err != nil {
		t.Fatal(err)
	}
	_, err := PlanRoute(topo, single("P1", path("up", "P1")), Options{MaxHops: 5, Tree: realm.TreeOf(testRealmID("other"))})
	expectCode(t, err, CodePathCrossesTrees, "")
}

func TestPlanHandOffEndsTheLocalPathAtTheLastLayerMember(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	plan, err := PlanRoute(topo, single("P2", path("via-c1", "D2", "C1", "P1", "P2")), Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	got := plan.Paths[0]
	if got.RendrTerminal != "C1" || len(got.Hops) != 2 || got.Hops[1].Node != "C1" || !got.Handoff() || !got.Transit() ||
		len(got.Exit) != 2 || got.Exit[0] != "P1" || got.Exit[1] != "P2" {
		t.Fatalf("path=%+v", got)
	}
	if got.Hops[0].Shape != ShapeDirect || got.Hops[1].Shape != "" {
		t.Fatalf("only the first hop is direct before the transit planner exists: %+v", got.Hops)
	}
	// Hand-off paths through different C members end on different rendr
	// terminals and cannot share a route (13 §9.3).
	_, err = PlanRoute(topo, single("P1", path("c1", "C1", "P1"), path("c2", "C2", "P1")), Options{MaxHops: 5})
	expectCode(t, err, CodePathsTerminalMismatch, "C2")
}

func TestPlanRefusesMalformedPaths(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	opts := Options{MaxHops: 3}
	for name, tc := range map[string]struct {
		intent Intent
		code   string
		node   NodeID
	}{
		"no paths":        {single("D2"), CodePathsEmpty, ""},
		"strategy":        {Intent{Terminal: "D2", Strategy: "peak", Paths: []PathIntent{path("a", "D2")}}, CodeStrategyInvalid, ""},
		"duplicate id":    {single("D2", path("a", "D2"), path("a", "C1", "D2")), CodePathInvalid, ""},
		"wrong terminal":  {single("D2", path("a", "C1")), CodePathInvalid, ""},
		"too long":        {single("D2", path("a", "C1", "C2", "P1", "D2")), CodePathTooLong, ""},
		"repeated node":   {single("D2", path("a", "C1", "C1", "D2")), CodePathCycle, "C1"},
		"through self":    {single("D2", path("a", "D1", "D2")), CodePathCycle, "D1"},
		"unknown node":    {single("D2", path("a", "Z9", "D2")), CodeHopUnknown, "Z9"},
		"no inbound path": {single("D2", path("a", "D2"), path("b", "C1", "D2")), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := PlanRoute(topo, tc.intent, opts)
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			expectCode(t, err, tc.code, tc.node)
		})
	}
	paths := make([]PathIntent, MaxPaths+1)
	for i := range paths {
		paths[i] = path(string(rune('a'+i)), "D2")
	}
	_, err := PlanRoute(topo, single("D2", paths...), opts)
	expectCode(t, err, CodeTooManyPaths, "")
	_, err = PlanRoute(topo, single("D2", path("a", "D2")), Options{})
	expectCode(t, err, CodePathTooLong, "")
}

func TestPlanChecksEveryIntermediateHop(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	relay := topo.Nodes["C1"]
	relay.Memberships[0].Relay = false
	topo.AddNode(relay)
	_, err := PlanRoute(topo, single("D2", path("a", "C1", "D2")), Options{MaxHops: 5})
	expectCode(t, err, CodeHopRelayDisabled, "C1")

	behind := topo.Nodes["C2"]
	behind.Memberships[0].Behind = true
	topo.AddNode(behind)
	_, err = PlanRoute(topo, single("D2", path("a", "C2", "D2")), Options{MaxHops: 5})
	expectCode(t, err, CodeHopNoUsableInbound, "C2")

	plain := topo.Nodes["D2"]
	plain.RendrCapable = false
	topo.AddNode(plain)
	_, err = PlanRoute(topo, single("D2", path("a", "D2")), Options{MaxHops: 5})
	expectCode(t, err, CodeTerminalNotRendr, "D2")
}

func TestPlanKeepsAPathInsideOneTree(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	other := realm.TreeID(testRealmID("other"))
	// Q1 is only in another tree; B1 is in both.
	both := Membership{Tree: other, Realm: testRealmID("Q"), Decision: realm.Decision{Tier: realm.TierFullControl, SameRealm: true},
		Relay: true, Inbounds: []Inbound{nodeInbound("node-other", "203.0.113.30:443")}}
	topo.AddNode(Node{ID: "Q1", RendrCapable: true, Memberships: []Membership{both}})
	b := topo.Nodes["D2"]
	b.Memberships = append(b.Memberships, both)
	topo.AddNode(b)
	topo.AddTree(realm.TreeSnapshot{Tree: other, Realms: []realm.TreeRealm{{ID: both.Realm, Epoch: 1, Members: []identity.NodeID{"D1", "D2", "Q1"}}}})
	_, err := PlanRoute(topo, single("Q1", path("a", "C1", "Q1")), Options{MaxHops: 5})
	expectCode(t, err, CodePathCrossesTrees, "")
	plan, err := PlanRoute(topo, single("Q1", path("a", "D2", "Q1")), Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Paths[0]; got.Tree != other || got.Hops[0].InboundID != "node-other" {
		t.Fatalf("path=%+v", got)
	}
}

func TestPublicAddress(t *testing.T) {
	for address, public := range map[string]bool{
		"203.0.113.1:443": true, "node.example:443": true, "[2001:db8::1]:443": true,
		"10.1.2.3:443": false, "172.16.0.1:443": false, "192.168.0.1:443": false, "100.64.1.1:443": false,
		"[fd00::1]:443": false, "[::ffff:10.0.0.1]:443": false, "127.0.0.1:443": false, "nonsense": false,
	} {
		if PublicAddress(address) != public {
			t.Errorf("PublicAddress(%q) != %v", address, public)
		}
	}
}

func TestSplitPath(t *testing.T) {
	got := SplitPath(" B / C\\T/ ")
	if len(got) != 3 || got[0] != "B" || got[1] != "C" || got[2] != "T" {
		t.Fatalf("got %v", got)
	}
}

// A member the last reachability sample did not reach is passed over for
// an automatic hand-off while another member is left; with none left the
// first usable one is still planned, so a stale sample never strands the
// route.
func TestPlanAutomaticHandOffPassesOverAnUnreachableMember(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	down := map[NodeID]bool{"C1": true}
	unreachable := func(n NodeID) bool { return down[n] }
	plan, err := PlanRoute(topo, single("P1", path("auto", "P1")), Options{MaxHops: 5, Unreachable: unreachable})
	if err != nil || plan.RendrTerminal != "C2" {
		t.Fatalf("plan %+v err %v, want the hand-off at C2", plan, err)
	}
	down["C2"] = true
	plan, err = PlanRoute(topo, single("P1", path("auto", "P1")), Options{MaxHops: 5, Unreachable: unreachable})
	if err != nil || plan.RendrTerminal != "C1" {
		t.Fatalf("plan %+v err %v, want C1 when every member is unreachable", plan, err)
	}
}
