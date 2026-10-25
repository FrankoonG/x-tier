package route

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// fakeRealiser answers from fixed tables and records what it was asked.
type fakeRealiser struct {
	realisations map[NodeID]Realisation
	mappings     map[NodeID]string
	// targets answers a mapping with another target than asked for.
	targets map[NodeID]MappingTarget
	stale        []NodeID
	asked        []MappingTarget
	observed     []PathPlan
}

func (f *fakeRealiser) Realise(_ realm.TreeID, target NodeID) (Realisation, bool) {
	r, ok := f.realisations[target]
	return r, ok
}

func (f *fakeRealiser) Mapping(_ realm.TreeID, relay NodeID, next MappingTarget) (string, MappingTarget, bool) {
	f.asked = append(f.asked, next)
	listen, ok := f.mappings[relay]
	if target, moved := f.targets[relay]; moved {
		return listen, target, ok
	}
	return listen, next, ok
}

func (f *fakeRealiser) Stale(_ realm.TreeID, target NodeID) { f.stale = append(f.stale, target) }

type countingObserver struct{ path string }

func (countingObserver) LaneOpened()      {}
func (countingObserver) LaneClosed()      {}
func (countingObserver) LaneFailed(error) {}

func (f *fakeRealiser) Observe(_ realm.TreeID, path PathPlan) LaneObserver {
	f.observed = append(f.observed, path)
	return countingObserver{path: path.ID}
}

func planFor(t *testing.T, topo Topology, intent Intent) Plan {
	t.Helper()
	plan, err := PlanRoute(topo, intent, Options{MaxHops: 5})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// exampleTransit is the example tree seen from C1 with two inbounds on D2
// and a second address on C2.
func exampleTransit() (exampleTree, Topology) {
	x := newExampleTree()
	topo := x.topologyFrom("C1", x.realms["C"])
	d2 := topo.Nodes["D2"]
	d2.Memberships[0].Inbounds = []Inbound{nodeInbound("node-main", "203.0.113.10:443", "10.0.0.20:443"), nodeInbound("node-quic", "203.0.113.10:8443")}
	topo.AddNode(d2)
	return x, topo
}

// An undecided target holds the route: it stays as planned, is observed,
// and the route waits for the planner (13 §4.1).
func TestRealiseWaitsForAnUndecidedTarget(t *testing.T) {
	_, topo := exampleTransit()
	plan := planFor(t, topo, single("D2", path("auto", "D2")))
	before := plan.Paths[0].Hops[0]
	r := &fakeRealiser{}
	observers, err := Realise(topo, &plan, r, nil)
	if !errors.Is(err, ErrRealisationPending) {
		t.Fatalf("err=%v, want pending", err)
	}
	if len(plan.Paths[0].Hops) != 1 || !reflect.DeepEqual(plan.Paths[0].Hops[0], before) || len(observers) != 1 || observers[0] == nil {
		t.Fatalf("plan=%+v observers=%v", plan, observers)
	}
	// Without a planner nothing changes and nothing is observed.
	observers, err = Realise(topo, &plan, nil, nil)
	if err != nil || observers[0] != nil {
		t.Fatalf("observers=%v err=%v", observers, err)
	}
}

func TestRealiseAutomaticShapes(t *testing.T) {
	_, topo := exampleTransit()
	for name, tc := range map[string]struct {
		choice Realisation
		want   []HopPlan
	}{
		"direct to the private address": {
			Realisation{Shape: ShapeDirect, Inbound: "node-main", Address: "10.0.0.20:443"},
			[]HopPlan{{Node: "D2", InboundID: "node-main", Address: "10.0.0.20:443", Shape: ShapeDirect}},
		},
		"mapped through C2": {
			Realisation{Shape: ShapeMapped, Relay: "C2", Listen: "203.0.113.10:41234", Inbound: "node-main", Address: "10.0.0.20:443"},
			[]HopPlan{{Node: "C2", Address: "203.0.113.10:41234", Shape: ShapeRelay}, {Node: "D2", InboundID: "node-main", Address: "10.0.0.20:443", Shape: ShapeMapped}},
		},
		"nested through C2": {
			Realisation{Shape: ShapeNested, Relay: "C2", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-quic", Address: "203.0.113.10:8443",
				Fallback: FallbackMappingUnreachable},
			[]HopPlan{{Node: "C2", InboundID: "node-main", Address: "203.0.113.10:443", Shape: ShapeDirect}, {Node: "D2", InboundID: "node-quic", Address: "203.0.113.10:8443", Shape: ShapeNested}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := planFor(t, topo, single("D2", path("auto", "D2")))
			r := &fakeRealiser{realisations: map[NodeID]Realisation{"D2": tc.choice}}
			if _, err := Realise(topo, &plan, r, nil); err != nil {
				t.Fatal(err)
			}
			got := plan.Paths[0].Hops
			if len(got) != len(tc.want) || len(r.stale) != 0 {
				t.Fatalf("hops=%+v stale=%v", got, r.stale)
			}
			for i, want := range tc.want {
				hop := got[i]
				if hop.Node != want.Node || hop.InboundID != want.InboundID || hop.Address != want.Address || hop.Shape != want.Shape {
					t.Fatalf("hop %d = %+v, want %+v", i, hop, want)
				}
				if hop.Realm == "" || hop.Decision.Tier != realm.TierFullControl {
					t.Fatalf("hop %d lost its realm or tier: %+v", i, hop)
				}
			}
			if plan.Paths[0].RendrTerminal != "D2" || len(r.observed) != 1 || len(r.observed[0].Hops) != len(tc.want) {
				t.Fatalf("terminal %q observed %+v", plan.Paths[0].RendrTerminal, r.observed)
			}
			// A nesting that falls back from the relay's mapping says so.
			if plan.Paths[0].Fallback != tc.choice.Fallback {
				t.Fatalf("fallback %q, want %q", plan.Paths[0].Fallback, tc.choice.Fallback)
			}
		})
	}
}

// A realisation the directory no longer supports is not used: the path
// stays as planned, the planner hears about it and the route waits for its
// next choice.
func TestRealiseRefusesAStaleChoice(t *testing.T) {
	_, topo := exampleTransit()
	quiet := topo.Nodes["C2"]
	quiet.Memberships[0].Relay = false
	topo.AddNode(quiet)
	for name, choice := range map[string]Realisation{
		"unknown address":       {Shape: ShapeDirect, Inbound: "node-main", Address: "192.0.2.1:443"},
		"unknown inbound":       {Shape: ShapeDirect, Inbound: "gone", Address: "203.0.113.10:443"},
		"relay offers nothing":  {Shape: ShapeNested, Relay: "C2", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-main", Address: "203.0.113.10:443"},
		"visible-only relay":    {Shape: ShapeNested, Relay: "S1", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-main", Address: "203.0.113.10:443"},
		"relay is the terminal": {Shape: ShapeMapped, Relay: "D2", Listen: "198.51.100.4:1", Inbound: "node-main", Address: "203.0.113.10:443"},
		"relay is this node":    {Shape: ShapeMapped, Relay: "C1", Listen: "198.51.100.4:1", Inbound: "node-main", Address: "203.0.113.10:443"},
		"bad listen":            {Shape: ShapeMapped, Relay: "P1", Listen: "203.0.113.10:0", Inbound: "node-main", Address: "203.0.113.10:443"},
		"listen elsewhere":      {Shape: ShapeMapped, Relay: "P1", Listen: "127.0.0.1:22", Inbound: "node-main", Address: "203.0.113.10:443"},
		"unknown shape":         {Shape: "teleport", Inbound: "node-main", Address: "203.0.113.10:443"},
		"relay inbound refused": {Shape: ShapeNested, Relay: "P1", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-main", Address: "203.0.113.10:443"},
	} {
		t.Run(name, func(t *testing.T) {
			plan := planFor(t, topo, single("D2", path("auto", "D2")))
			before := plan.Paths[0].Hops[0]
			r := &fakeRealiser{realisations: map[NodeID]Realisation{"D2": choice}}
			accept := func(c Candidate) bool { return c.Node != "P1" }
			if _, err := Realise(topo, &plan, r, accept); !errors.Is(err, ErrRealisationPending) {
				t.Fatalf("err=%v, want pending", err)
			}
			if len(plan.Paths[0].Hops) != 1 || !reflect.DeepEqual(plan.Paths[0].Hops[0], before) || len(r.stale) != 1 || r.stale[0] != "D2" {
				t.Fatalf("hops=%+v stale=%v", plan.Paths[0].Hops, r.stale)
			}
		})
	}
}

func TestRealiseNoPathFailsTheRoute(t *testing.T) {
	_, topo := exampleTransit()
	plan := planFor(t, topo, single("D2", path("auto", "D2")))
	r := &fakeRealiser{realisations: map[NodeID]Realisation{"D2": {Shape: ShapeNone}}}
	_, err := Realise(topo, &plan, r, nil)
	expectCode(t, err, CodeNoPath, "D2")
}

// A hand-written path is never rewritten: only its first intermediate node
// may map its port to the hop after it (13 §7.2). P1 relays to C2, which P
// controls, and C2 to D2, which C controls: every relay reaches the hop
// after it (14 WP5.2).
func TestRealiseMapsOnlyTheFirstHandWrittenHop(t *testing.T) {
	_, topo := exampleTransit()
	plan := planFor(t, topo, single("D2", path("hand", "P1", "C2", "D2")))
	r := &fakeRealiser{mappings: map[NodeID]string{"P1": "203.0.113.10:41234", "C2": "203.0.113.10:1"}}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	hops := plan.Paths[0].Hops
	if len(hops) != 3 || hops[0].Node != "P1" || hops[0].Shape != ShapeRelay || hops[0].Address != "203.0.113.10:41234" || hops[0].InboundID != "" ||
		hops[1].Node != "C2" || hops[1].Shape != ShapeMapped || hops[2].Node != "D2" || hops[2].Shape != "" {
		t.Fatalf("hops=%+v", hops)
	}
	if len(r.asked) != 1 || r.asked[0].Node != "C2" || r.asked[0].Inbound != "node-main" || r.asked[0].Address != "203.0.113.10:443" {
		t.Fatalf("asked %+v", r.asked)
	}

	// A relay that answers with an address it did not publish is not used.
	plan = planFor(t, topo, single("D2", path("hand", "C2", "D2")))
	r = &fakeRealiser{mappings: map[NodeID]string{"C2": "10.250.0.1:22"}}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	if plan.Paths[0].Hops[0].Shape != ShapeDirect || plan.Paths[0].Hops[1].Shape == ShapeMapped {
		t.Fatalf("a foreign listen address was used: %+v", plan.Paths[0].Hops)
	}

	// No mapping: the sequence and hops stay exactly as planned.
	plan = planFor(t, topo, single("D2", path("hand", "C2", "D2")))
	before := append([]HopPlan(nil), plan.Paths[0].Hops...)
	r = &fakeRealiser{}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	for i := range before {
		if !reflect.DeepEqual(plan.Paths[0].Hops[i], before[i]) {
			t.Fatalf("hop %d changed: %+v", i, plan.Paths[0].Hops[i])
		}
	}
	// An automatic choice never applies to a hand-written path.
	r = &fakeRealiser{realisations: map[NodeID]Realisation{"D2": {Shape: ShapeNone}}}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
}

// A hand-off path is realised up to its rendr terminal, the hand-off node:
// the segment to it may use transit (13 §8.1). What follows the hand-off
// is the hand-off node's and stays as planned.
func TestRealiseRealisesHandOffPathsUpToTheHandOffNode(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	plan := planFor(t, topo, single("P2", path("via-c1", "D2", "C1", "P1", "P2")))
	r := &fakeRealiser{mappings: map[NodeID]string{"D2": "203.0.113.10:41234"}}
	observers, err := Realise(topo, &plan, r, nil)
	got := plan.Paths[0]
	if err != nil || observers[0] == nil || got.Hops[0].Shape != ShapeRelay || got.Hops[1].Shape != ShapeMapped ||
		got.RendrTerminal != "C1" || !reflect.DeepEqual(got.Exit, []NodeID{"P1", "P2"}) {
		t.Fatalf("plan=%+v observers=%v err=%v", plan, observers, err)
	}

	// Automatic: the planner decides how this node reaches the hand-off
	// node, here through D2 nested; the hand-off itself is unchanged.
	plan = planFor(t, topo, single("P1", path("auto", "P1")))
	r = &fakeRealiser{realisations: map[NodeID]Realisation{"C1": {Shape: ShapeNested, Relay: "D2",
		RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-main", Address: "203.0.113.10:443"}}}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	got = plan.Paths[0]
	if len(got.Hops) != 2 || got.Hops[0].Node != "D2" || got.Hops[1].Node != "C1" || got.Hops[1].Shape != ShapeNested ||
		got.RendrTerminal != "C1" || !reflect.DeepEqual(got.Exit, []NodeID{"P1"}) {
		t.Fatalf("automatic hand-off realised as %+v", got)
	}
	segments := got.SegmentsFrom("D1")
	if len(segments) != 3 || segments[1].Method != MethodNesting || segments[2].Method != MethodHandoff || segments[2].To != "P1" {
		t.Fatalf("segments = %+v, want D1 → D2 → C1 ⇒ P1", segments)
	}
	// Undecided, the route waits for the planner like any automatic path.
	plan = planFor(t, topo, single("P1", path("auto", "P1")))
	if _, err := Realise(topo, &plan, &fakeRealiser{}, nil); !errors.Is(err, ErrRealisationPending) {
		t.Fatalf("err = %v, want ErrRealisationPending", err)
	}
}

func TestFateGroupsJoinPathsThroughACommonNode(t *testing.T) {
	hop := func(node NodeID) HopPlan { return HopPlan{Node: node} }
	plan := Plan{Paths: []PathPlan{
		{ID: "direct", Hops: []HopPlan{hop("T")}},
		{ID: "via-r1", Hops: []HopPlan{hop("R1"), hop("T")}},
		{ID: "via-r2", Hops: []HopPlan{hop("R2"), hop("T")}},
		{ID: "via-r2-r3", Hops: []HopPlan{hop("R3"), hop("R2"), hop("T")}},
		{ID: "via-r3", Hops: []HopPlan{hop("R3"), hop("T")}},
		{ID: "via-r4", Hops: []HopPlan{hop("R4"), hop("T")}},
	}}
	AssignFateGroups(&plan)
	groups := map[string]string{}
	for _, p := range plan.Paths {
		groups[p.ID] = p.FateGroup
	}
	if groups["direct"] != "" {
		t.Fatalf("a direct path got group %q", groups["direct"])
	}
	// R2 and R3 are joined through via-r2-r3; the group is named after the
	// smallest NodeID in it.
	if groups["via-r2"] != FateGroupName("R2") || groups["via-r2-r3"] != groups["via-r2"] || groups["via-r3"] != groups["via-r2"] {
		t.Fatalf("groups=%v", groups)
	}
	if groups["via-r1"] != FateGroupName("R1") || groups["via-r4"] != FateGroupName("R4") || groups["via-r1"] == groups["via-r4"] {
		t.Fatalf("groups=%v", groups)
	}
	for _, p := range plan.Paths {
		if len(p.FateGroup) > 64 || (p.FateGroup != "" && !strings.HasPrefix(p.FateGroup, FateGroupPrefix)) {
			t.Fatalf("group %q", p.FateGroup)
		}
	}
	// A real NodeID is 69 characters; its group name fits rendr's 64 bytes.
	long := NodeID("xtier-v2-ed25519-" + strings.Repeat("a", 52))
	if name := FateGroupName(long); len(name) != 18 || name != FateGroupName(long) {
		t.Fatalf("name %q", name)
	}
	// Under a selector nothing warns; under a bond every path whose group
	// another path shares does (13 §9.4).
	for _, p := range plan.Paths {
		if len(p.Warnings) != 0 {
			t.Fatalf("selector path %s warns %v", p.ID, p.Warnings)
		}
	}
	plan.Strategy = StrategyBond
	AssignFateGroups(&plan)
	for _, p := range plan.Paths {
		shared := p.ID == "via-r2" || p.ID == "via-r2-r3" || p.ID == "via-r3"
		if got := slices.Contains(p.Warnings, WarningFateGroupShared); got != shared {
			t.Fatalf("bond path %s warnings %v, shared %v", p.ID, p.Warnings, shared)
		}
	}
	// Recomputing on a changed plan drops a group that no longer applies.
	plan.Paths[1].Hops = []HopPlan{hop("T")}
	AssignFateGroups(&plan)
	if plan.Paths[1].FateGroup != "" {
		t.Fatalf("stale group %q", plan.Paths[1].FateGroup)
	}
	if again := plan.Paths[2].Warnings; len(again) != 1 {
		t.Fatalf("recomputing repeated a warning: %v", again)
	}
}

// A hand-written path's relay may map to another published address of the
// hop after it than the one derived, when it could not verify that one
// (13 §5.4, §7.2): the hop then speaks to the inbound at that address.
func TestRealiseTakesTheAddressTheRelayMapsTo(t *testing.T) {
	_, topo := exampleTransit()
	plan := planFor(t, topo, single("D2", path("hand", "C2", "D2")))
	if plan.Paths[0].Hops[1].Address != "203.0.113.10:443" {
		t.Fatalf("derived %+v", plan.Paths[0].Hops[1])
	}
	r := &fakeRealiser{mappings: map[NodeID]string{"C2": "203.0.113.10:41234"},
		targets: map[NodeID]MappingTarget{"C2": {Node: "D2", Inbound: "node-main", Address: "10.0.0.20:443"}}}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	hops := plan.Paths[0].Hops
	if hops[0].Shape != ShapeRelay || hops[1].Shape != ShapeMapped || hops[1].Address != "10.0.0.20:443" || hops[1].InboundID != "node-main" || hops[1].Node != "D2" {
		t.Fatalf("hops=%+v", hops)
	}
	// An address the node never published is not taken.
	plan = planFor(t, topo, single("D2", path("hand", "C2", "D2")))
	r.targets["C2"] = MappingTarget{Node: "D2", Inbound: "node-main", Address: "192.0.2.9:443"}
	if _, err := Realise(topo, &plan, r, nil); err != nil {
		t.Fatal(err)
	}
	if hops := plan.Paths[0].Hops; hops[0].Shape == ShapeRelay || hops[1].Address != "203.0.113.10:443" {
		t.Fatalf("a foreign target was used: %+v", hops)
	}
}
