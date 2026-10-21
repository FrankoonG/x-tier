package route

import "testing"

func TestDistinctHopSequencesNeverShareCompiledLeafID(t *testing.T) {
	topology := baseTopology()
	topology.AddNode(Node{ID: "B-C", RendrCapable: true, InstanceID: "inst-BC"})
	for _, edge := range [][2]NodeID{{"A", "B"}, {"B", "C"}, {"C", "D"}, {"A", "B-C"}, {"B-C", "D"}} {
		addOutbound(&topology, edge[0], edge[1], true)
	}
	compiled, err := Compile(topology, RouteIntent{Paths: []string{"B/C/D", "B-C/D"}, Strategy: StrategyBond})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Leaves) != 2 || compiled.Leaves[0].ID == compiled.Leaves[1].ID {
		t.Fatal("different complete routes were assigned the same leaf identity")
	}
	if compiled.Target.Children[0].Name == compiled.Target.Children[1].Name {
		t.Fatal("different routes would collide in the Rendr target graph")
	}
}

func TestPathIDUsesTheSameSegmentsAsTheResolver(t *testing.T) {
	canonical := PathID("B/C/D")
	for _, alias := range []string{" B / C / D ", `B\C\D`, "B//C/D"} {
		if PathID(alias) != canonical {
			t.Fatalf("equivalent parsed route has a different ID: %q", alias)
		}
	}
	for _, different := range []string{"B-C/D", "B/C-D", "B-C-D", "B C/D", "B/C/D-E", "C/B/D"} {
		if PathID(different) == canonical {
			t.Fatalf("different hop sequence aliases the same path ID: %q", different)
		}
	}
}
