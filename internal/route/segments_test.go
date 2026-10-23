package route

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Route explain says, segment by segment, how the bytes travel (13 §12.3):
// A → R1 (port mapping 198.51.100.4:41234) → T, A → R1 (nesting) → T and
// D → C1 ⇒ P1.
func TestSegmentsSayHowEachStepCarries(t *testing.T) {
	_, topo := exampleTransit()
	for name, tc := range map[string]struct {
		choice Realisation
		want   []Segment
	}{
		"direct": {
			Realisation{Shape: ShapeDirect, Inbound: "node-main", Address: "10.0.0.20:443"},
			[]Segment{{From: "C1", To: "D2", Method: MethodDirect, InboundID: "node-main", Protocol: "vless", Address: "10.0.0.20:443"}},
		},
		"mapped through C2": {
			Realisation{Shape: ShapeMapped, Relay: "C2", Listen: "203.0.113.10:41234", Inbound: "node-main", Address: "10.0.0.20:443"},
			[]Segment{
				{From: "C1", To: "C2", Method: MethodDirect, Address: "203.0.113.10:41234"},
				{From: "C2", To: "D2", Method: MethodMapping, InboundID: "node-main", Protocol: "vless", Address: "10.0.0.20:443", Listen: "203.0.113.10:41234"},
			},
		},
		"nested through C2": {
			Realisation{Shape: ShapeNested, Relay: "C2", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443", Inbound: "node-quic", Address: "203.0.113.10:8443"},
			[]Segment{
				{From: "C1", To: "C2", Method: MethodDirect, InboundID: "node-main", Protocol: "vless", Address: "203.0.113.10:443"},
				{From: "C2", To: "D2", Method: MethodNesting, InboundID: "node-quic", Protocol: "vless", Address: "203.0.113.10:8443"},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := planFor(t, topo, single("D2", path("auto", "D2")))
			if _, err := Realise(topo, &plan, &fakeRealiser{realisations: map[NodeID]Realisation{"D2": tc.choice}}, nil); err != nil {
				t.Fatal(err)
			}
			DescribeSegments(&plan, topo.Local)
			if got := plan.Paths[0].Segments; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("segments = %+v\nwant       %+v", got, tc.want)
			}
		})
	}
}

// A hand-written path keeps its sequence: the first relay may map, every
// later hop is nested (13 §7.2).
func TestSegmentsOfAHandWrittenPath(t *testing.T) {
	_, topo := exampleTransit()
	plan := planFor(t, topo, single("D2", path("hand", "C2", "P1", "D2")))
	if _, err := Realise(topo, &plan, &fakeRealiser{mappings: map[NodeID]string{"C2": "203.0.113.10:41234"}}, nil); err != nil {
		t.Fatal(err)
	}
	DescribeSegments(&plan, topo.Local)
	got := plan.Paths[0].Segments
	methods := make([]string, 0, len(got))
	for _, segment := range got {
		methods = append(methods, string(segment.From)+">"+string(segment.To)+":"+string(segment.Method))
	}
	if strings.Join(methods, " ") != "C1>C2:direct C2>P1:mapping P1>D2:nesting" {
		t.Fatalf("segments = %v", methods)
	}
	if got[0].InboundID != "" || got[1].Listen != "203.0.113.10:41234" || got[2].Listen != "" || got[2].InboundID == "" {
		t.Fatalf("segments = %+v", got)
	}

	// Without a mapping the relay is dialled at its inbound and every later
	// hop is nested.
	plan = planFor(t, topo, single("D2", path("hand", "C2", "P1", "D2")))
	DescribeSegments(&plan, topo.Local)
	if m := plan.Paths[0].Segments; len(m) != 3 || m[0].Method != MethodDirect || m[0].InboundID == "" || m[1].Method != MethodNesting || m[2].Method != MethodNesting {
		t.Fatalf("segments = %+v", m)
	}
}

// A hand-off shows where the session ends (⇒) and the nodes the hand-off
// node derives itself.
func TestSegmentsShowTheHandoff(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("D1", x.realms["D"])
	plan := planFor(t, topo, single("P2", path("via-c1", "D2", "C1", "P1", "P2")))
	DescribeSegments(&plan, topo.Local)
	got := plan.Paths[0].Segments
	if len(got) != 4 || got[0].From != "D1" || got[0].Method != MethodDirect || got[1].Method != MethodNesting ||
		got[2].From != "C1" || got[2].To != "P1" || got[2].Method != MethodHandoff || got[2].InboundID != "" || got[2].Address != "" ||
		got[3].From != "P1" || got[3].To != "P2" || got[3].Method != MethodOnward {
		t.Fatalf("segments = %+v", got)
	}
}

// Segments are explain output only: they hold no credential and a plan
// without them encodes as before.
func TestSegmentsAreOptionalInTheEncoding(t *testing.T) {
	encoded, err := json.Marshal(PathPlan{ID: "p", Hops: []HopPlan{}})
	if err != nil || strings.Contains(string(encoded), "segments") {
		t.Fatalf("encoded = %s, %v", encoded, err)
	}
	DescribeSegments(nil, "A")
}
