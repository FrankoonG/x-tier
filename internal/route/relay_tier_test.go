package route

import (
	"errors"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// usableInExample is 10 §4.4 cut down to the example tree of this package
// (P > C [last layer] > D, S under P), reduced to what may be used directly:
// full control or direct forward, "member" included. Rows are the realm
// whose tier counts, columns the target realm.
var usableInExample = map[string]string{
	"P": "PSC",
	"S": "PS",
	"C": "PCD",
	"D": "CD",
}

// TestRelaySegmentsFollowTheExampleTree is 14 WP5.2 for hand-written paths:
// from every node, for every relay R and terminal T this node may both use
// directly, the path R / T is planned exactly when R's own tier reaches T
// (13 §5.4 rule 3: the relay proves T with its own credential), and is
// otherwise route.hop_relay_tier_denied naming R. A descendant thus uses an
// ancestor's node as a relay to nodes that ancestor reaches, never into a
// sibling branch.
func TestRelaySegmentsFollowTheExampleTree(t *testing.T) {
	x := newExampleTree()
	nodes := []string{"P1", "P2", "S1", "S2", "C1", "C2", "D1", "D2"}
	planned := 0
	for _, local := range nodes {
		localRealm := local[:1]
		topo := x.topologyFrom(local, x.realms[localRealm])
		for _, relay := range nodes {
			for _, terminal := range nodes {
				if relay == local || terminal == local || relay == terminal {
					continue
				}
				if !strings.Contains(usableInExample[localRealm], relay[:1]) || !strings.Contains(usableInExample[localRealm], terminal[:1]) {
					continue
				}
				_, err := PlanRoute(topo, single(NodeID(terminal), path("hand", NodeID(relay), NodeID(terminal))), Options{MaxHops: 5})
				if strings.Contains(usableInExample[relay[:1]], terminal[:1]) {
					if err != nil {
						t.Errorf("%s: %s / %s: %v", local, relay, terminal, err)
					}
					planned++
					continue
				}
				var compile *CompileError
				if !errors.As(err, &compile) || compile.Code != CodeHopRelayTierDenied || compile.Node != NodeID(relay) {
					t.Errorf("%s: %s / %s: %v; want %s at %s", local, relay, terminal, err, CodeHopRelayTierDenied, relay)
				}
			}
		}
	}
	if planned == 0 {
		t.Fatal("no path was planned")
	}
}

// TestEveryRelayOfALongPathReachesTheNextHop: in P1 -> C1 -> P2 -> S1 every
// relay reaches the hop after it; P1 -> S1 -> C1 stops at S1, which may not
// forward into its sibling C, though P may use both.
func TestEveryRelayOfALongPathReachesTheNextHop(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("P1", x.realms["P"])
	if _, err := PlanRoute(topo, single("S1", path("long", "C1", "P2", "S1")), Options{MaxHops: 5}); err != nil {
		t.Fatal(err)
	}
	_, err := PlanRoute(topo, single("C1", path("sibling", "P2", "S1", "C1")), Options{MaxHops: 5})
	expectCode(t, err, CodeHopRelayTierDenied, "S1")
	// Without its view of the tree no relay segment is known to hold.
	bare := topo
	bare.Trees = nil
	_, err = PlanRoute(bare, single("S1", path("long", "C1", "P2", "S1")), Options{MaxHops: 5})
	expectCode(t, err, CodeHopRelayTierDenied, "C1")
	if _, err := PlanRoute(bare, single("S1", path("auto", "S1")), Options{MaxHops: 5}); err != nil {
		t.Fatalf("an automatic path has no relay segment to check: %v", err)
	}
}

// TestRealiseRefusesARelayThatNoLongerReachesTheTerminal: an automatic choice
// nested through C1 towards S1 is stale for P1, since C cannot reach its
// sibling S, though P may use both.
func TestRealiseRefusesARelayThatNoLongerReachesTheTerminal(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("P1", x.realms["P"])
	plan := planFor(t, topo, single("S1", path("auto", "S1")))
	choice := Realisation{Shape: ShapeNested, Relay: "C1", RelayInbound: "node-main", RelayAddress: "203.0.113.10:443",
		Inbound: "node-main", Address: "203.0.113.10:443"}
	r := &fakeRealiser{realisations: map[NodeID]Realisation{"S1": choice}}
	if _, err := Realise(topo, &plan, r, nil); !errors.Is(err, ErrRealisationPending) || len(r.stale) != 1 || r.stale[0] != "S1" {
		t.Fatalf("err=%v stale=%v", err, r.stale)
	}
	// Through P2, which reaches S1, the same choice is used.
	choice.Relay = "P2"
	r = &fakeRealiser{realisations: map[NodeID]Realisation{"S1": choice}}
	plan = planFor(t, topo, single("S1", path("auto", "S1")))
	if _, err := Realise(topo, &plan, r, nil); err != nil || len(plan.Paths[0].Hops) != 2 || plan.Paths[0].Hops[0].Node != "P2" {
		t.Fatalf("err=%v hops=%+v", err, plan.Paths[0].Hops)
	}
}

func TestSegmentTierFailsClosedForAnUnknownTree(t *testing.T) {
	x := newExampleTree()
	topo := x.topologyFrom("P1", x.realms["P"])
	if got := topo.SegmentTier(x.snapshot.Tree, x.realms["C"], x.realms["D"]); got.Tier != realm.TierFullControl {
		t.Fatalf("C over D = %v", got.Tier)
	}
	if got := topo.SegmentTier(realm.TreeID(testRealmID("other")), x.realms["C"], x.realms["D"]); got.Tier != realm.TierInvisible {
		t.Fatalf("an unknown tree = %v", got.Tier)
	}
}
