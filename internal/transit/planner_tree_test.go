package transit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// treePlan is the planner of one node of a realmtest tree. Trials build the
// outbound chain exactly as a lane would, so a hop this node holds no
// credential for fails the test; they succeed only for what reach allows.
// Mapping requests are answered by mapper.
type treePlan struct {
	t       *testing.T
	tree    *realmtest.Tree
	local   string
	planner *Planner
	now     time.Time

	mu     sync.Mutex
	reach  []string
	tried  []string
	mapped []string
	refuse bool
	port   int
}

func newTreePlan(t *testing.T, tree *realmtest.Tree, local string) *treePlan {
	t.Helper()
	p := &treePlan{t: t, tree: tree, local: local, now: time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC), port: 41000}
	realms := &xrayconfig.RouteRealms{Self: tree.Node(local).ID, Trees: treeSnapshot(t, tree, local).Trees, Keys: tree.KeyRing(local)}
	planner, err := NewPlanner(PlannerConfig{
		Realms: func() *xrayconfig.RouteRealms { return realms },
		Trial:  TrialFunc(p.try),
		Mapper: MapperFunc(p.mapPort),
		Now:    func() time.Time { return p.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	p.planner = planner
	return p
}

func (p *treePlan) name(node route.NodeID) string {
	return treeNodeByID(p.t, p.tree, identity.NodeID(node)).Name
}

// describe names hops: "direct c1", "mapped a1>c1", "nested a1>c1".
func (p *treePlan) describe(hops []route.HopPlan) string {
	last := p.name(hops[len(hops)-1].Node)
	switch {
	case len(hops) == 1:
		return "direct " + last
	case hops[0].Shape == route.ShapeRelay:
		return "mapped " + p.name(hops[0].Node) + ">" + last
	default:
		return "nested " + p.name(hops[0].Node) + ">" + last
	}
}

func (p *treePlan) try(_ context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error {
	key := p.describe(hops)
	if _, err := planning.Outbounds("trial", tree, hops); err != nil {
		p.t.Errorf("%s: a trial was asked for hops this node holds no credential for: %v", key, err)
	}
	for i, hop := range hops {
		if hop.Shape == route.ShapeRelay {
			continue
		}
		// Every hop this node speaks to is one it may use directly.
		if hop.Decision.Tier != realm.TierFullControl && hop.Decision.Tier != realm.TierDirectForward {
			p.t.Errorf("%s: hop %d is %s from here", key, i, hop.Decision.Tier)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tried = append(p.tried, key)
	if slices.Contains(p.reach, key) {
		return nil
	}
	return errors.New("unreachable")
}

func (p *treePlan) mapPort(_ context.Context, _ realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := p.name(route.NodeID(relay))
	p.mapped = append(p.mapped, name+">"+p.name(route.NodeID(target.Node)))
	if p.refuse {
		return "", &MapRefusal{Code: CodeTargetUnverified}
	}
	p.port++
	host := netip.MustParseAddrPort(treeAddress(p.tree, name)).Addr()
	return fmt.Sprintf("%s:%d", host, p.port), nil
}

func (p *treePlan) allow(keys ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reach = append(p.reach, keys...)
}

func (p *treePlan) log() (tried, mapped []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tried, mapped = p.tried, p.mapped
	p.tried, p.mapped = nil, nil
	return tried, mapped
}

// realise asks for target as a compile would and runs the planner once.
func (p *treePlan) realise(target string) route.Realisation {
	p.t.Helper()
	tree := realm.TreeOf(p.tree.Node(p.local).Realm().ID)
	node := route.NodeID(p.tree.Node(target).ID)
	p.planner.Realise(tree, node)
	p.planner.step(context.Background())
	p.planner.work.Wait()
	r, ok := p.planner.Realise(tree, node)
	if !ok {
		p.t.Fatal("the planner decided nothing")
	}
	return r
}

// relaysTried lists the nodes the planner tried to reach as a transit node:
// every "direct x" trial for x other than the target.
func relaysTried(tried []string, target string) []string {
	var out []string
	for _, key := range tried {
		if node, ok := strings.CutPrefix(key, "direct "); ok && node != target && !slices.Contains(out, node) {
			out = append(out, node)
		}
	}
	slices.Sort(out)
	return out
}

// TestDescendantTakesAnAncestorAsRelay is 15 transit/tree-relay in the
// planner on F-chain4: d1 cannot reach c1 directly, and only a1 can be
// reached among the nodes that may relay to c1. d1 maps a port on a1 with
// D's forward grant over A and speaks to c1 with D's grant over C; refused
// the mapping, it nests inside a stream to a1. Every segment holds a tier:
// D over A, A over C, D over C.
func TestDescendantTakesAnAncestorAsRelay(t *testing.T) {
	tree := exampleChain4(t)
	p := newTreePlan(t, tree, "d1")
	p.allow("direct a1", "mapped a1>c1", "nested a1>c1")
	got := p.realise("c1")
	if got.Shape != route.ShapeMapped || got.Relay != route.NodeID(tree.Node("a1").ID) || got.Inbound != treeInbound("c1") {
		t.Fatalf("realisation %+v", got)
	}
	tried, mapped := p.log()
	if relays := relaysTried(tried, "c1"); !slices.Equal(relays, []string{"a1", "a2", "b1"}) {
		t.Fatalf("relays tried %v, want the ancestors' nodes a1 a2 b1", relays)
	}
	if !slices.Equal(mapped, []string{"a1>c1"}) {
		t.Fatalf("mapped %v", mapped)
	}

	q := newTreePlan(t, tree, "d1")
	q.refuse = true
	q.allow("direct a1", "nested a1>c1")
	got = q.realise("c1")
	if got.Shape != route.ShapeNested || got.Relay != route.NodeID(tree.Node("a1").ID) || got.Fallback != route.FallbackMappingRefused {
		t.Fatalf("realisation %+v", got)
	}
}

// TestRelaysBelowALastLayer: on F-tree5 d1 reaches c1 through c2 or e1 (D
// over C and D over E are usable, and so are C and E over C), never through
// P's nodes (via forward from D: those need a hand-off, 13 §8) or s1 (only
// visible).
func TestRelaysBelowALastLayer(t *testing.T) {
	tree := exampleTree5(t)
	p := newTreePlan(t, tree, "d1")
	p.allow("direct c2", "direct e1", "direct p1", "direct p2", "direct s1", "nested e1>c1", "mapped e1>c1")
	got := p.realise("c1")
	if got.Shape != route.ShapeMapped || got.Relay != route.NodeID(tree.Node("e1").ID) {
		t.Fatalf("realisation %+v", got)
	}
	tried, _ := p.log()
	if relays := relaysTried(tried, "c1"); !slices.Equal(relays, []string{"c2", "e1"}) {
		t.Fatalf("relays tried %v, want c2 e1", relays)
	}
}

// TestNoRelayIntoASiblingBranch: p1 may use both S and C, but s1 is never a
// relay towards c1 (S over C is only visible), while p2 and c2 are.
func TestNoRelayIntoASiblingBranch(t *testing.T) {
	tree := exampleTree5(t)
	p := newTreePlan(t, tree, "p1")
	p.allow("direct s1", "direct p2", "direct c2")
	got := p.realise("c1")
	if got.Shape != route.ShapeNone {
		t.Fatalf("realisation %+v", got)
	}
	tried, mapped := p.log()
	if relays := relaysTried(tried, "c1"); !slices.Equal(relays, []string{"c2", "p2"}) {
		t.Fatalf("relays tried %v, want c2 p2", relays)
	}
	for _, m := range mapped {
		if strings.HasPrefix(m, "s1>") {
			t.Fatalf("s1 was asked for a mapping: %v", mapped)
		}
	}
}

// TestHandWrittenMappingNeedsTheRelaysTier: a hand-written path's mapping is
// requested only from a relay that reaches the hop after it.
func TestHandWrittenMappingNeedsTheRelaysTier(t *testing.T) {
	tree := exampleTree5(t)
	p := newTreePlan(t, tree, "p1")
	p.allow("mapped s1>c1", "mapped p2>c1")
	tr := realm.TreeOf(tree.Node("p1").Realm().ID)
	ask := func(relay string) {
		next := route.MappingTarget{Node: route.NodeID(tree.Node("c1").ID), Inbound: treeInbound("c1"), Address: treeAddress(tree, "c1")}
		p.planner.Mapping(tr, route.NodeID(tree.Node(relay).ID), next)
		p.planner.step(context.Background())
		p.planner.work.Wait()
	}
	ask("s1")
	ask("p2")
	_, mapped := p.log()
	if !slices.Equal(mapped, []string{"p2>c1"}) {
		t.Fatalf("mapped %v, want p2 only", mapped)
	}
}
