package transit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// planFixture is this node A seen in one tree:
//
//	P (a, t, r1, r2, r3, r4)
//	├── C1 (c1)
//	└── C2 (c2)
//
// A holds the keys of P, C1 and C2. Every node publishes one TLS inbound;
// the target t publishes a public and a private address. Trials succeed
// only for what reach says, and the mapper hands out ports as the relays'
// offers say.
type planFixture struct {
	t         *testing.T
	p, c1, c2 realm.RealmID
	a, tn     identity.NodeID
	relays    []identity.NodeID
	c1n, c2n  identity.NodeID
	keys      *realmkey.KeyRing
	members   map[realm.RealmID][]realmdir.Member
	now       time.Time
	planner   *Planner
	changes   int

	mu       sync.Mutex
	reach    map[string]bool
	tried    []string
	mapped   []string
	refuse   map[identity.NodeID]string
	nextPort int
}

func planMember(node identity.NodeID, home realm.RealmID, serve, mapping bool, inbounds ...realmdir.InboundLocator) realmdir.Member {
	m := member(node, home, inbounds...)
	m.Profile.Transit = realmdir.TransitOffer{Serve: serve, PortMapping: mapping}
	if mapping {
		m.Presence.MappingCapacity = 4
	}
	return m
}

func newPlanFixture(t *testing.T) *planFixture {
	t.Helper()
	f := &planFixture{t: t, p: newRealm(t), c1: newRealm(t), c2: newRealm(t), a: testNode(t, 10), tn: testNode(t, 11),
		c1n: testNode(t, 20), c2n: testNode(t, 21), keys: realmkey.NewKeyRing(), now: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC),
		reach: map[string]bool{}, refuse: map[identity.NodeID]string{}, nextPort: 40000}
	for i := byte(0); i < 4; i++ {
		f.relays = append(f.relays, testNode(t, 12+i))
	}
	for _, id := range []realm.RealmID{f.p, f.c1, f.c2} {
		if err := f.keys.Install(id, realm.FirstEpoch, newKey(t), f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.members = map[realm.RealmID][]realmdir.Member{
		f.p: {planMember(f.a, f.p, true, false, tlsInbound(f.a, "a-main", "203.0.113.1:443")),
			planMember(f.tn, f.p, true, false, tlsInbound(f.tn, "t-main", "203.0.113.2:443", "10.9.0.2:443"))},
		f.c1: {planMember(f.c1n, f.c1, true, true, tlsInbound(f.c1n, "c1-main", "203.0.113.20:443"))},
		f.c2: {planMember(f.c2n, f.c2, true, true, tlsInbound(f.c2n, "c2-main", "203.0.113.21:443"))},
	}
	for i, r := range f.relays {
		address := fmt.Sprintf("198.51.100.%d:443", 10+i)
		f.members[f.p] = append(f.members[f.p], planMember(r, f.p, true, i == 0, tlsInbound(r, fmt.Sprintf("r%d-main", i+1), address)))
	}
	var err error
	f.planner, err = NewPlanner(PlannerConfig{
		Realms:   f.realms,
		Trial:    TrialFunc(f.try),
		Mapper:   MapperFunc(f.mapPort),
		OnChange: func() { f.changes++ },
		Now:      func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Relays answer in the order they are named: r1 fastest, then r2 ...,
	// then c1 and c2.
	f.planner.elapsed = func(_ time.Time, hops []route.HopPlan) time.Duration {
		order := []identity.NodeID{f.relays[0], f.relays[1], f.relays[2], f.relays[3], f.c1n, f.c2n}
		return time.Duration(slices.Index(order, identity.NodeID(hops[0].Node))+2) * time.Millisecond
	}
	return f
}

func (f *planFixture) realms() *xrayconfig.RouteRealms {
	parents := map[realm.RealmID]realm.RealmID{f.c1: f.p, f.c2: f.p}
	view := realmdir.View{Self: f.p, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.p)}}
	for _, id := range []realm.RealmID{f.p, f.c1, f.c2} {
		var nodes []identity.NodeID
		for _, m := range f.members[id] {
			nodes = append(nodes, m.Node)
		}
		view.Tree.Realms = append(view.Tree.Realms, realm.TreeRealm{ID: id, Parent: parents[id], Epoch: realm.FirstEpoch, Members: nodes})
		view.Realms = append(view.Realms, realmdir.RealmView{ID: id, Parent: parents[id], Epoch: realm.FirstEpoch, Held: true,
			Members: slices.Clone(f.members[id])})
	}
	return &xrayconfig.RouteRealms{Self: f.a, Trees: []realmdir.View{view}, Keys: f.keys}
}

func (f *planFixture) tree() realm.TreeID { return realm.TreeOf(f.p) }

func (f *planFixture) name(node route.NodeID) string {
	switch identity.NodeID(node) {
	case f.tn:
		return "t"
	case f.c1n:
		return "c1"
	case f.c2n:
		return "c2"
	}
	for i, r := range f.relays {
		if identity.NodeID(node) == r {
			return fmt.Sprintf("r%d", i+1)
		}
	}
	return string(node)
}

// describe names a realisation: "direct t@203.0.113.2:443",
// "mapped r1@198.51.100.10:40000>t@203.0.113.2:443", "nested r1>t@...".
func (f *planFixture) describe(hops []route.HopPlan) string {
	last := hops[len(hops)-1]
	target := f.name(last.Node) + "@" + last.Address
	switch {
	case len(hops) == 1:
		return "direct " + target
	case hops[0].Shape == route.ShapeRelay:
		return "mapped " + f.name(hops[0].Node) + "@" + hops[0].Address + ">" + target
	default:
		return "nested " + f.name(hops[0].Node) + ">" + target
	}
}

func (f *planFixture) try(_ context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error {
	if _, err := planning.Outbounds("trial", tree, hops); err != nil {
		f.t.Errorf("a trial was asked for hops that do not build: %v", err)
	}
	key := f.describe(hops)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tried = append(f.tried, key)
	for pattern, ok := range f.reach {
		if ok && strings.HasPrefix(key, pattern) {
			return nil
		}
	}
	return errors.New("unreachable")
}

func (f *planFixture) mapPort(_ context.Context, _ realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mapped = append(f.mapped, f.name(route.NodeID(relay))+">"+f.name(route.NodeID(target.Node))+"@"+target.Address)
	if code, ok := f.refuse[relay]; ok {
		return "", &MapRefusal{Code: code}
	}
	f.nextPort++
	index := slices.Index(f.relays, relay)
	return fmt.Sprintf("198.51.100.%d:%d", 10+index, f.nextPort), nil
}

func (f *planFixture) allow(patterns ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range patterns {
		f.reach[p] = true
	}
}

func (f *planFixture) deny(patterns ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range patterns {
		delete(f.reach, p)
	}
}

func (f *planFixture) log() (tried, mapped []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tried, mapped = slices.Clone(f.tried), slices.Clone(f.mapped)
	f.tried, f.mapped = nil, nil
	return tried, mapped
}

// run does the planner's due work and waits for it.
func (f *planFixture) run() {
	f.planner.step(context.Background())
	f.planner.work.Wait()
}

func (f *planFixture) advance(d time.Duration) {
	f.now = f.now.Add(d)
	f.run()
}

// realise asks for the target as a compile would and runs the planner.
func (f *planFixture) realise(node identity.NodeID) route.Realisation {
	f.t.Helper()
	f.planner.Realise(f.tree(), route.NodeID(node))
	f.run()
	r, ok := f.planner.Realise(f.tree(), route.NodeID(node))
	if !ok {
		f.t.Fatal("the planner decided nothing")
	}
	return r
}

func (f *planFixture) current(node identity.NodeID) route.Realisation {
	f.t.Helper()
	r, ok := f.planner.Realise(f.tree(), route.NodeID(node))
	if !ok {
		f.t.Fatal("no realisation")
	}
	return r
}

func (f *planFixture) observe(hops ...route.HopPlan) route.LaneObserver {
	return f.planner.Observe(f.tree(), route.PathPlan{ID: "auto", Automatic: true, Tree: f.tree(), Hops: hops})
}

func TestPlannerUsesTheFirstWorkingDirectAddress(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct t@203.0.113.2:443", "direct t@10.9.0.2:443", "direct r")
	got := f.realise(f.tn)
	if got != (route.Realisation{Shape: route.ShapeDirect, Inbound: "t-main", Address: "203.0.113.2:443"}) {
		t.Fatalf("realisation %+v", got)
	}
	tried, mapped := f.log()
	for _, key := range tried {
		if !strings.HasPrefix(key, "direct t@") {
			t.Fatalf("a direct target touched a transit node: %v", tried)
		}
	}
	if len(mapped) != 0 || f.changes != 1 || f.planner.Generation() != 1 {
		t.Fatalf("mapped=%v changes=%d", mapped, f.changes)
	}
	// The private address is used when only it answers.
	f.deny("direct t@203.0.113.2:443")
	g := newPlanFixture(t)
	g.allow("direct t@10.9.0.2:443")
	if got := g.realise(g.tn); got.Address != "10.9.0.2:443" || got.Shape != route.ShapeDirect {
		t.Fatalf("realisation %+v", got)
	}
}

// Without a direct path the first transit node that maps a port wins, and
// mapping comes before nesting (13 §4.2 step 3).
func TestPlannerMapsBeforeItNests(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct r", "mapped r1@", "nested r")
	got := f.realise(f.tn)
	if got.Shape != route.ShapeMapped || got.Relay != route.NodeID(f.relays[0]) || got.Inbound != "t-main" || got.Address != "203.0.113.2:443" ||
		!strings.HasPrefix(got.Listen, "198.51.100.10:") {
		t.Fatalf("realisation %+v", got)
	}
	_, mapped := f.log()
	if len(mapped) != 1 || mapped[0] != "r1>t@203.0.113.2:443" {
		t.Fatalf("mapped %v", mapped)
	}
	status := f.planner.Status()
	if len(status.Mappings) != 1 || status.Mappings[0].Listen != got.Listen || len(status.Targets) != 1 || status.Targets[0].Realisation != got {
		t.Fatalf("status %+v", status)
	}
}

func TestPlannerNestsWhenTheRelayRefusesOrCannotBeReachedOnItsPort(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		f := newPlanFixture(t)
		f.refuse[f.relays[0]] = "transit.capacity"
		f.allow("direct r", "mapped r1@", "nested r1>")
		got := f.realise(f.tn)
		if got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[0]) || got.RelayInbound != "r1-main" || got.RelayAddress != "198.51.100.10:443" ||
			got.Fallback != route.FallbackMappingRefused {
			t.Fatalf("realisation %+v", got)
		}
		if f.planner.isUnmappable(f.tree(), route.NodeID(f.relays[0])) {
			t.Fatal("a refusal marked the relay's port unreachable")
		}
	})
	t.Run("one address refused", func(t *testing.T) {
		f := newPlanFixture(t)
		calls := 0
		f.planner.cfg.Mapper = MapperFunc(func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
			calls++
			if target.Address == "203.0.113.2:443" {
				return "", &MapRefusal{Code: CodeTargetUnverified}
			}
			return f.mapPort(ctx, tree, relay, target)
		})
		f.allow("direct r", "mapped r1@")
		got := f.realise(f.tn)
		if got.Shape != route.ShapeMapped || got.Address != "10.9.0.2:443" || calls != 2 {
			t.Fatalf("realisation %+v after %d calls", got, calls)
		}
	})
	t.Run("answer on another host", func(t *testing.T) {
		f := newPlanFixture(t)
		f.planner.cfg.Mapper = MapperFunc(func(context.Context, realm.TreeID, identity.NodeID, MapTarget) (string, error) {
			return "127.0.0.1:22", nil
		})
		f.allow("direct r", "mapped r1@", "nested r1>")
		got := f.realise(f.tn)
		if got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[0]) {
			t.Fatalf("realisation %+v", got)
		}
		tried, _ := f.log()
		for _, key := range tried {
			if strings.HasPrefix(key, "mapped ") {
				t.Fatalf("a port on a host the relay never published was tried: %v", tried)
			}
		}
	})
	t.Run("port unreachable", func(t *testing.T) {
		f := newPlanFixture(t)
		f.allow("direct r", "nested r1>")
		got := f.realise(f.tn)
		if got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[0]) || got.Fallback != route.FallbackMappingUnreachable {
			t.Fatalf("realisation %+v", got)
		}
		if !f.planner.isUnmappable(f.tree(), route.NodeID(f.relays[0])) {
			t.Fatal("a mapped port that did not answer left the relay mappable")
		}
		f.log()
		// Within MappingUnreachableFor the relay is only nested.
		f.planner.Stale(f.tree(), route.NodeID(f.tn))
		f.advance(5 * time.Minute)
		if _, mapped := f.log(); len(mapped) != 0 {
			t.Fatalf("an unreachable relay was asked to map again: %v", mapped)
		}
		f.planner.Stale(f.tree(), route.NodeID(f.tn))
		f.advance(MappingUnreachableFor)
		if _, mapped := f.log(); len(mapped) != 1 {
			t.Fatalf("the relay was not asked again after %s: %v", MappingUnreachableFor, mapped)
		}
	})
}

// A transit node must be usable from here, offer transit, reach the target
// with its own tier, and be reachable directly (13 §4.2 step 2).
func TestPlannerChoosesOnlyQualifiedTransitNodes(t *testing.T) {
	f := newPlanFixture(t)
	// r1 offers no transit and r2 is behind, so neither is tried even
	// though both would answer; c2 (C2 under P holds direct forward over
	// P's t) answers and nests.
	f.members[f.p][2].Profile.Transit.Serve = false
	f.members[f.p][3].Behind = true
	f.allow("direct r1", "direct r2", "direct c2", "nested c2>", "nested r1>")
	got := f.realise(f.tn)
	if got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.c2n) {
		t.Fatalf("realisation %+v", got)
	}
	tried, _ := f.log()
	for _, key := range tried {
		if strings.HasPrefix(key, "direct r1@") || strings.HasPrefix(key, "direct r2@") {
			t.Fatalf("a relay that does not serve or is behind was tried: %v", tried)
		}
	}

	// A relay that holds no tier over the target is never used: from C1,
	// C2 is a sibling.
	g := newPlanFixture(t)
	g.allow("direct c1", "nested c1>", "mapped c1@")
	got = g.realise(g.c2n)
	if got.Shape != route.ShapeNone {
		t.Fatalf("realisation %+v", got)
	}
	tried, _ = g.log()
	for _, key := range tried {
		if strings.HasPrefix(key, "nested c1>") || strings.HasPrefix(key, "direct c1") {
			t.Fatalf("a relay without a tier over the target was used: %v", tried)
		}
	}
}

func TestPlannerTriesAtMostThreeRelaysAndPrefersTheLastOneThatWorked(t *testing.T) {
	f := newPlanFixture(t)
	f.members[f.p][2].Profile.Transit.PortMapping = false
	f.allow("direct r", "direct c")
	got := f.realise(f.tn)
	if got.Shape != route.ShapeNone {
		t.Fatalf("realisation %+v", got)
	}
	tried, _ := f.log()
	nested := map[string]bool{}
	for _, key := range tried {
		if strings.HasPrefix(key, "nested ") {
			nested[strings.SplitN(strings.TrimPrefix(key, "nested "), ">", 2)[0]] = true
		}
	}
	if len(nested) != MaxRelays {
		t.Fatalf("nested through %v, want %d relays", nested, MaxRelays)
	}

	// A lane through r4 carried a session: r4 goes first next time.
	f.observe(route.HopPlan{Node: route.NodeID(f.relays[3]), InboundID: "r4-main", Address: "198.51.100.13:443", Shape: route.ShapeDirect},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeNested}).LaneOpened()
	f.allow("nested r4>", "nested r1>")
	f.advance(TrialFailureTTL)
	if got := f.current(f.tn); got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[3]) {
		t.Fatalf("realisation %+v", got)
	}
}

// A failed lane moves the next session on at once (13 §4.4), without
// waiting out MinRealisationInterval, which only damps changes between ways
// that work.
func TestPlannerMovesOnAtOnceAfterAFailure(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct t@203.0.113.2:443", "direct r", "nested r2>")
	direct := f.realise(f.tn)
	if direct.Shape != route.ShapeDirect || f.changes != 1 {
		t.Fatalf("realisation %+v", direct)
	}
	// A failed lane moves the target at once, interval or not: the next
	// session must not wait for a way that no longer works (15
	// fault/relay-kill-*).
	f.deny("direct t@203.0.113.2:443")
	lane := f.observe(route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeDirect})
	f.advance(10 * time.Second)
	lane.LaneFailed(errors.New("refused"))
	f.run()
	nested := f.current(f.tn)
	if nested.Shape != route.ShapeNested || nested.Relay != route.NodeID(f.relays[1]) || f.changes != 2 {
		t.Fatalf("realisation %+v after the failure", nested)
	}
	// Direct is tried again after DirectRetry, and wins when it works.
	f.allow("direct t@10.9.0.2:443")
	f.advance(DirectRetry)
	if got := f.current(f.tn); got.Shape != route.ShapeDirect || got.Address != "10.9.0.2:443" {
		t.Fatalf("direct was not retried: %+v", got)
	}
}

// A failed lane through a relay forgets that the relay was reachable: the
// next evaluation tries it again instead of trusting a cached success.
func TestPlannerForgetsAFailedRelaysTrials(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct r", "mapped r1@", "nested r1>", "nested r2>")
	mapped := f.realise(f.tn)
	if mapped.Shape != route.ShapeMapped || mapped.Relay != route.NodeID(f.relays[0]) {
		t.Fatalf("realisation %+v", mapped)
	}
	relay := route.HopPlan{Node: route.NodeID(f.relays[0]), Address: mapped.Listen, Shape: route.ShapeRelay}
	target := route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeMapped}
	// r1 dies: nothing through it answers any more.
	f.deny("direct r", "mapped r1@", "nested r1>")
	f.allow("direct r2", "direct r3", "direct r4")
	f.observe(relay, target).LaneFailed(errors.New("gone"))
	f.run()
	got := f.current(f.tn)
	if got.Relay == route.NodeID(f.relays[0]) || got.Shape == route.ShapeNone {
		t.Fatalf("realisation %+v after r1 died", got)
	}
}

// A failed lane, and a transit node that does not answer a mapping request
// at all, tell the realm service the tree may have rotated past this node
// (OnTrouble); a refusal with a code is an answer and does not.
func TestPlannerReportsTroubleToTheRealmService(t *testing.T) {
	f := newPlanFixture(t)
	var trouble []realm.TreeID
	f.planner.cfg.OnTrouble = func(tree realm.TreeID) { trouble = append(trouble, tree) }
	f.refuse[f.relays[0]] = "transit.capacity"
	f.allow("direct r", "mapped r1@", "nested r1>")
	if got := f.realise(f.tn); got.Shape != route.ShapeNested {
		t.Fatalf("realisation %+v", got)
	}
	if len(trouble) != 0 {
		t.Fatalf("a refusal was reported as trouble: %v", trouble)
	}
	f.observe(route.HopPlan{Node: route.NodeID(f.relays[0]), InboundID: "r1-main", Address: "198.51.100.10:443", Shape: route.ShapeDirect},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeNested}).LaneFailed(errors.New("gone"))
	if !slices.Equal(trouble, []realm.TreeID{f.tree()}) {
		t.Fatalf("a failed lane reported %v", trouble)
	}
	g := newPlanFixture(t)
	trouble = nil
	g.planner.cfg.OnTrouble = func(tree realm.TreeID) { trouble = append(trouble, tree) }
	g.planner.cfg.Mapper = MapperFunc(func(context.Context, realm.TreeID, identity.NodeID, MapTarget) (string, error) {
		return "", errors.New("connection closed")
	})
	g.allow("direct r", "nested r1>")
	if got := g.realise(g.tn); got.Shape != route.ShapeNested {
		t.Fatalf("realisation %+v", got)
	}
	if len(trouble) == 0 || trouble[0] != g.tree() {
		t.Fatalf("an unanswered mapping request reported %v", trouble)
	}
}

// A search during which the realm keys changed is not decided: its trials
// were built from the replaced keys. It runs again at once, and a trial
// result of the old generation is not reused (15 fault/relay-kicked: a member
// that caught up while it searched decided "no path" for a minute).
func TestPlannerSearchesAgainWhenTheKeysChangeWhileItSearches(t *testing.T) {
	f := newPlanFixture(t)
	var gen atomic.Uint64
	f.planner.cfg.Generation = gen.Load
	// The first mapping request comes while the node catches up: its trial
	// fails, as one built from the old keys does.
	first := true
	f.planner.cfg.Trial = TrialFunc(func(ctx context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error {
		if first && len(hops) == 2 && hops[0].Shape == route.ShapeRelay {
			first = false
			gen.Add(1)
			return errors.New("built from replaced keys")
		}
		return f.try(ctx, planning, tree, hops)
	})
	f.allow("direct r", "mapped r1@")
	f.planner.Realise(f.tree(), route.NodeID(f.tn))
	f.run()
	if _, ok := f.planner.Realise(f.tree(), route.NodeID(f.tn)); ok {
		t.Fatal("a search that ran across a key change was decided")
	}
	if f.planner.isUnmappable(f.tree(), route.NodeID(f.relays[0])) {
		t.Fatal("a trial built from replaced keys marked the relay's port unreachable")
	}
	f.run()
	got, ok := f.planner.Realise(f.tree(), route.NodeID(f.tn))
	if !ok || got.Shape != route.ShapeMapped || got.Relay != route.NodeID(f.relays[0]) {
		t.Fatalf("realisation %+v %v after the search ran again", got, ok)
	}
	// Results of the old generation are tried again, not reused.
	tried, _ := f.log()
	direct := 0
	for _, key := range tried {
		if strings.HasPrefix(key, "direct t@") {
			direct++
		}
	}
	if direct < 4 {
		t.Fatalf("the direct addresses were not tried again at the new generation: %v", tried)
	}
}

// A target that worked keeps its realisation while every way to it fails
// for less than NoPathHold: an outage rendr carries its sessions through
// must not turn the route into no path and retire them (13 §4.1, 15
// fault/outage-30s). A failure that lasts longer is a no path.
func TestPlannerHoldsAWorkingWayThroughAShortOutage(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct t@203.0.113.2:443")
	direct := f.realise(f.tn)
	if direct.Shape != route.ShapeDirect {
		t.Fatalf("realisation %+v", direct)
	}
	f.advance(MinRealisationInterval)
	f.deny("direct t@203.0.113.2:443")
	lane := f.observe(route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeDirect})
	lane.LaneFailed(errors.New("outage"))
	f.run()
	if got := f.current(f.tn); got != direct {
		t.Fatalf("realisation %+v during the outage, want %+v kept", got, direct)
	}
	f.advance(NoPathHold / 2)
	if got := f.current(f.tn); got != direct {
		t.Fatalf("realisation %+v half way through the hold", got)
	}
	f.advance(NoPathHold)
	if got := f.current(f.tn); got.Shape != route.ShapeNone {
		t.Fatalf("realisation %+v after the hold, want no path", got)
	}
}

func TestPlannerReportsNoPathAndRetries(t *testing.T) {
	f := newPlanFixture(t)
	if got := f.realise(f.tn); got.Shape != route.ShapeNone {
		t.Fatalf("realisation %+v", got)
	}
	f.allow("direct t@")
	f.advance(TrialFailureTTL)
	if got := f.current(f.tn); got.Shape != route.ShapeDirect {
		t.Fatalf("not retried: %+v", got)
	}
}

// When nothing reaches the target the realisation says what refused it: the
// code of a transit node that would not map the target (13 §5.2, 15
// transit/target-guard), nothing when no transit node refused at all.
func TestPlannerNoPathCarriesTheRelaysRefusal(t *testing.T) {
	f := newPlanFixture(t)
	f.refuse[f.relays[0]] = CodeTargetUnverified
	f.allow("direct r")
	if got := f.realise(f.tn); got.Shape != route.ShapeNone || got.Reason != CodeTargetUnverified {
		t.Fatalf("realisation %+v", got)
	}
	f = newPlanFixture(t)
	f.refuse[f.relays[0]] = "transit.capacity"
	f.allow("direct r")
	if got := f.realise(f.tn); got.Shape != route.ShapeNone || got.Reason != "transit.capacity" {
		t.Fatalf("realisation %+v", got)
	}
	f = newPlanFixture(t)
	f.allow("direct r")
	if got := f.realise(f.tn); got.Shape != route.ShapeNone || got.Reason != "" {
		t.Fatalf("realisation %+v", got)
	}
}

// A mapping no lane used for MappingIdle lapses: the target moves to
// nesting through the same relay without asking it again, and is mapped
// again once a session uses it (13 §5.5).
func TestPlannerLapsesAnIdleMappingAndAsksAgainOnUse(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct r", "mapped r1@", "nested r1>")
	mapped := f.realise(f.tn)
	if mapped.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v", mapped)
	}
	relay := route.HopPlan{Node: route.NodeID(f.relays[0]), Address: mapped.Listen, Shape: route.ShapeRelay}
	target := route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeMapped}
	lane := f.observe(relay, target)
	lane.LaneOpened()
	f.advance(MappingIdle + time.Second)
	if got := f.current(f.tn); got != mapped {
		t.Fatalf("a mapping in use lapsed: %+v", got)
	}
	lane.LaneClosed()
	f.log()
	f.advance(MappingIdle - time.Second)
	if got := f.current(f.tn); got != mapped {
		t.Fatalf("lapsed early: %+v", got)
	}
	f.advance(time.Second)
	got := f.current(f.tn)
	if got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[0]) {
		t.Fatalf("realisation %+v after the mapping lapsed", got)
	}
	if _, asked := f.log(); len(asked) != 0 {
		t.Fatalf("a lapsed mapping was asked for while nothing used it: %v", asked)
	}
	f.advance(10 * time.Minute)
	if _, asked := f.log(); len(asked) != 0 {
		t.Fatalf("asked while idle: %v", asked)
	}
	// A session opens the nested lane: the mapping is wanted again.
	f.observe(route.HopPlan{Node: route.NodeID(f.relays[0]), InboundID: "r1-main", Address: "198.51.100.10:443", Shape: route.ShapeDirect},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeNested}).LaneOpened()
	f.run()
	if got := f.current(f.tn); got.Shape != route.ShapeMapped || got.Listen == mapped.Listen {
		t.Fatalf("realisation %+v after use", got)
	}
}

// A session right after an idle mapping lapsed gets the mapping back at
// once: the nesting decided while parked is a stopgap, not a change the
// minimum interval holds back (13 §5.5, 15 transit/mapping-cleanup).
func TestPlannerTakesTheMappingBackRightAfterALapse(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct r", "mapped r1@", "nested r1>")
	mapped := f.realise(f.tn)
	if mapped.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v", mapped)
	}
	f.advance(MappingIdle + time.Second)
	if got := f.current(f.tn); got.Shape != route.ShapeNested {
		t.Fatalf("realisation %+v after the mapping lapsed", got)
	}
	f.observe(route.HopPlan{Node: route.NodeID(f.relays[0]), InboundID: "r1-main", Address: "198.51.100.10:443", Shape: route.ShapeDirect},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeNested}).LaneOpened()
	f.advance(time.Second)
	if got := f.current(f.tn); got.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v a second after use, want the mapping back", got)
	}
}

// A hand-written path's first relay maps a port only when the planner holds
// one; the path itself is never rewritten (13 §7.2).
func TestPlannerMapsTheFirstRelayOfAHandWrittenPath(t *testing.T) {
	f := newPlanFixture(t)
	next := route.MappingTarget{Node: route.NodeID(f.tn), Inbound: "t-main", Address: "203.0.113.2:443"}
	relay := route.NodeID(f.relays[0])
	if _, _, ok := f.planner.Mapping(f.tree(), relay, next); ok {
		t.Fatal("a mapping before any was requested")
	}
	f.allow("mapped r1@")
	f.run()
	listen, _, ok := f.planner.Mapping(f.tree(), relay, next)
	if !ok || !strings.HasPrefix(listen, "198.51.100.10:") || f.changes != 1 {
		t.Fatalf("listen %q ok %v changes %d", listen, ok, f.changes)
	}
	path := route.PathPlan{ID: "hand", Tree: f.tree(), Hops: []route.HopPlan{
		{Node: relay, Address: listen, Shape: route.ShapeRelay},
		{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeMapped},
	}}
	lane := f.planner.Observe(f.tree(), path)
	// A failed mapped lane drops the mapping and asks again.
	f.log()
	lane.LaneFailed(errors.New("refused"))
	if _, _, ok := f.planner.Mapping(f.tree(), relay, next); ok || f.changes != 2 {
		t.Fatalf("the failed mapping was kept (changes %d)", f.changes)
	}
	f.run()
	if _, mapped := f.log(); len(mapped) != 1 {
		t.Fatalf("not asked again: %v", mapped)
	}
	listen, _, ok = f.planner.Mapping(f.tree(), relay, next)
	if !ok {
		t.Fatal("no mapping after asking again")
	}
	// Idle: it lapses, and a session on the nested lane asks for it again.
	f.advance(MappingIdle)
	if _, _, ok := f.planner.Mapping(f.tree(), relay, next); ok {
		t.Fatal("an idle mapping did not lapse")
	}
	f.log()
	f.advance(time.Minute)
	if _, mapped := f.log(); len(mapped) != 0 {
		t.Fatalf("a lapsed mapping was asked for: %v", mapped)
	}
	nested := route.PathPlan{ID: "hand", Tree: f.tree(), Hops: []route.HopPlan{
		{Node: relay, InboundID: "r1-main", Address: "198.51.100.10:443", Shape: route.ShapeDirect},
		{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "203.0.113.2:443", Shape: route.ShapeNested},
	}}
	f.planner.Observe(f.tree(), nested).LaneOpened()
	f.run()
	if again, _, ok := f.planner.Mapping(f.tree(), relay, next); !ok || again == listen {
		t.Fatalf("listen %q ok %v", again, ok)
	}
	// A relay that offers no mapping is never asked.
	other := route.NodeID(f.relays[1])
	f.log()
	f.planner.Mapping(f.tree(), other, next)
	f.run()
	if _, mapped := f.log(); len(mapped) != 0 {
		t.Fatalf("a relay without port mapping was asked: %v", mapped)
	}
}

func TestPlannerRunsUntilCancelled(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct t@")
	f.planner.cfg.Now = time.Now
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.planner.Run(ctx); close(done) }()
	f.planner.Realise(f.tree(), route.NodeID(f.tn))
	deadline := time.Now().Add(5 * time.Second)
	for f.planner.Generation() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if got, ok := f.planner.Realise(f.tree(), route.NodeID(f.tn)); !ok || got.Shape != route.ShapeDirect {
		t.Fatalf("realisation %+v ok %v", got, ok)
	}
}

// The relay of a hand-written path that cannot verify the derived address
// of the hop after it is asked for the node's next published address
// (13 §7.2), and the planner answers with the target it maps to.
func TestPlannerMapsAHandWrittenHopAtAnAddressTheRelayVerifies(t *testing.T) {
	f := newPlanFixture(t)
	f.planner.cfg.Mapper = MapperFunc(func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
		if target.Address == "203.0.113.2:443" {
			return "", &MapRefusal{Code: CodeTargetUnverified}
		}
		return f.mapPort(ctx, tree, relay, target)
	})
	f.allow("mapped r1@")
	next := route.MappingTarget{Node: route.NodeID(f.tn), Inbound: "t-main", Address: "203.0.113.2:443"}
	relay := route.NodeID(f.relays[0])
	f.planner.Mapping(f.tree(), relay, next)
	f.run()
	listen, target, ok := f.planner.Mapping(f.tree(), relay, next)
	if !ok || listen == "" || target.Node != next.Node || target.Address != "10.9.0.2:443" {
		t.Fatalf("listen %q target %+v ok %v", listen, target, ok)
	}
	// A lane on the hop it maps to keeps the mapping in use.
	lane := f.planner.Observe(f.tree(), route.PathPlan{ID: "hand", Tree: f.tree(), Hops: []route.HopPlan{
		{Node: relay, Address: listen, Shape: route.ShapeRelay},
		{Node: route.NodeID(f.tn), InboundID: "t-main", Address: "10.9.0.2:443", Shape: route.ShapeMapped},
	}})
	lane.LaneOpened()
	f.advance(MappingIdle + time.Second)
	if again, _, ok := f.planner.Mapping(f.tree(), relay, next); !ok || again != listen {
		t.Fatalf("a mapping in use lapsed: %q %v", again, ok)
	}
	if status := f.planner.Status(); len(status.Mappings) != 1 || status.Mappings[0].Address != "10.9.0.2:443" {
		t.Fatalf("status %+v", status.Mappings)
	}
}

// A mapped port that did not answer is not held against the relay once the
// realm keys moved on: a key reset revokes every lease, and a trial of a
// port granted under the old epoch fails because the target took the new
// one (15 load/rotate-under-load).
func TestPlannerForgetsAnUnreachablePortWhenTheKeysChange(t *testing.T) {
	f := newPlanFixture(t)
	var gen atomic.Uint64
	f.planner.cfg.Generation = gen.Load
	f.allow("direct r", "nested r1>")
	if got := f.realise(f.tn); got.Shape != route.ShapeNested || got.Fallback != route.FallbackMappingUnreachable {
		t.Fatalf("realisation %+v", got)
	}
	if !f.planner.isUnmappable(f.tree(), route.NodeID(f.relays[0])) {
		t.Fatal("a mapped port that did not answer left the relay mappable")
	}
	f.log()
	gen.Add(1)
	if f.planner.isUnmappable(f.tree(), route.NodeID(f.relays[0])) {
		t.Fatal("a port found unreachable with replaced keys still marks the relay")
	}
	f.allow("mapped r1@")
	f.planner.Stale(f.tree(), route.NodeID(f.tn))
	f.run()
	if _, mapped := f.log(); len(mapped) != 1 {
		t.Fatalf("the relay was not asked to map again at the new keys: %v", mapped)
	}
	if got := f.current(f.tn); got.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v at the new keys", got)
	}
}

// A target that had a way and cannot be planned at all for a moment (right
// after a rotation every other member looks behind until its card at the new
// epoch arrives) is looked at again within MappingPendingRetry and the realm
// service is asked for an exchange, not left for TrialFailureTTL.
func TestPlannerLooksAgainSoonWhenAHeldTargetCannotBePlanned(t *testing.T) {
	f := newPlanFixture(t)
	troubles := 0
	f.planner.cfg.OnTrouble = func(realm.TreeID) { troubles++ }
	f.allow("direct r", "mapped r1@")
	held := f.realise(f.tn)
	if held.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v", held)
	}
	f.members[f.p][1].Behind = true
	lane := f.observe(route.HopPlan{Node: held.Relay, Address: held.Listen, Shape: route.ShapeRelay},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: held.Inbound, Address: held.Address, Shape: route.ShapeMapped})
	lane.LaneFailed(errors.New("revoked with the old epoch"))
	troubles = 0
	f.run()
	if troubles == 0 {
		t.Fatal("the realm service was not asked for an exchange")
	}
	f.members[f.p][1].Behind = false
	f.log()
	f.advance(MappingPendingRetry)
	if tried, _ := f.log(); len(tried) == 0 {
		t.Fatalf("the target was not looked at again within %s", MappingPendingRetry)
	}
	if _, ok := f.planner.Realise(f.tree(), route.NodeID(f.tn)); !ok {
		t.Fatal("no realisation after the target could be planned again")
	}
}
