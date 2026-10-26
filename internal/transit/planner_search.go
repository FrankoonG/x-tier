package transit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// plan is the route planning one search builds its hops from, with the realm
// generation it was built at.
type plan struct {
	*xrayconfig.RoutePlanning
	gen uint64
}

// treeFacts are the parts of one tree's directory the planner reads beyond
// the route topology: the tree for realm.Evaluate between two other nodes,
// and each member's transit offer and mapping capacity.
type treeFacts struct {
	snapshot realm.TreeSnapshot
	members  map[identity.NodeID]realmdir.Member
}

func factsOf(realms *xrayconfig.RouteRealms, tree realm.TreeID) (treeFacts, bool) {
	for _, view := range realms.Trees {
		if view.Tree.Tree != tree {
			continue
		}
		facts := treeFacts{snapshot: view.Tree, members: map[identity.NodeID]realmdir.Member{}}
		for _, r := range view.Realms {
			for _, m := range r.Members {
				facts.members[m.Node] = m
			}
		}
		return facts, true
	}
	return treeFacts{}, false
}

// offersMapping reports a node that publishes port mapping and has room for
// another lease (13 §4.2 step 3).
func (f treeFacts) offersMapping(node route.NodeID) bool {
	m, ok := f.members[identity.NodeID(node)]
	return ok && m.Profile != nil && m.Profile.Transit.Serve && m.Profile.Transit.PortMapping && m.Presence != nil && m.Presence.MappingCapacity > 0
}

// mappingStarting reports a member whose card offers port mapping while its
// presence has no capacity: a transit service still starting, or full.
func (f treeFacts) mappingStarting(node route.NodeID) bool {
	m, ok := f.members[identity.NodeID(node)]
	return ok && m.Profile != nil && m.Profile.Transit.Serve && m.Profile.Transit.PortMapping && (m.Presence == nil || m.Presence.MappingCapacity == 0)
}

func membershipIn(n route.Node, tree realm.TreeID) (route.Membership, bool) {
	for _, m := range n.Memberships {
		if m.Tree == tree {
			return m, true
		}
	}
	return route.Membership{}, false
}

// hopOf is the hop that dials c with shape.
func hopOf(c route.Candidate, shape route.Shape) route.HopPlan {
	return route.HopPlan{Node: c.Node, Realm: c.Realm, Decision: c.Decision, InboundID: c.Inbound.ID, Protocol: c.Inbound.Protocol,
		Address: c.Address, Shape: shape}
}

// relayHop is the hop of a transit node mapping listen.
func relayHop(node route.NodeID, m route.Membership, listen string) route.HopPlan {
	return route.HopPlan{Node: node, Realm: m.Realm, Decision: m.Decision, Address: listen, Shape: route.ShapeRelay}
}

// quic reports an inbound only a datagram mapping can carry.
func quic(c route.Candidate) bool {
	return c.Inbound.Protocol == "hysteria2"
}

// evaluate decides one target's realisation.
func (p *Planner) evaluate(ctx context.Context, key targetKey) {
	p.mu.Lock()
	parked := false
	if t := p.targets[key]; t != nil {
		parked = t.parked
	}
	p.mu.Unlock()
	choice, ok, gen, pending := p.search(ctx, key)
	if ctx.Err() == nil && gen != p.generation() {
		// The realm keys changed while it ran: every trial was built from
		// the keys it started with. Search again at once.
		p.mu.Lock()
		if t := p.targets[key]; t != nil {
			t.running = false
			p.schedule(t, p.cfg.Now())
		}
		p.mu.Unlock()
		return
	}
	p.decide(key, choice, ok && ctx.Err() == nil, parked, pending)
}

// search finds the target's best realisation (13 §4.2): its first direct
// address that works; else, through each usable transit node in order, a
// port mapping and then nesting; else none, with the code a transit node
// refused the target with when one did (13 §5.2: the route says the relays
// would not vouch for the target rather than only that nothing worked).
// False when the target cannot be planned at all (no realm state, not
// usable from here). It also returns the realm generation it planned at.
func (p *Planner) search(ctx context.Context, key targetKey) (route.Realisation, bool, uint64, bool) {
	gen := p.generation()
	realms := p.cfg.Realms()
	if realms == nil {
		return route.Realisation{}, false, gen, false
	}
	built, err := xrayconfig.NewRoutePlanning(realms)
	if err != nil {
		return route.Realisation{}, false, gen, false
	}
	planning := plan{RoutePlanning: built, gen: gen}
	facts, ok := factsOf(realms, key.tree)
	if !ok {
		return route.Realisation{}, false, gen, false
	}
	topology := planning.Topology()
	node, ok := topology.Node(key.node)
	if !ok {
		return route.Realisation{}, false, gen, false
	}
	m, ok := membershipIn(node, key.tree)
	if !ok || !usable(m.Decision) {
		return route.Realisation{}, false, gen, false
	}
	direct := route.Candidates(key.tree, key.node, m, planning.Accept)
	if len(direct) == 0 {
		return route.Realisation{}, false, gen, false
	}
	p.mu.Lock()
	var lastRelay route.NodeID
	parked := false
	if t := p.targets[key]; t != nil {
		lastRelay, parked = t.lastRelay, t.parked
	}
	p.mu.Unlock()

	tries := make([][]route.HopPlan, len(direct))
	for index, c := range direct {
		tries[index] = []route.HopPlan{hopOf(c, route.ShapeDirect)}
	}
	if index, _, ok := p.firstWorking(ctx, planning, key.tree, tries); ok {
		return route.Realisation{Shape: route.ShapeDirect, Inbound: direct[index].Inbound.ID, Address: direct[index].Address}, true, gen, false
	}
	var refused refusals
	for _, relay := range p.relays(ctx, planning, facts, key, m, lastRelay) {
		// fallback says why a nesting through this relay is not the mapping
		// 13 §4.2 prefers, when the relay offers one (13 §4.4, 15
		// transit/mapping-blocked: the fallback shows in the derivation).
		fallback := ""
		// pending: the relay is to offer a mapping but does not yet (no
		// capacity in its presence: its transit service is still starting,
		// 15 transit/mapping-cleanup after r1's restart), or did not answer
		// the request. A nesting through it stands in only until the
		// mapping is asked for again soon (decide), not for DirectRetry.
		pending := false
		if !parked && p.cfg.Mapper != nil {
			switch {
			case facts.offersMapping(relay.node) && p.isUnmappable(key.tree, relay.node):
				fallback = route.FallbackMappingUnreachable
			case facts.offersMapping(relay.node):
				choice, ok, why := p.tryMapping(ctx, planning, key, relay, direct, &refused)
				if ok {
					return choice, true, gen, false
				}
				fallback, pending = why, why == ""
			case facts.mappingStarting(relay.node):
				pending = true
			}
		}
		if choice, ok := p.tryNested(ctx, planning, key, relay, direct); ok {
			choice.Fallback = fallback
			return choice, true, gen, pending
		}
	}
	return route.Realisation{Shape: route.ShapeNone, Reason: refused.reason()}, true, gen, false
}

// refusals collects the codes transit nodes refused mappings with during
// one search.
type refusals struct{ target, other string }

func (r *refusals) add(err error) {
	var refusal *MapRefusal
	if !errors.As(err, &refusal) || refusal.Code == "" {
		return
	}
	switch {
	case targetRefusal(err):
		if r.target == "" {
			r.target = refusal.Code
		}
	case r.other == "":
		r.other = refusal.Code
	}
}

// reason is the refusal that best says why: one of the target itself
// before one of the transit node's own state (disabled, capacity).
func (r refusals) reason() string {
	if r.target != "" {
		return r.target
	}
	return r.other
}

// relayChoice is a transit node this node reaches directly.
type relayChoice struct {
	node       route.NodeID
	membership route.Membership
	hop        route.HopPlan
	latency    time.Duration
}

// relays lists the transit nodes for the target (13 §4.2 step 2): usable
// from here, offering transit, in the target's tree, holding at least
// direct forward over the target (they verify its address themselves,
// 13 §5.4) and reached directly from here. With the target usable from
// here (search), every segment holds a tier (14 WP5.2): a descendant may
// take an ancestor's node, with its forward grant, towards a node that
// ancestor reaches; a node beside the target's branch is never a relay.
// The one that last carried a lane to the target comes first, then by the
// latency of this node's trial; at most MaxRelays.
func (p *Planner) relays(ctx context.Context, planning plan, facts treeFacts, key targetKey, target route.Membership, lastRelay route.NodeID) []relayChoice {
	topology := planning.Topology()
	var candidates []relayChoice
	for id, n := range topology.Nodes {
		if id == key.node || id == topology.Local {
			continue
		}
		m, ok := membershipIn(n, key.tree)
		if !ok || !usable(m.Decision) || !m.Relay || m.Behind || !usable(realm.Evaluate(m.Realm, target.Realm, facts.snapshot)) {
			continue
		}
		candidates = append(candidates, relayChoice{node: id, membership: m})
	}
	slices.SortFunc(candidates, func(a, b relayChoice) int { return strings.Compare(string(a.node), string(b.node)) })
	reached := make([]bool, len(candidates))
	var wg sync.WaitGroup
	for index := range candidates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			relay := &candidates[index]
			entries := route.Candidates(key.tree, relay.node, relay.membership, planning.Accept)
			tries := make([][]route.HopPlan, len(entries))
			for i, c := range entries {
				tries[i] = []route.HopPlan{hopOf(c, route.ShapeDirect)}
			}
			if i, latency, ok := p.firstWorking(ctx, planning, key.tree, tries); ok {
				relay.hop, relay.latency, reached[index] = tries[i][0], latency, true
			}
		}()
	}
	wg.Wait()
	var out []relayChoice
	for index, relay := range candidates {
		if reached[index] {
			out = append(out, relay)
		}
	}
	slices.SortStableFunc(out, func(a, b relayChoice) int {
		if (a.node == lastRelay) != (b.node == lastRelay) {
			if a.node == lastRelay {
				return -1
			}
			return 1
		}
		switch {
		case a.latency < b.latency:
			return -1
		case a.latency > b.latency:
			return 1
		}
		return 0
	})
	if len(out) > MaxRelays {
		out = out[:MaxRelays]
	}
	return out
}

// tryMapping asks relay to map one of the target's addresses, in the
// order a hop is derived, and tries the mapped port (13 §5). A refusal of
// one address moves to the next; any other refusal or error ends mapping
// on this relay. A mapped port that does not answer marks the relay
// unmappable for MappingUnreachableFor. Without a mapping it says why, as a
// route fallback code: refused, or unreachable.
func (p *Planner) tryMapping(ctx context.Context, planning plan, key targetKey, relay relayChoice, direct []route.Candidate, refused *refusals) (route.Realisation, bool, string) {
	why := ""
	for _, c := range direct {
		listen, err := p.cfg.Mapper.Map(ctx, key.tree, identity.NodeID(relay.node), MapTarget{Node: identity.NodeID(key.node), Inbound: c.Inbound.ID, Address: c.Address, UDP: quic(c)})
		if err != nil {
			refused.add(err)
			var refusal *MapRefusal
			if errors.As(err, &refusal) {
				why = route.FallbackMappingRefused
			} else if ctx.Err() == nil {
				// The relay did not answer at all: a relay that rotated past
				// this node drops its old account unanswered (12 §10.3).
				p.trouble(key.tree)
			}
			if targetRefusal(err) && ctx.Err() == nil {
				continue
			}
			return route.Realisation{}, false, why
		}
		if !route.RelayListens(relay.membership, listen) {
			return route.Realisation{}, false, route.FallbackMappingRefused
		}
		mapping := mappingKey{tree: key.tree, relay: relay.node, node: key.node, inbound: c.Inbound.ID, address: c.Address}
		now := p.cfg.Now()
		p.mu.Lock()
		state := p.mapping(mapping, now)
		state.grantedLocked(listen)
		state.listen, state.granted, state.idle, state.lapsed = listen, now, now, false
		p.mu.Unlock()
		hops := []route.HopPlan{relayHop(relay.node, relay.membership, listen), hopOf(c, route.ShapeMapped)}
		if _, ok := p.trial(ctx, planning, key.tree, hops); ok {
			return route.Realisation{Shape: route.ShapeMapped, Relay: relay.node, Listen: listen, Inbound: c.Inbound.ID, Address: c.Address}, true, ""
		}
		p.mu.Lock()
		state.listen, state.granted = "", time.Time{}
		if ctx.Err() == nil && planning.gen == p.generation() {
			p.unmappable[relayKey{tree: key.tree, node: relay.node}] = unmappableMark{until: p.cfg.Now().Add(MappingUnreachableFor), gen: planning.gen}
		}
		p.mu.Unlock()
		return route.Realisation{}, false, route.FallbackMappingUnreachable
	}
	return route.Realisation{}, false, why
}

// maxNestedTries bounds the target inbounds one relay is tried with.
const maxNestedTries = 2

// tryNested tries the target nested inside a stream to relay (13 §6):
// only over an inbound that can be nested (13 §6.3), in the order a hop is
// derived.
func (p *Planner) tryNested(ctx context.Context, planning plan, key targetKey, relay relayChoice, direct []route.Candidate) (route.Realisation, bool) {
	tried := 0
	for _, c := range direct {
		if tried >= maxNestedTries || ctx.Err() != nil {
			break
		}
		if !planning.Nestable(key.tree, key.node, c.Inbound.ID) {
			continue
		}
		tried++
		hops := []route.HopPlan{relay.hop, hopOf(c, route.ShapeNested)}
		if _, ok := p.trial(ctx, planning, key.tree, hops); ok {
			return route.Realisation{Shape: route.ShapeNested, Relay: relay.node, RelayInbound: relay.hop.InboundID, RelayAddress: relay.hop.Address,
				Inbound: c.Inbound.ID, Address: c.Address}, true
		}
	}
	return route.Realisation{}, false
}

func (p *Planner) isUnmappable(tree realm.TreeID, node route.NodeID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	mark, ok := p.unmappable[relayKey{tree: tree, node: node}]
	return ok && p.cfg.Now().Before(mark.until) && mark.gen == p.generation()
}

// decide records an evaluation (13 §4.4): a new realisation replaces the
// old one, but not within MinRealisationInterval of the last change, when
// the target is evaluated again once that has passed. A target on a
// transit node is tried directly again after DirectRetry; one nothing
// reaches, after TrialFailureTTL. A nesting that stands in for a pending
// mapping is evaluated again after MappingPendingRetry, doubling up to
// DirectRetry, and the mapping replaces it at once.
func (p *Planner) decide(key targetKey, choice route.Realisation, ok, parked, pending bool) {
	now := p.cfg.Now()
	p.mu.Lock()
	t := p.targets[key]
	if t == nil {
		p.mu.Unlock()
		return
	}
	t.running = false
	later := func(at time.Time) {
		if t.due.IsZero() || t.due.After(at) {
			t.due = at
		}
	}
	if !ok {
		if !t.decided {
			later(now.Add(TrialFailureTTL))
			p.mu.Unlock()
			return
		}
		// The target cannot be planned right now though it had a way: right
		// after a rotation this node adopted, every other member looks
		// behind until its card at the new epoch arrives, and a node behind
		// a NAT receives no push. Ask for an exchange and look again soon,
		// not after a minute: the realisation it holds was most likely
		// revoked with the old epoch (15 load/rotate-under-load).
		later(now.Add(MappingPendingRetry))
		p.mu.Unlock()
		p.trouble(key.tree)
		return
	}
	if choice.Shape != route.ShapeNone {
		t.noPathSince = time.Time{}
	} else if t.decided && t.current.Shape != route.ShapeNone {
		if t.noPathSince.IsZero() {
			t.noPathSince = now
		}
		if hold := t.noPathSince.Add(NoPathHold); now.Before(hold) {
			later(hold)
			p.mu.Unlock()
			return
		}
	}
	moved := false
	switch {
	case t.decided && t.current == choice:
	case t.decided && now.Sub(t.changed) < MinRealisationInterval && !t.failed && !(t.stopgap && choice.Shape == route.ShapeMapped):
		later(t.changed.Add(MinRealisationInterval))
		p.mu.Unlock()
		return
	default:
		t.current, t.decided, t.changed, moved = choice, true, now, true
		t.stopgap, t.failed = parked || pending, false
	}
	if !pending {
		t.pendingRetry = 0
	}
	switch {
	case choice.Shape == route.ShapeDirect:
	case choice.Shape == route.ShapeNone:
		later(now.Add(TrialFailureTTL))
	case pending && t.current == choice:
		t.stopgap = true
		t.pendingRetry = min(max(2*t.pendingRetry, MappingPendingRetry), DirectRetry)
		later(now.Add(t.pendingRetry))
	default:
		later(now.Add(DirectRetry))
	}
	p.mu.Unlock()
	if moved {
		p.changed()
	}
}

// evaluateMapping requests the mapping a hand-written path's first relay
// is asked for and tries it (13 §7.2).
func (p *Planner) evaluateMapping(ctx context.Context, key mappingKey) {
	listen, target, retry := p.requestHandWritten(ctx, key)
	now := p.cfg.Now()
	p.mu.Lock()
	m := p.mappings[key]
	if m == nil {
		p.mu.Unlock()
		return
	}
	m.running = false
	if listen == "" {
		m.retryAt = now.Add(retry)
		p.mu.Unlock()
		return
	}
	m.grantedLocked(listen)
	m.listen, m.target, m.granted, m.idle, m.lapsed, m.retryAt = listen, target, now, now, false, time.Time{}
	if alias := (mappingKey{tree: key.tree, relay: key.relay, node: target.Node, inbound: target.Inbound, address: target.Address}); alias != key {
		// Lanes report under the hop they dial, the target the relay maps
		// to; one held already (an automatic target's) stays as it is.
		if _, held := p.mappings[alias]; !held {
			p.mappings[alias] = m
		}
	}
	p.mu.Unlock()
	p.changed()
}

// requestHandWritten asks the relay of a hand-written path for a mapping
// to the hop after it, at the address the path derived first; when the
// relay refuses that address as one it cannot verify, at the node's next
// published address in the order a hop is derived (13 §7.2: the relay
// verifies the hop after it, 13 §5.4). It returns the listen address and
// the target it maps to, or why not with when to ask again.
func (p *Planner) requestHandWritten(ctx context.Context, key mappingKey) (string, route.MappingTarget, time.Duration) {
	none := func(retry time.Duration) (string, route.MappingTarget, time.Duration) {
		return "", route.MappingTarget{}, retry
	}
	gen := p.generation()
	realms := p.cfg.Realms()
	if realms == nil || p.cfg.Mapper == nil {
		return none(TrialFailureTTL)
	}
	built, err := xrayconfig.NewRoutePlanning(realms)
	if err != nil {
		return none(TrialFailureTTL)
	}
	planning := plan{RoutePlanning: built, gen: gen}
	facts, ok := factsOf(realms, key.tree)
	if !ok || !facts.offersMapping(key.relay) || p.isUnmappable(key.tree, key.relay) {
		return none(TrialFailureTTL)
	}
	topology := planning.Topology()
	relayNode, ok1 := topology.Node(key.relay)
	nextNode, ok2 := topology.Node(key.node)
	if !ok1 || !ok2 {
		return none(TrialFailureTTL)
	}
	relay, ok1 := membershipIn(relayNode, key.tree)
	next, ok2 := membershipIn(nextNode, key.tree)
	if !ok1 || !ok2 || !usable(relay.Decision) || !relay.Relay || !usable(realm.Evaluate(relay.Realm, next.Realm, facts.snapshot)) {
		return none(TrialFailureTTL)
	}
	candidates := route.Candidates(key.tree, key.node, next, planning.Accept)
	index := slices.IndexFunc(candidates, func(c route.Candidate) bool {
		return c.Inbound.ID == key.inbound && c.Address == key.address
	})
	if index < 0 {
		return none(TrialFailureTTL)
	}
	// The derived address first, then the others in derivation order.
	ordered := append([]route.Candidate{candidates[index]}, slices.Delete(slices.Clone(candidates), index, index+1)...)
	for _, c := range ordered {
		listen, err := p.cfg.Mapper.Map(ctx, key.tree, identity.NodeID(key.relay), MapTarget{Node: identity.NodeID(key.node), Inbound: c.Inbound.ID, Address: c.Address, UDP: quic(c)})
		if err != nil {
			if targetRefusal(err) && ctx.Err() == nil {
				continue
			}
			return none(TrialFailureTTL)
		}
		if !route.RelayListens(relay, listen) {
			return none(TrialFailureTTL)
		}
		hops := []route.HopPlan{relayHop(key.relay, relay, listen), hopOf(c, route.ShapeMapped)}
		if _, ok := p.trial(ctx, planning, key.tree, hops); !ok {
			if planning.gen != p.generation() {
				// Tried with keys that were replaced meanwhile: ask again.
				return none(time.Second)
			}
			if ctx.Err() == nil {
				p.mu.Lock()
				p.unmappable[relayKey{tree: key.tree, node: key.relay}] = unmappableMark{until: p.cfg.Now().Add(MappingUnreachableFor), gen: planning.gen}
				p.mu.Unlock()
			}
			return none(MappingUnreachableFor)
		}
		return listen, route.MappingTarget{Node: key.node, Inbound: c.Inbound.ID, Address: c.Address}, 0
	}
	return none(TrialFailureTTL)
}

// firstWorking tries every hop list, at most MaxConcurrentTrials at once,
// and returns the first in order that got through, with its latency.
func (p *Planner) firstWorking(ctx context.Context, planning plan, tree realm.TreeID, tries [][]route.HopPlan) (int, time.Duration, bool) {
	ok := make([]bool, len(tries))
	latency := make([]time.Duration, len(tries))
	var wg sync.WaitGroup
	for index := range tries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			latency[index], ok[index] = p.trial(ctx, planning, tree, tries[index])
		}()
	}
	wg.Wait()
	for index := range tries {
		if ok[index] {
			return index, latency[index], true
		}
	}
	return 0, 0, false
}

// trial tries hops once, or reuses a recent result (13 §4.4).
func (p *Planner) trial(ctx context.Context, planning plan, tree realm.TreeID, hops []route.HopPlan) (time.Duration, bool) {
	key := trialKey(tree, hops)
	now := p.cfg.Now()
	p.mu.Lock()
	if r, cached := p.trials[key]; cached && r.gen == planning.gen {
		ttl := TrialFailureTTL
		if r.ok {
			ttl = TrialSuccessTTL
		}
		if now.Sub(r.at) < ttl {
			p.mu.Unlock()
			return r.latency, r.ok
		}
	}
	p.mu.Unlock()
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return 0, false
	}
	attempt, cancel := context.WithTimeout(ctx, TrialTimeout)
	start := time.Now()
	err := p.cfg.Trial.Try(attempt, planning.RoutePlanning, tree, hops)
	latency := p.elapsed(start, hops)
	cancel()
	<-p.sem
	if ctx.Err() != nil {
		return 0, false
	}
	p.mu.Lock()
	p.trials[key] = trialResult{ok: err == nil, at: p.cfg.Now(), latency: latency, gen: planning.gen}
	p.mu.Unlock()
	return latency, err == nil
}
