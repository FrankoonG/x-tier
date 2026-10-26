package transit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// The transit planner (13 §4, §7.2): for every target in use it keeps the
// best realisation found so far (direct, a port mapping on a transit node,
// or nested inside a stream to one) and for the first relay of every
// hand-written path the port mapping it holds. Route compiles read these
// through route.Realiser without waiting; a change publishes a new outbound
// generation for new sessions only (13 §4.1). Lane reports keep the choice
// honest: a failed lane moves the next session to the next candidate, and
// a mapping no lane used for two minutes lapses (13 §5.5).

// Planner defaults (13 §4.2, §4.4, §5.5; default and changeable).
const (
	// TrialTimeout bounds one trial.
	TrialTimeout = 3 * time.Second
	// MaxConcurrentTrials bounds trials in flight.
	MaxConcurrentTrials = 8
	// TrialSuccessTTL and TrialFailureTTL are how long a trial result is
	// reused.
	TrialSuccessTTL = 5 * time.Minute
	TrialFailureTTL = time.Minute
	// DirectRetry is how often a target reached through a transit node is
	// tried directly again.
	DirectRetry = 10 * time.Minute
	// MappingUnreachableFor is how long a transit node whose new mapping
	// could not be reached is only used for nesting.
	MappingUnreachableFor = 10 * time.Minute
	// MappingPendingRetry is how soon a target nested through a transit
	// node that is to offer a mapping but has no capacity yet, or did not
	// answer the request, is evaluated again; it doubles up to DirectRetry
	// while the mapping stays pending.
	MappingPendingRetry = 5 * time.Second
	// MinRealisationInterval is the least time between two changes of one
	// target's realisation, so Xray is not recompiled back and forth.
	MinRealisationInterval = 30 * time.Second
	// NoPathHold is how long a target that had a working realisation keeps
	// it after every candidate failed. Rendr carries a session through an
	// outage until NoPathGrace runs out (rendradapter, 13 §9.5); a route
	// that turned into no path at once would retire the very sessions the
	// outage should not end (13 §4.1: existing sessions keep their way; 15
	// fault/outage-30s). A failure that lasts longer is a no path.
	NoPathHold = 60 * time.Second
	// MaxRelays is how many transit nodes one evaluation tries.
	MaxRelays = 3
	// MappingIdle lapses a mapping no lane carried for this long (13 §5.5:
	// about 2 min). It is 20 s shorter than the transit node's reclaim
	// (realmsync.TransitIdleReclaim, 2 min), whose clock starts when its
	// last flow ends, no earlier than this side's: a session never takes a
	// mapping the relay may already have reclaimed (15
	// transit/mapping-cleanup).
	MappingIdle = 100 * time.Second
	// demandTTL forgets a target or mapping no compile or lane asked about
	// for this long.
	demandTTL = 24 * time.Hour
	// plannerTick is how often due work is looked for.
	plannerTick = time.Second
)

// Trial tries one realisation (13 §4.3): it opens a carrier through the
// outbounds hops compile to, exactly as a lane would, and needs an answer
// from the last hop's realm service. Nil only when that came back.
type Trial interface {
	Try(ctx context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error
}

// TrialFunc adapts a function to Trial.
type TrialFunc func(ctx context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error

// Try calls f.
func (f TrialFunc) Try(ctx context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error {
	return f(ctx, planning, tree, hops)
}

// MapTarget is the inbound address a mapping forwards to.
type MapTarget struct {
	Node    identity.NodeID
	Inbound string
	Address string
	// UDP asks for a datagram mapping (a QUIC inbound).
	UDP bool
}

// Mapper asks a transit node for a port mapping (13 §5.2) and returns the
// address it listens on for this node. A refusal is a *MapRefusal.
type Mapper interface {
	Map(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error)
}

// MapperFunc adapts a function to Mapper.
type MapperFunc func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error)

// Map calls f.
func (f MapperFunc) Map(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
	return f(ctx, tree, relay, target)
}

// MapRefusal is a transit node's refusal of a mapping, with its code
// (13 §5.2).
type MapRefusal struct{ Code string }

func (e *MapRefusal) Error() string {
	return "transit: the transit node refused the mapping: " + e.Code
}

// targetRefusal reports a refusal of this one target address: another of
// the target's addresses may still be mapped.
func targetRefusal(err error) bool {
	var refusal *MapRefusal
	return errors.As(err, &refusal) && (refusal.Code == CodeTargetUnknown || refusal.Code == CodeTargetUnverified)
}

// PlannerConfig configures a Planner.
type PlannerConfig struct {
	// Realms returns the current realm state; nil while there is none.
	Realms func() *xrayconfig.RouteRealms
	Trial  Trial
	// Mapper requests port mappings; nil plans nesting only.
	Mapper Mapper
	// OnChange is called after a realisation or mapping changed, so routes
	// are compiled again. It must not block.
	OnChange func()
	// Generation, when set, is the realm generation the Realms input is at
	// (the realm key generation). A search that ran across a change is
	// discarded and run again, and a trial result is reused only within the
	// generation it was tried at: a trial built from keys that were replaced
	// meanwhile proves nothing about the new ones (15 fault/relay-kicked: a
	// member that caught up mid-search decided "no path" for a minute).
	Generation func() uint64
	// OnTrouble, when set, is called when a lane of tree failed or a
	// transit node did not answer a mapping request: the realm may have
	// rotated past this node, and only an exchange tells (11 §10.6). It must
	// not block.
	OnTrouble func(tree realm.TreeID)
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
}

type targetKey struct {
	tree realm.TreeID
	node route.NodeID
}

type mappingKey struct {
	tree    realm.TreeID
	relay   route.NodeID
	node    route.NodeID
	inbound string
	address string
}

type relayKey struct {
	tree realm.TreeID
	node route.NodeID
}

type targetState struct {
	wanted  time.Time
	decided bool
	current route.Realisation
	changed time.Time
	due     time.Time
	running bool
	// lastRelay carried a lane to the target most recently.
	lastRelay route.NodeID
	// parked: a mapping lapsed while nothing used the target; mapping is
	// requested again only once a lane carries something.
	parked bool
	// stopgap: the current realisation was decided while parked, without
	// asking for the mapping 13 §4.2 prefers. Once a lane carries something
	// the mapping replaces it at once, not after MinRealisationInterval:
	// the interval damps flapping, and this is the use the parking waited
	// for (13 §5.5: a lapsed mapping is asked for again when needed).
	stopgap bool
	// failed: a lane of the current realisation failed. The next decision
	// replaces it at once: a failover must not wait out the minimum
	// interval (15 fault/relay-kill-*: a new session within 30 s).
	failed bool
	// noPathSince is when an evaluation first found no way to the target
	// while it still had a working realisation (NoPathHold).
	noPathSince time.Time
	// pendingRetry is the wait before the next evaluation of a nesting
	// that stands in for a pending mapping (MappingPendingRetry).
	pendingRetry time.Duration
}

type mappingState struct {
	wanted time.Time
	listen string
	// target is the address listen maps to: the one asked for, or another
	// published address of the same node when the relay refused that one
	// (a hand-written path, 13 §7.2).
	target   route.MappingTarget
	granted  time.Time
	carriers int
	idle     time.Time
	lapsed   bool
	// handWritten: a hand-written path asked for this mapping (Mapping),
	// so the planner requests it itself.
	handWritten bool
	due         time.Time
	running     bool
	// retryAt is when a request that failed may be made again.
	retryAt time.Time
	// lease ends the lanes compiled with a port once the relay granted
	// another (LaneExpiry); nil until a lane asks.
	lease *leaseExpiry
}

// leaseExpiry is the end of one granted port of a mapping.
type leaseExpiry struct {
	listen string
	ctx    context.Context
	cancel context.CancelFunc
}

// expiryLocked returns the context the lanes compiled with listen for key
// end with, nil when the mapping holds another port now (the compile
// raced a grant: the planner compiles again). The caller holds mu.
func (p *Planner) expiryLocked(key mappingKey, listen string) context.Context {
	m := p.mappings[key]
	if m == nil || listen == "" || m.listen != listen {
		return nil
	}
	if m.lease == nil || m.lease.listen != listen {
		ctx, cancel := context.WithCancel(context.Background())
		m.lease = &leaseExpiry{listen: listen, ctx: ctx, cancel: cancel}
	}
	return m.lease.ctx
}

// grantedLocked records that the relay granted listen for m: lanes that
// dial another port it granted before end, as that port is gone (the relay
// returns the lease it holds for a repeated request, 13 §5.2). The caller
// holds mu.
func (m *mappingState) grantedLocked(listen string) {
	if m.lease != nil && m.lease.listen != listen {
		m.lease.cancel()
		m.lease = nil
	}
}

// unmappableMark is a transit node whose new mapping could not be reached,
// until when, and the realm generation that was found at. A mark made
// with keys that were replaced since proves nothing about the new ones: a
// key reset revokes every lease, and the trial of a port granted under the
// old epoch failed only because the target already took the new one (15
// load/rotate-under-load: the relay was left to nesting for ten minutes).
type unmappableMark struct {
	until time.Time
	gen   uint64
}

type trialResult struct {
	ok      bool
	at      time.Time
	latency time.Duration
	// gen is the realm generation the trial was built at.
	gen uint64
}

// Planner is the transit planner. Its route.Realiser methods never block
// on the network.
type Planner struct {
	cfg  PlannerConfig
	sem  chan struct{}
	gen  atomic.Uint64
	wake chan struct{}
	work sync.WaitGroup

	// elapsed measures a trial's latency; tests replace it.
	elapsed func(start time.Time, hops []route.HopPlan) time.Duration

	mu         sync.Mutex
	targets    map[targetKey]*targetState
	mappings   map[mappingKey]*mappingState
	unmappable map[relayKey]unmappableMark
	trials     map[string]trialResult
}

var _ route.Realiser = (*Planner)(nil)

// NewPlanner returns a planner; Run does its work.
func NewPlanner(cfg PlannerConfig) (*Planner, error) {
	if cfg.Realms == nil || cfg.Trial == nil {
		return nil, errors.New("transit: planner needs realm state and a trial")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Planner{cfg: cfg, sem: make(chan struct{}, MaxConcurrentTrials), wake: make(chan struct{}, 1),
		targets: map[targetKey]*targetState{}, mappings: map[mappingKey]*mappingState{},
		unmappable: map[relayKey]unmappableMark{}, trials: map[string]trialResult{},
		elapsed: func(start time.Time, _ []route.HopPlan) time.Duration { return time.Since(start) }}, nil
}

// Generation moves whenever what the planner answers changed.
func (p *Planner) Generation() uint64 { return p.gen.Load() }

// Run does due work until ctx ends, then waits for the work in flight.
func (p *Planner) Run(ctx context.Context) {
	ticker := time.NewTicker(plannerTick)
	defer ticker.Stop()
	defer p.work.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.wake:
		}
		p.step(ctx)
	}
}

func (p *Planner) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// generation is the realm generation now (PlannerConfig.Generation).
func (p *Planner) generation() uint64 {
	if p.cfg.Generation == nil {
		return 0
	}
	return p.cfg.Generation()
}

// trouble reports a failure on tree (PlannerConfig.OnTrouble).
func (p *Planner) trouble(tree realm.TreeID) {
	if p.cfg.OnTrouble != nil {
		p.cfg.OnTrouble(tree)
	}
}

func (p *Planner) changed() {
	p.gen.Add(1)
	if p.cfg.OnChange != nil {
		p.cfg.OnChange()
	}
}

// step lapses idle mappings, forgets what nobody asked about and starts
// every due evaluation.
func (p *Planner) step(ctx context.Context) {
	now := p.cfg.Now()
	var targets []targetKey
	var mappings []mappingKey
	p.mu.Lock()
	moved := false
	for key, m := range p.mappings {
		if m.listen != "" && m.carriers == 0 && now.Sub(laterOf(m.granted, m.idle)) >= MappingIdle {
			// A hand-written path stops using it at the next compile; an
			// automatic target moves when it is evaluated again.
			m.listen, m.lapsed = "", true
			moved = moved || m.handWritten
			for tk, t := range p.targets {
				if tk.tree == key.tree && tk.node == key.node && t.decided && t.current.Shape == route.ShapeMapped && t.current.Relay == key.relay {
					t.parked, t.due = true, now
				}
			}
		}
		if m.carriers == 0 && !m.running && now.Sub(m.wanted) > demandTTL {
			delete(p.mappings, key)
		}
	}
	for key, t := range p.targets {
		if !t.running && now.Sub(t.wanted) > demandTTL {
			delete(p.targets, key)
			continue
		}
		if !t.running && !t.due.IsZero() && !now.Before(t.due) {
			t.running, t.due = true, time.Time{}
			targets = append(targets, key)
		}
	}
	for key, m := range p.mappings {
		if m.handWritten && m.listen == "" && !m.lapsed && !m.running && m.due.IsZero() && !m.retryAt.IsZero() && !now.Before(m.retryAt) {
			m.due = now
		}
		if m.handWritten && !m.running && !m.due.IsZero() && !now.Before(m.due) {
			m.running, m.due = true, time.Time{}
			mappings = append(mappings, key)
		}
	}
	gen := p.generation()
	for key, mark := range p.unmappable {
		if !now.Before(mark.until) || mark.gen != gen {
			delete(p.unmappable, key)
		}
	}
	for key, r := range p.trials {
		if now.Sub(r.at) > TrialSuccessTTL {
			delete(p.trials, key)
		}
	}
	p.mu.Unlock()
	if moved {
		p.changed()
	}
	for _, key := range targets {
		p.work.Add(1)
		go func() {
			defer p.work.Done()
			p.evaluate(ctx, key)
		}()
	}
	for _, key := range mappings {
		p.work.Add(1)
		go func() {
			defer p.work.Done()
			p.evaluateMapping(ctx, key)
		}()
	}
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Realise is route.Realiser: the target's realisation, false while none is
// decided. Asking marks the target in use.
func (p *Planner) Realise(tree realm.TreeID, target route.NodeID) (route.Realisation, bool) {
	now := p.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.target(targetKey{tree: tree, node: target}, now)
	if !t.decided {
		p.schedule(t, now)
		return route.Realisation{}, false
	}
	return t.current, true
}

// Mapping is route.Realiser: the port relay maps to next for this node,
// false while there is none. Asking marks the mapping wanted; the planner
// requests it unless it lapsed for lack of use.
func (p *Planner) Mapping(tree realm.TreeID, relay route.NodeID, next route.MappingTarget) (string, route.MappingTarget, bool) {
	now := p.cfg.Now()
	key := mappingKey{tree: tree, relay: relay, node: next.Node, inbound: next.Inbound, address: next.Address}
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.mapping(key, now)
	m.handWritten = true
	if m.listen != "" {
		target := m.target
		if target.Node == "" {
			target = next
		}
		return m.listen, target, true
	}
	if !m.lapsed && !m.running && m.due.IsZero() && !now.Before(m.retryAt) {
		m.due = now
		p.poke()
	}
	return "", route.MappingTarget{}, false
}

// Stale is route.Realiser: the compile could not use the target's
// realisation, so it is decided again.
func (p *Planner) Stale(tree realm.TreeID, target route.NodeID) {
	now := p.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.target(targetKey{tree: tree, node: target}, now)
	t.decided = false
	p.schedule(t, now)
}

func (p *Planner) target(key targetKey, now time.Time) *targetState {
	t := p.targets[key]
	if t == nil {
		t = &targetState{}
		p.targets[key] = t
	}
	t.wanted = now
	return t
}

func (p *Planner) mapping(key mappingKey, now time.Time) *mappingState {
	m := p.mappings[key]
	if m == nil {
		m = &mappingState{}
		p.mappings[key] = m
	}
	m.wanted = now
	return m
}

// schedule makes t due now; while it is being evaluated, that evaluation is
// followed by another.
func (p *Planner) schedule(t *targetState, now time.Time) {
	if t.due.IsZero() || t.due.After(now) {
		t.due = now
	}
	p.poke()
}

// Observe is route.Realiser: the observer of one compiled lane.
func (p *Planner) Observe(tree realm.TreeID, path route.PathPlan) route.LaneObserver {
	if len(path.Hops) == 0 {
		return nil
	}
	o := &laneObserver{p: p, tree: tree, trial: trialKey(tree, path.Hops)}
	defer func() {
		if o.mapping != nil && o.mapped {
			p.mu.Lock()
			o.expiry = p.expiryLocked(*o.mapping, path.Hops[0].Address)
			p.mu.Unlock()
		}
	}()
	last := path.Hops[len(path.Hops)-1]
	if path.Automatic {
		o.target = &targetKey{tree: tree, node: last.Node}
		if len(path.Hops) == 2 {
			o.relay = path.Hops[0].Node
		}
	}
	if len(path.Hops) >= 2 {
		next := path.Hops[1]
		o.mapping = &mappingKey{tree: tree, relay: path.Hops[0].Node, node: next.Node, inbound: next.InboundID, address: next.Address}
		o.mapped = path.Hops[0].Shape == route.ShapeRelay
	}
	return o
}

// laneObserver relays one lane's carrier reports to the planner.
type laneObserver struct {
	p       *Planner
	tree    realm.TreeID
	trial   string
	target  *targetKey
	relay   route.NodeID
	mapping *mappingKey
	mapped  bool
	// expiry ends when the mapped port this lane dials is gone.
	expiry context.Context
}

// Expired is route.LaneExpiry.
func (o *laneObserver) Expired() context.Context { return o.expiry }

func (o *laneObserver) LaneOpened() {
	p := o.p
	now := p.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.trials[o.trial]
	p.trials[o.trial] = trialResult{ok: true, at: now, latency: r.latency, gen: p.generation()}
	if o.target != nil {
		t := p.target(*o.target, now)
		t.noPathSince = time.Time{}
		if o.relay != "" {
			t.lastRelay = o.relay
		}
		if t.parked {
			// Something uses the target again: the mapping is worth asking
			// for.
			t.parked = false
			p.schedule(t, now)
		}
	}
	if o.mapping == nil {
		return
	}
	m := p.mappings[*o.mapping]
	if m == nil {
		return
	}
	m.wanted = now
	if o.mapped {
		m.carriers++
		return
	}
	if m.lapsed && m.handWritten {
		m.lapsed = false
		if !m.running && m.due.IsZero() {
			m.due = now
			p.poke()
		}
	}
}

func (o *laneObserver) LaneClosed() {
	if o.mapping == nil || !o.mapped {
		return
	}
	p := o.p
	now := p.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if m := p.mappings[*o.mapping]; m != nil && m.carriers > 0 {
		if m.carriers--; m.carriers == 0 {
			m.idle = now
		}
	}
}

// LaneFailed marks the lane's realisation failed, so the next session moves
// to the next candidate (13 §4.4). A mapped lane drops its mapping; it is
// asked for, and tried, again. What the planner remembered of reaching the
// lane's transit node is forgotten: the node may be what failed, and a
// cached success would keep choosing it.
func (o *laneObserver) LaneFailed(error) {
	p := o.p
	now := p.cfg.Now()
	moved := false
	p.mu.Lock()
	p.trials[o.trial] = trialResult{ok: false, at: now, gen: p.generation()}
	relay := o.relay
	if relay == "" && o.mapping != nil {
		relay = o.mapping.relay
	}
	if relay != "" {
		p.forgetTrialsThroughLocked(o.tree, relay)
	}
	if o.target != nil {
		t := p.target(*o.target, now)
		t.failed = true
		p.schedule(t, now)
	}
	if o.mapping != nil && o.mapped {
		// A hand-written path's mapping is dropped and asked for again; an
		// automatic target's is renewed by its evaluation.
		if m := p.mappings[*o.mapping]; m != nil && m.listen != "" && m.handWritten {
			m.listen, m.granted, moved = "", time.Time{}, true
			if !m.running {
				m.due = now
				p.poke()
			}
		}
	}
	p.mu.Unlock()
	p.trouble(o.tree)
	if moved {
		p.changed()
	}
}

// forgetTrialsThroughLocked drops the remembered trial results whose first
// hop is relay in tree. The caller holds mu.
func (p *Planner) forgetTrialsThroughLocked(tree realm.TreeID, relay route.NodeID) {
	prefix := string(tree) + "|" + string(relay) + ","
	for key, r := range p.trials {
		if r.ok && strings.HasPrefix(key, prefix) {
			delete(p.trials, key)
		}
	}
}

// trialKey identifies the realisation hops dial.
func trialKey(tree realm.TreeID, hops []route.HopPlan) string {
	var b strings.Builder
	b.WriteString(string(tree))
	for _, hop := range hops {
		b.WriteString("|")
		b.WriteString(string(hop.Node))
		b.WriteString(",")
		b.WriteString(hop.InboundID)
		b.WriteString(",")
		b.WriteString(hop.Address)
		b.WriteString(",")
		b.WriteString(string(hop.Shape))
	}
	return b.String()
}

// TargetStatus is one target's realisation as the planner sees it.
type TargetStatus struct {
	Tree        realm.TreeID      `json:"tree"`
	Node        route.NodeID      `json:"node_id"`
	Decided     bool              `json:"decided"`
	Realisation route.Realisation `json:"realisation"`
	Since       time.Time         `json:"since,omitempty"`
}

// MappingStatus is one port mapping this node holds or asked for.
type MappingStatus struct {
	Tree     realm.TreeID `json:"tree"`
	Relay    route.NodeID `json:"relay"`
	Node     route.NodeID `json:"node_id"`
	Inbound  string       `json:"inbound_id"`
	Address  string       `json:"address"`
	Listen   string       `json:"listen,omitempty"`
	Granted  time.Time    `json:"granted,omitempty"`
	Carriers int          `json:"carriers"`
	Lapsed   bool         `json:"lapsed,omitempty"`
}

// Status lists the realisations and mappings in use (13 §12.3): the
// transit this node uses. It holds no secret.
type Status struct {
	Generation uint64          `json:"generation"`
	Targets    []TargetStatus  `json:"targets"`
	Mappings   []MappingStatus `json:"mappings"`
}

// Status reports what the planner decided.
func (p *Planner) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := Status{Generation: p.gen.Load(), Targets: []TargetStatus{}, Mappings: []MappingStatus{}}
	for key, t := range p.targets {
		out.Targets = append(out.Targets, TargetStatus{Tree: key.tree, Node: key.node, Decided: t.decided, Realisation: t.current, Since: t.changed})
	}
	listed := map[*mappingState]bool{}
	for key, m := range p.mappings {
		if m.listen == "" && !m.lapsed || listed[m] {
			continue
		}
		listed[m] = true
		inbound, address := key.inbound, key.address
		if m.target.Node != "" {
			inbound, address = m.target.Inbound, m.target.Address
		}
		out.Mappings = append(out.Mappings, MappingStatus{Tree: key.tree, Relay: key.relay, Node: key.node, Inbound: inbound,
			Address: address, Listen: m.listen, Granted: m.granted, Carriers: m.carriers, Lapsed: m.lapsed})
	}
	slices.SortFunc(out.Targets, func(a, b TargetStatus) int { return strings.Compare(string(a.Node), string(b.Node)) })
	slices.SortFunc(out.Mappings, func(a, b MappingStatus) int {
		return strings.Compare(string(a.Relay)+string(a.Node)+a.Address, string(b.Relay)+string(b.Node)+b.Address)
	})
	return out
}
