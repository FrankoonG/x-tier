package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Via-forward hand-off, the hand-off node's side (10 §7.4, 13 §8.2).
//
// A session whose business OPEN carries an Exit ends here, like any other:
// this node is its rendr terminal. Instead of dialling the destination
// itself, this node checks the hand-off rules of 12 §10.2 against the
// principal that carried the session (route.CheckHandoff) and then treats
// the flow as its own: it starts a new rendr session along Exit on an
// onward leg, an ordinary route of this node's own compiled with its own
// tier and credentials (xrayconfig.Handoff), exactly as it would for one of
// its users choosing a remote exit. Nothing of the relay that M1 removed is
// used: there is no splice of another node's session, only this node's
// terminal and this node's dial.
//
// Legs are compiled on demand. The first hand-off along a sequence records
// it and asks for a compile (SetHandoffHook); the session waits for its
// leg within its handshake. A leg whose authority changes (a rotation, a
// new tier, another directory) retires its sessions like a route's.

// Hand-off bounds (default and changeable). Every onward session is a
// client session of this node, and MaxClientSessions is shared with its
// own users: hand-offs may hold half of it, and the sessions handed over
// under one grant a quarter of that.
const (
	maxHandoffSessions           = rendradapter.MaxClientSessions / 2
	maxHandoffSessionsPerGrantee = maxHandoffSessions / 4
	// handoffDemandHold keeps a leg used this recently from being evicted
	// for a new one once xrayconfig.MaxHandoffs legs are wanted.
	handoffDemandHold = 10 * time.Minute
)

var (
	// errHandoffRefused: the hand-off rules refuse the request. The node
	// that asked learns only that its session was refused (12 §10.3).
	errHandoffRefused = fmt.Errorf("dataplane: hand-off refused: %w", rendradapter.ErrRefused)
	// errHandoffUnavailable: the onward leg cannot be compiled, or was not
	// compiled within the session's handshake.
	errHandoffUnavailable = errors.New("dataplane: hand-off leg unavailable")
	// errHandoffCapacity: a hand-off bound is reached.
	errHandoffCapacity = errors.New("dataplane: hand-off capacity reached")
)

// handoffView is this node's realm and snapshot of one tree.
type handoffView struct {
	self realm.RealmID
	tree realm.TreeSnapshot
}

// handoffViewsFrom indexes realms' views by tree.
func handoffViewsFrom(realms *xrayconfig.RouteRealms) map[realm.TreeID]handoffView {
	views := map[realm.TreeID]handoffView{}
	if realms == nil {
		return views
	}
	for _, view := range realms.Trees {
		views[view.Tree.Tree] = handoffView{self: view.Self, tree: view.Tree}
	}
	return views
}

// handoffGrantee groups the sessions handed over under one grant.
type handoffGrantee struct {
	tree    realm.TreeID
	grantee realm.RealmID
}

type handoffLeg struct {
	leg  xrayconfig.Handoff
	used time.Time
}

// handoffDemand is the set of onward legs wanted, bounded by
// xrayconfig.MaxHandoffs, and the onward sessions in flight. Only a
// hand-off that passed the rules adds a leg, so a principal that may not
// hand off cannot grow it.
type handoffDemand struct {
	mu         sync.Mutex
	legs       map[string]handoffLeg
	generation uint64
	hook       func()
	active     map[handoffGrantee]int
	total      int
}

// want records demand for leg at now. changed reports a new leg, which
// moves the generation; ok is false when the set is full of legs used
// within handoffDemandHold.
func (d *handoffDemand) want(leg xrayconfig.Handoff, now time.Time) (changed, ok bool) {
	key := leg.Key()
	d.mu.Lock()
	defer d.mu.Unlock()
	if current, known := d.legs[key]; known {
		current.used = now
		d.legs[key] = current
		return false, true
	}
	if d.legs == nil {
		d.legs = map[string]handoffLeg{}
	}
	if len(d.legs) >= xrayconfig.MaxHandoffs {
		oldest := ""
		for candidate, entry := range d.legs {
			if oldest == "" || entry.used.Before(d.legs[oldest].used) {
				oldest = candidate
			}
		}
		if now.Sub(d.legs[oldest].used) < handoffDemandHold {
			return false, false
		}
		delete(d.legs, oldest)
	}
	d.legs[key] = handoffLeg{leg: xrayconfig.Handoff{Tree: leg.Tree, Exit: slices.Clone(leg.Exit)}, used: now}
	d.generation++
	return true, true
}

// snapshot returns the legs wanted, in key order, and their generation.
func (d *handoffDemand) snapshot() ([]xrayconfig.Handoff, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := make([]string, 0, len(d.legs))
	for key := range d.legs {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	legs := make([]xrayconfig.Handoff, 0, len(keys))
	for _, key := range keys {
		entry := d.legs[key].leg
		legs = append(legs, xrayconfig.Handoff{Tree: entry.Tree, Exit: slices.Clone(entry.Exit)})
	}
	return legs, d.generation
}

func (d *handoffDemand) changedHook() func() {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hook
}

// acquire takes a session slot for grantee.
func (d *handoffDemand) acquire(grantee handoffGrantee) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.total >= maxHandoffSessions || d.active[grantee] >= maxHandoffSessionsPerGrantee {
		return false
	}
	if d.active == nil {
		d.active = map[handoffGrantee]int{}
	}
	d.active[grantee]++
	d.total++
	return true
}

func (d *handoffDemand) release(grantee handoffGrantee) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.total--
	if d.active[grantee]--; d.active[grantee] <= 0 {
		delete(d.active, grantee)
	}
}

// SetHandoffHook installs what is called, without blocking, when a
// hand-off wants an onward leg that is not compiled yet: the daemon's
// reconcile wake-up. HandoffGeneration then moves.
func (p *Plane) SetHandoffHook(hook func()) {
	if p == nil {
		return
	}
	p.handoffs.mu.Lock()
	p.handoffs.hook = hook
	p.handoffs.mu.Unlock()
}

// HandoffGeneration numbers the set of onward legs wanted; a compile is
// due while the applied one is older (ApplyRealms compiles them in).
func (p *Plane) HandoffGeneration() uint64 {
	if p == nil {
		return 0
	}
	p.handoffs.mu.Lock()
	defer p.handoffs.mu.Unlock()
	return p.handoffs.generation
}

// publishHandoffLifetimesLocked gives every compiled leg its lifetime: a
// leg whose authority did not change keeps its sessions. The caller holds
// applyMu.
func (p *Plane) publishHandoffLifetimesLocked(previous, next *routeTable) {
	var old map[string]*intentRouteLifetime
	if previous != nil {
		old = previous.handoffLifetimes
	}
	next.handoffLifetimes = p.publishBindingLifetimesLocked(old, next.handoffs)
}

// routeSignal wakes waiters whenever a route table is published.
type routeSignal struct {
	mu sync.Mutex
	ch chan struct{}
}

// wait returns a channel closed at the next publication. Take it before
// reading the table, so a publication in between is not missed.
func (s *routeSignal) wait() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch == nil {
		s.ch = make(chan struct{})
	}
	return s.ch
}

func (s *routeSignal) broadcast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch != nil {
		close(s.ch)
		s.ch = nil
	}
}

// handoffFlow is an onward session ready to be dialled: the carrier of the
// leg's lanes, pinned to the published generation, within the leg's
// lifetime.
type handoffFlow struct {
	ctx     context.Context
	cancel  context.CancelFunc
	tag     string
	target  rendradapter.Destination
	carrier *rendradapter.CarrierBinding
}

// prepareHandoff checks request against the hand-off rules and returns its
// onward flow on network, waiting for the leg to be compiled within ctx,
// the session's handshake. The rules are checked again on every look at a
// newly published table: a principal that lost its right while waiting is
// refused.
func (p *Plane) prepareHandoff(ctx context.Context, request rendradapter.EgressRequest, network string) (*handoffFlow, error) {
	claim := request.Claim.Origin
	principal := claim.Principal
	leg := xrayconfig.Handoff{Tree: principal.Tree, Exit: slices.Clone(request.Destination.Exit)}
	key := leg.Key()
	asked := false
	for {
		published := p.routeSignal.wait()
		p.applyMu.RLock()
		routes := p.routes.Load()
		tag := claim.InboundTag
		view, known := routes.handoffViews[principal.Tree]
		if !routes.carrierClaimAllowed(claim) || !known || route.CheckHandoff(view.tree, view.self, principal, request.Destination.Exit) != nil {
			p.applyMu.RUnlock()
			p.egressDenials.Add(1)
			p.principalCounts.refusal(tag, principal)
			return nil, errHandoffRefused
		}
		changed := false
		if !asked {
			var ok bool
			if changed, ok = p.handoffs.want(leg, time.Now()); !ok {
				p.applyMu.RUnlock()
				p.principalCounts.refusal(tag, principal)
				return nil, errHandoffCapacity
			}
			asked = true
		}
		binding, compiled := routes.handoffs[key]
		switch {
		case compiled && binding.State == xrayconfig.RouteStateReady:
			flow, err := p.handoffFlowLocked(routes, key, binding, network, request.Destination, handoffGrantee{tree: principal.Tree, grantee: principal.Grantee})
			p.applyMu.RUnlock()
			if err == nil {
				p.principalCounts.handoff(tag, principal)
			}
			return flow, err
		case compiled && binding.State != xrayconfig.RouteStateWaitingForTransit:
			p.applyMu.RUnlock()
			return nil, errHandoffUnavailable
		}
		p.applyMu.RUnlock()
		if changed {
			if hook := p.handoffs.changedHook(); hook != nil {
				hook()
			}
		}
		select {
		case <-published:
		case <-ctx.Done():
			return nil, errors.Join(errHandoffUnavailable, ctx.Err())
		}
	}
}

// handoffFlowLocked pins the leg's outbound and builds its carrier under
// applyMu, which the caller holds, as a user route's flow does.
func (p *Plane) handoffFlowLocked(routes *routeTable, key string, binding xrayconfig.DirectRouteBinding, network string, destination rendradapter.Destination, grantee handoffGrantee) (*handoffFlow, error) {
	life := routes.handoffLifetimes[key]
	if life == nil || life.ctx.Err() != nil || !slices.Contains(binding.Networks, network) || p.xray == nil {
		return nil, errHandoffUnavailable
	}
	if !p.handoffs.acquire(grantee) {
		return nil, errHandoffCapacity
	}
	pin, err := p.xray.PinStream(binding.OutboundTag)
	if err != nil {
		p.handoffs.release(grantee)
		return nil, err
	}
	life.active.Add(1)
	life.count.Add(1)
	ctx, cancel := context.WithCancel(life.ctx)
	var once sync.Once
	var releaseErr error
	release := func() error {
		once.Do(func() {
			cancel()
			releaseErr = pin.Close()
			life.count.Add(-1)
			life.active.Done()
			p.handoffs.release(grantee)
		})
		return releaseErr
	}
	carrier, err := p.routeCarrierLocked(ctx, routes, binding, network, pin, release)
	if err != nil {
		return nil, err
	}
	target := rendradapter.Destination{Host: destination.Host, Port: destination.Port, Exit: slices.Clone(binding.Exit)}
	return &handoffFlow{ctx: ctx, cancel: cancel, tag: binding.OutboundTag, target: target, carrier: carrier}, nil
}

// dialHandoff carries a stream session on along its Exit (dialEgress).
// The onward session outlives the handshake that asked for it; it ends
// when the accepted session closes it, or with the leg's lifetime.
func (p *Plane) dialHandoff(ctx context.Context, request rendradapter.EgressRequest) (net.Conn, error) {
	// The rules come first: a refusal does not depend on the runtime.
	flow, err := p.prepareHandoff(ctx, request, "tcp")
	if err != nil {
		return nil, err
	}
	runtime, ok := p.currentRendr().(pinnedStreamRuntime)
	if !ok {
		releaseCarrierTree(flow.carrier)
		return nil, errHandoffUnavailable
	}
	// The handshake bounds the dial, not the session.
	stop := context.AfterFunc(ctx, flow.cancel)
	conn, err := runtime.DialWithCarrier(flow.ctx, flow.tag, flow.target, flow.carrier)
	if err != nil {
		stop()
		flow.cancel()
		return nil, err
	}
	if !stop() || !p.egressClaimAuthorized(request.Claim.Origin) {
		_ = conn.Close()
		return nil, errors.Join(errHandoffUnavailable, ctx.Err())
	}
	return watchIntentConn(flow.ctx, conn)
}

// dialPacketHandoff is dialHandoff for packet sessions. The endpoint takes
// the destination the next terminal resolved as its own, and re-checks the
// claim on every read and write like any packet egress.
func (p *Plane) dialPacketHandoff(ctx context.Context, request rendradapter.EgressRequest) (rendradapter.PacketEndpoint, error) {
	flow, err := p.prepareHandoff(ctx, request, "udp")
	if err != nil {
		return nil, err
	}
	runtime, ok := p.currentRendr().(packetRuntime)
	if !ok {
		releaseCarrierTree(flow.carrier)
		return nil, errHandoffUnavailable
	}
	stop := context.AfterFunc(ctx, flow.cancel)
	packet, err := runtime.DialPacketWithCarrier(flow.ctx, flow.tag, flow.target, flow.carrier)
	if err != nil {
		stop()
		flow.cancel()
		return nil, err
	}
	remote, fixed := packet.(interface{ RemoteAddr() net.Addr })
	if !stop() || !fixed || !p.egressClaimAuthorized(request.Claim.Origin) {
		_ = packet.Close()
		return nil, errors.Join(errHandoffUnavailable, ctx.Err())
	}
	watched, err := watchIntentPacket(flow.ctx, packet)
	if err != nil {
		return nil, err
	}
	claim := request.Claim.Origin
	return &authorizedPacketEndpoint{
		Conn:       &handoffPacketConn{PacketConn: watched, remote: remote.RemoteAddr()},
		authorized: func() bool { return p.egressClaimAuthorized(claim) },
	}, nil
}

// handoffPacketConn is an onward packet session as the connected endpoint
// the accepted packet session pumps into.
type handoffPacketConn struct {
	net.PacketConn
	remote net.Addr
}

func (c *handoffPacketConn) Read(payload []byte) (int, error) {
	n, _, err := c.ReadFrom(payload)
	return n, err
}
func (c *handoffPacketConn) Write(payload []byte) (int, error) { return c.WriteTo(payload, nil) }
func (c *handoffPacketConn) RemoteAddr() net.Addr              { return c.remote }
