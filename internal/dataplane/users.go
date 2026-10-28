package dataplane

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/userruntime"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/common/session"
)

type managedUserInbound struct {
	ID                        string
	Required                  bool
	Principals                map[string]string
	DefaultRoute, DefaultPeer string
	UserPolicies              map[string]configstore.User
}

func (p *Plane) isManagedRequest(tag string) bool {
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	if p.xray != nil {
		if logical, ok := p.xray.ResolveInboundInstanceTag(tag); ok {
			tag = logical
		}
	}
	routes := p.routes.Load()
	if routes == nil {
		return false
	}
	_, ok := routes.managed[tag]
	return ok
}
func (p *Plane) publishChoiceLifetimesLocked(previous, next *routeTable) {
	var old map[string]*intentRouteLifetime
	if previous != nil {
		old = previous.choiceLifetimes
	}
	next.choiceLifetimes = p.publishBindingLifetimesLocked(old, next.choices)
}

// publishBindingLifetimesLocked returns the lifetimes of bindings, keyed as
// they are: a binding whose authority did not change keeps the lifetime it
// had in previous, every other one gets a new lifetime, and a lifetime of
// previous that is not kept ends with its sessions joined as retirements.
// The caller holds applyMu.
func (p *Plane) publishBindingLifetimesLocked(previous map[string]*intentRouteLifetime, bindings map[string]xrayconfig.DirectRouteBinding) map[string]*intentRouteLifetime {
	next := map[string]*intentRouteLifetime{}
	for id, binding := range bindings {
		old := previous[id]
		if old != nil && old.ctx.Err() == nil && sameIntentAuthority(old.binding, binding) {
			next[id] = old
			continue
		}
		parent := p.ctx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		next[id] = &intentRouteLifetime{binding: binding, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	}
	for id, old := range previous {
		if next[id] == old {
			continue
		}
		old.cancel()
		p.intentRetirements = append(p.intentRetirements, old)
		go func() { old.active.Wait(); close(old.done) }()
	}
	return next
}

type preparedUserFlow struct {
	ctx     context.Context
	finish  func()
	user    *userruntime.Lease
	peer    string
	carrier *rendradapter.CarrierBinding
	// exit is the hand-off sequence of the selected route (13 §8.2),
	// named in the OPEN of the flow's session.
	exit      []identity.NodeID
	addresses []netip.Addr
	port      uint16
}

// destination is what a flow's session asks its terminal for: host and
// port, and the route's hand-off sequence when it has one.
func (flow preparedUserFlow) destination(host string, port uint16) rendradapter.Destination {
	return rendradapter.Destination{Host: host, Port: port, Exit: slices.Clone(flow.exit)}
}

func (p *Plane) prepareUserFlow(parent context.Context, request xraybridge.UserRequest, network string) (flow preparedUserFlow, resultErr error) {
	if parent == nil || parent.Err() != nil || !request.Target.IsValid() || request.Target.Port == 0 {
		return flow, userruntime.ErrDenied
	}
	p.applyMu.RLock()
	locked := true
	defer func() {
		if locked {
			p.applyMu.RUnlock()
		}
	}()
	if p.xray == nil || p.userManager == nil {
		return flow, userruntime.ErrDenied
	}
	bound, finish, err := p.xray.BindNativeInbound(parent)
	if err != nil {
		return flow, err
	}
	flow.ctx, flow.finish = bound, finish
	defer func() {
		if resultErr != nil {
			if flow.user != nil {
				_ = flow.user.Close()
			}
			finish()
		}
	}()
	metadata := session.InboundFromContext(bound)
	if metadata == nil || metadata.Tag == "" || !p.xray.ValidInboundContext(bound, metadata.Tag) {
		return flow, userruntime.ErrDenied
	}
	routes := p.routes.Load()
	if routes == nil {
		return flow, userruntime.ErrDenied
	}
	inbound, ok := routes.managed[metadata.Tag]
	if !ok {
		return flow, userruntime.ErrDenied
	}
	userID := ""
	if inbound.Required {
		if metadata.User == nil || metadata.User.Email != request.Username {
			return flow, userruntime.ErrDenied
		}
		userID = inbound.Principals[metadata.User.Email]
		if userID == "" {
			return flow, userruntime.ErrDenied
		}
		source := ""
		if metadata.Source.IsValid() {
			source = metadata.Source.NetAddr()
		}
		flow.user, err = p.userManager.Acquire(bound, userID, userruntime.SessionInfo{InboundID: inbound.ID, Network: network, Source: source, Target: request.Target.NetAddr()})
		if err != nil {
			return flow, err
		}
		flow.ctx = flow.user.Context()
	}
	// DNS and matcher admission must not hold the publication lock. Revalidate
	// the concrete listener and the table before publishing an outbound pin.
	p.applyMu.RUnlock()
	locked = false
	var routeID string
	for attempt := 0; ; attempt++ {
		var decided string
		routeID, decided, err = decideUserRoute(flow.ctx, routes, inbound, userID, network, request)
		if err != nil {
			return flow, err
		}
		if p.flowDecided != nil {
			p.flowDecided()
		}
		p.applyMu.RLock()
		locked = true
		if !p.xray.ValidInboundContext(bound, metadata.Tag) || flow.ctx.Err() != nil {
			return flow, userruntime.ErrDenied
		}
		current := p.routes.Load()
		if current == routes {
			flow.peer = decided
			break
		}
		// A publication landed while the flow was being matched: it waited
		// for this flow's read lock and took the table over in between. A
		// reload that did not concern this listener or this user (a new
		// transit realisation, another route) must not drop the flow, so
		// decide again on the new table, with its rules. The listener and
		// the user must still be the ones the flow was admitted with.
		if current == nil {
			return flow, userruntime.ErrDenied
		}
		next, ok := current.managed[metadata.Tag]
		if !ok || attempt >= maxFlowRedecisions || next.Required != inbound.Required ||
			(inbound.Required && next.Principals[metadata.User.Email] != userID) {
			return flow, userruntime.ErrDenied
		}
		routes, inbound = current, next
		p.applyMu.RUnlock()
		locked = false
	}
	if routeID != "" {
		binding, ok := routes.choices[routeID]
		life := routes.choiceLifetimes[routeID]
		if !ok || life == nil || life.ctx.Err() != nil || !slices.Contains(binding.Networks, network) {
			return flow, errors.New("dataplane: selected route unavailable for this network")
		}
		pin, err := p.xray.PinStream(binding.OutboundTag)
		if err != nil {
			return flow, err
		}
		flow.peer, flow.exit = binding.OutboundTag, binding.Exit
		life.active.Add(1)
		life.count.Add(1)
		owned, cancel := context.WithCancel(flow.ctx)
		stop := context.AfterFunc(life.ctx, cancel)
		flow.ctx = owned
		var once sync.Once
		release := func() error {
			var err error
			once.Do(func() { stop(); cancel(); err = pin.Close(); life.count.Add(-1); life.active.Done() })
			return err
		}
		flow.carrier, err = p.routeCarrierLocked(owned, routes, binding, network, pin, release)
		if err != nil {
			return flow, err
		}
	} else if flow.peer != "" {
		pin, err := p.xray.PinStream(flow.peer)
		if err != nil {
			return flow, err
		}
		flow.carrier = &rendradapter.CarrierBinding{Dial: func(ctx context.Context) (net.Conn, error) { return pin.Dial(ctx, rendradapter.CarrierTarget) }, Release: pin.Close}
	} else {
		flow.port = uint16(request.Target.Port)
		for attempt := 0; ; attempt++ {
			if locked {
				p.applyMu.RUnlock()
				locked = false
			}
			flow.addresses, err = resolveDirect(flow.ctx, routes, request.Target.Address.String())
			if err != nil || len(flow.addresses) == 0 {
				return flow, errors.New("dataplane: direct destination resolution failed")
			}
			p.applyMu.RLock()
			locked = true
			if !p.xray.ValidInboundContext(bound, metadata.Tag) || flow.ctx.Err() != nil {
				return flow, userruntime.ErrDenied
			}
			current := p.routes.Load()
			if current == routes {
				break
			}
			// As above: a publication during the lookup. The flow stays
			// direct only if the new table still sends it direct.
			if current == nil {
				return flow, userruntime.ErrDenied
			}
			next, ok := current.managed[metadata.Tag]
			if !ok || attempt >= maxFlowRedecisions || next.Required != inbound.Required ||
				(inbound.Required && next.Principals[metadata.User.Email] != userID) {
				return flow, userruntime.ErrDenied
			}
			p.applyMu.RUnlock()
			locked = false
			routeID, peer, err := decideUserRoute(flow.ctx, current, next, userID, network, request)
			if err != nil {
				return flow, err
			}
			if routeID != "" || peer != "" {
				return flow, userruntime.ErrDenied
			}
			routes, inbound = current, next
		}
	}
	return flow, nil
}

// resolveDirect resolves the destination of a direct flow, with the rules'
// resolver when routes have rules.
func resolveDirect(ctx context.Context, routes *routeTable, host string) ([]netip.Addr, error) {
	if routes.policy != nil {
		return routes.policy.Resolve(ctx, host)
	}
	resolved, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	var addresses []netip.Addr
	for _, ip := range resolved {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addresses = append(addresses, addr.Unmap())
		}
	}
	return addresses, err
}

// maxFlowRedecisions bounds how often a flow decides its route again because
// a route publication replaced the table it was deciding on.
const maxFlowRedecisions = 3

// decideUserRoute is the route of a managed user's flow on routes: the
// inbound's default, the user's own route, then the routing rules. It
// returns the route intent ("" for none) and the default peer ("" when the
// flow goes direct). It runs without applyMu: rules may resolve names.
func decideUserRoute(ctx context.Context, routes *routeTable, inbound managedUserInbound, userID, network string, request xraybridge.UserRequest) (string, string, error) {
	routeID, peer := inbound.DefaultRoute, inbound.DefaultPeer
	if userID != "" {
		if configured := inbound.UserPolicies[userID].RouteIntentID; configured != "" {
			routeID = configured
		}
	}
	if routes.policy == nil {
		return routeID, peer, nil
	}
	decision, err := routes.policy.Match(ctx, routingpolicy.Request{InboundID: inbound.ID, UserID: userID, Network: network, Host: request.Target.Address.String(), Port: uint16(request.Target.Port)})
	if err != nil {
		return "", "", err
	}
	if !decision.Matched {
		return routeID, peer, nil
	}
	switch decision.Action {
	case "block":
		return "", "", errors.New("dataplane: destination blocked by routing rule")
	case "direct":
		return "", "", nil
	case "route":
		return decision.RouteIntentID, peer, nil
	default:
		return "", "", errors.New("dataplane: routing action unavailable")
	}
}
func finishUserFlow(flow preparedUserFlow) {
	if flow.user != nil {
		_ = flow.user.Close()
	}
	if flow.finish != nil {
		flow.finish()
	}
}
func (p *Plane) dialManagedUser(ctx context.Context, request xraybridge.UserRequest) (net.Conn, error) {
	flow, err := p.prepareUserFlow(ctx, request, "tcp")
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	if flow.peer != "" {
		runtime, ok := p.currentRendr().(pinnedStreamRuntime)
		if !ok {
			_ = flow.carrier.Release()
			finishUserFlow(flow)
			return nil, errors.New("dataplane: selected runtime cannot pin carrier")
		}
		raw, err = runtime.DialWithCarrier(flow.ctx, flow.peer, flow.destination(request.Target.Address.String(), uint16(request.Target.Port)), flow.carrier)
	} else {
		for _, ip := range flow.addresses {
			raw, err = (&net.Dialer{}).DialContext(flow.ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(flow.port))))
			if err == nil {
				break
			}
		}
	}
	if err != nil {
		finishUserFlow(flow)
		return nil, err
	}
	if flow.user != nil {
		raw = flow.user.WrapConn(raw)
	}
	return ownedUserConn(flow, raw), nil
}

type userFlowConn struct {
	net.Conn
	finish func()
	stop   func() bool
	once   sync.Once
	err    error
}

func ownedUserConn(flow preparedUserFlow, raw net.Conn) net.Conn {
	c := &userFlowConn{Conn: raw, finish: func() { finishUserFlow(flow) }}
	ready := make(chan struct{})
	c.stop = context.AfterFunc(flow.ctx, func() { <-ready; _ = c.Close() })
	close(ready)
	return c
}
func (c *userFlowConn) Close() error {
	c.once.Do(func() { c.stop(); c.err = c.Conn.Close(); c.finish() })
	return c.err
}
func (c *userFlowConn) CloseRead() error {
	if half, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return half.CloseRead()
	}
	return errors.New("dataplane: managed read half-close unavailable")
}
func (c *userFlowConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("dataplane: managed write half-close unavailable")
}
func (p *Plane) dialManagedPacket(ctx context.Context, request xraybridge.UserRequest) (net.PacketConn, error) {
	flow, err := p.prepareUserFlow(ctx, request, "udp")
	if err != nil {
		return nil, err
	}
	var raw net.PacketConn
	if flow.peer != "" {
		runtime, ok := p.currentRendr().(packetRuntime)
		if !ok {
			_ = flow.carrier.Release()
			finishUserFlow(flow)
			return nil, errors.New("dataplane: selected runtime has no packet carrier")
		}
		raw, err = runtime.DialPacketWithCarrier(flow.ctx, flow.peer, flow.destination(request.Target.Address.String(), uint16(request.Target.Port)), flow.carrier)
	} else {
		for _, ip := range flow.addresses {
			var conn net.Conn
			conn, err = (&net.Dialer{}).DialContext(flow.ctx, "udp", netip.AddrPortFrom(ip, flow.port).String())
			if err == nil {
				raw = &fixedUserPacket{Conn: conn}
				break
			}
		}
	}
	if err != nil {
		finishUserFlow(flow)
		return nil, err
	}
	if flow.user != nil {
		raw = flow.user.WrapPacket(raw)
	}
	c := &userFlowPacket{PacketConn: raw, finish: func() { finishUserFlow(flow) }}
	ready := make(chan struct{})
	c.stop = context.AfterFunc(flow.ctx, func() { <-ready; _ = c.Close() })
	close(ready)
	return c, nil
}

type fixedUserPacket struct{ net.Conn }

func (c *fixedUserPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}
func (c *fixedUserPacket) WriteTo(p []byte, to net.Addr) (int, error) {
	if to != nil && to.String() != c.RemoteAddr().String() {
		return 0, errors.New("dataplane: UDP target is fixed")
	}
	return c.Write(p)
}

type userFlowPacket struct {
	net.PacketConn
	finish func()
	stop   func() bool
	once   sync.Once
	err    error
}

// DropOversizedPacket passes the bridge's drop on to the session (13 §9.6).
func (c *userFlowPacket) DropOversizedPacket() bool { return dropOversizedOn(c.PacketConn) }
func (c *userFlowPacket) Close() error {
	c.once.Do(func() { c.stop(); c.err = c.PacketConn.Close(); c.finish() })
	return c.err
}
func (p *Plane) UserUsage(id string) []userruntime.UsageView {
	if p == nil || p.userManager == nil {
		return nil
	}
	return p.userManager.Snapshot(id)
}
func (p *Plane) UserSessions(id string) []userruntime.SessionView {
	if p == nil || p.userManager == nil {
		return nil
	}
	return p.userManager.Sessions(id)
}
func (p *Plane) KickUserSessions(ctx context.Context, id, session string) error {
	if p == nil || p.userManager == nil {
		return userruntime.ErrClosed
	}
	return p.userManager.Kick(ctx, id, session)
}
