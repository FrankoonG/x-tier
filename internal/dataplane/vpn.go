package dataplane

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/userruntime"
	"github.com/FrankoonG/x-tier/internal/vpn"
	"github.com/FrankoonG/x-tier/internal/vpnbridge"
)

func (p *Plane) UserManager() *userruntime.Manager { return p.userManager }

type vpnPolicyKey struct{}

// AttachVPN is an in-process capability boundary. The owning VPN backend calls
// it only with a device bound to an authenticated IKE/PPP session or native key.
// Public control commands never accept a Session as an identity assertion.
func (p *Plane) AttachVPN(ctx context.Context, session vpn.Session, device vpn.PacketDevice) (io.Closer, error) {
	if p == nil || ctx == nil || device == nil || session.UserID == "" || session.ServiceID == "" {
		return nil, vpn.ErrDenied
	}
	return vpnbridge.New(ctx, session, device, vpnbridge.Options{DialStream: p.dialVPNStream, DialPacket: p.dialVPNPacket, MaxFlows: 1024})
}

func (p *Plane) prepareVPNFlow(ctx context.Context, session vpn.Session, target netip.AddrPort, network string) (flow preparedUserFlow, retErr error) {
	if ctx == nil || ctx.Err() != nil || !target.IsValid() || target.Port() == 0 {
		return flow, vpn.ErrDenied
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	users := p.userManager
	var user configstore.User
	if routes != nil {
		user = routes.userPolicies[session.UserID]
	}
	p.applyMu.RUnlock()
	if routes == nil || users == nil || user.ID != session.UserID {
		return flow, vpn.ErrDenied
	}
	if pinned, ok := ctx.Value(vpnPolicyKey{}).([32]byte); ok && routes.sourceDigest != pinned {
		return flow, vpn.ErrDenied
	}
	lease, err := users.Acquire(ctx, session.UserID, userruntime.SessionInfo{InboundID: session.ServiceID, Network: network, Source: session.Address.String(), Target: target.String()})
	if err != nil {
		return flow, err
	}
	flow.ctx = lease.Context()
	flow.user = lease
	defer func() {
		if retErr != nil {
			finishUserFlow(flow)
		}
	}()
	var routeID string
	for attempt := 0; ; attempt++ {
		routeID, err = decideVPNRoute(flow.ctx, routes, session, user, network, target)
		if err != nil {
			return flow, err
		}
		if p.flowDecided != nil {
			p.flowDecided()
		}
		p.applyMu.RLock()
		if flow.ctx.Err() != nil {
			p.applyMu.RUnlock()
			return flow, vpn.ErrDenied
		}
		current := p.routes.Load()
		if current == routes {
			break
		}
		// A route publication landed while the flow was being matched.
		// Decide again on the new table rather than drop a flow the reload
		// did not concern, as long as the user and the pinned policy are
		// the ones the flow was admitted with (prepareUserFlow).
		if current == nil {
			p.applyMu.RUnlock()
			return flow, vpn.ErrDenied
		}
		next := current.userPolicies[session.UserID]
		pinned, isPinned := ctx.Value(vpnPolicyKey{}).([32]byte)
		p.applyMu.RUnlock()
		if attempt >= maxFlowRedecisions || next.ID != session.UserID || (isPinned && current.sourceDigest != pinned) {
			return flow, vpn.ErrDenied
		}
		routes, user = current, next
	}
	defer p.applyMu.RUnlock()
	if routeID == "" {
		flow.addresses = []netip.Addr{target.Addr()}
		flow.port = target.Port()
		return flow, nil
	}
	binding, ok := routes.choices[routeID]
	life := routes.choiceLifetimes[routeID]
	if !ok || life == nil || life.ctx.Err() != nil || p.xray == nil {
		return flow, vpn.ErrDenied
	}
	allowed := false
	for _, n := range binding.Networks {
		allowed = allowed || n == network
	}
	if !allowed {
		return flow, vpn.ErrDenied
	}
	pin, err := p.xray.PinStream(binding.OutboundTag)
	if err != nil {
		return flow, err
	}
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
	flow.carrier, err = p.routeCarrierLocked(flow.ctx, routes, binding, network, pin, release)
	flow.peer, flow.exit = binding.OutboundTag, binding.Exit
	if err != nil {
		return flow, err
	}
	return flow, nil
}

// decideVPNRoute is the route of a VPN flow on routes: the user's route,
// then the routing rules ("" for direct). It runs without applyMu.
func decideVPNRoute(ctx context.Context, routes *routeTable, session vpn.Session, user configstore.User, network string, target netip.AddrPort) (string, error) {
	routeID := user.RouteIntentID
	if routes.policy == nil {
		return routeID, nil
	}
	decision, err := routes.policy.Match(ctx, routingpolicy.Request{InboundID: session.ServiceID, UserID: session.UserID, Network: network, Host: target.Addr().String(), Port: target.Port()})
	if err != nil {
		return "", err
	}
	if !decision.Matched {
		return routeID, nil
	}
	switch decision.Action {
	case "block":
		return "", errors.New("VPN flow blocked by routing rule")
	case "direct":
		return "", nil
	case "route":
		return decision.RouteIntentID, nil
	default:
		return "", vpn.ErrDenied
	}
}
func (p *Plane) dialVPNStream(ctx context.Context, session vpn.Session, target netip.AddrPort) (net.Conn, error) {
	flow, err := p.prepareVPNFlow(ctx, session, target, "tcp")
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	if flow.peer != "" {
		runtime, ok := p.currentRendr().(pinnedStreamRuntime)
		if !ok {
			releaseCarrierTree(flow.carrier)
			finishUserFlow(flow)
			return nil, vpn.ErrDenied
		}
		raw, err = runtime.DialWithCarrier(flow.ctx, flow.peer, flow.destination(target.Addr().String(), target.Port()), flow.carrier)
	} else {
		raw, err = (&net.Dialer{}).DialContext(flow.ctx, "tcp", target.String())
	}
	if err != nil {
		finishUserFlow(flow)
		return nil, err
	}
	return ownedUserConn(flow, flow.user.WrapConn(raw)), nil
}
func (p *Plane) dialVPNPacket(ctx context.Context, session vpn.Session, target netip.AddrPort) (net.PacketConn, error) {
	flow, err := p.prepareVPNFlow(ctx, session, target, "udp")
	if err != nil {
		return nil, err
	}
	var raw net.PacketConn
	if flow.peer != "" {
		runtime, ok := p.currentRendr().(packetRuntime)
		if !ok {
			releaseCarrierTree(flow.carrier)
			finishUserFlow(flow)
			return nil, vpn.ErrDenied
		}
		raw, err = runtime.DialPacketWithCarrier(flow.ctx, flow.peer, flow.destination(target.Addr().String(), target.Port()), flow.carrier)
	} else {
		var socket net.Conn
		socket, err = (&net.Dialer{}).DialContext(flow.ctx, "udp", target.String())
		if err == nil {
			raw = &fixedUserPacket{Conn: socket}
		}
	}
	if err != nil {
		finishUserFlow(flow)
		return nil, err
	}
	c := &userFlowPacket{PacketConn: flow.user.WrapPacket(raw), finish: func() { finishUserFlow(flow) }}
	ready := make(chan struct{})
	c.stop = context.AfterFunc(flow.ctx, func() { <-ready; _ = c.Close() })
	close(ready)
	return c, nil
}
