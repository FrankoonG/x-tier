package dataplane

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayegress"
	xnet "github.com/xtls/xray-core/common/net"
)

type pinnedStreamRuntime interface {
	DialWithCarrier(context.Context, string, rendradapter.Destination, *rendradapter.CarrierBinding) (net.Conn, error)
}
type packetRuntime interface {
	DialPacketWithCarrier(context.Context, string, rendradapter.Destination, *rendradapter.CarrierBinding) (net.PacketConn, error)
	SetPacketEgressDialer(rendradapter.PacketEgressDialer) error
}

func (*Plane) PacketLimit() int { return rendradapter.MaxPacketPayload }

// oversizeDropper is a packet session DialPacket returned that counts, on
// its flow, a user's datagram the bridge dropped for exceeding PacketLimit
// instead of writing it (13 §9.6). A wrapper passes the call on to the
// session it wraps.
type oversizeDropper interface{ DropOversizedPacket() bool }

func dropOversizedOn(session net.PacketConn) bool {
	dropper, ok := session.(oversizeDropper)
	return ok && dropper.DropOversizedPacket()
}

// DropOversizedPacket counts a user's datagram the bridge dropped for
// exceeding PacketLimit (rendr.packets_dropped_oversize_upload in daemon
// status): on session's flow and its runtime when session is a packet
// session to the datagram's destination, else on the current runtime.
func (p *Plane) DropOversizedPacket(session net.PacketConn) {
	if dropOversizedOn(session) || p == nil {
		return
	}
	if counter, ok := p.currentRendr().(interface{ DropOversizedPacket() }); ok {
		counter.DropOversizedPacket()
	}
}
func (p *Plane) DialPacket(ctx context.Context, request xraybridge.UserRequest) (net.PacketConn, error) {
	if p.isManagedRequest(request.InboundTag) {
		return p.dialManagedPacket(ctx, request)
	}
	if p.isNodeRequest(request.InboundTag) {
		return nil, errNodeRouteHasNoUserEgress
	}
	ctx, request, finishInbound, fromManaged, err := p.bindIntentInbound(ctx, request)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			finishInbound()
		}
	}()
	if request.Target.Network != xnet.Network_UDP || !request.Target.IsValid() {
		return nil, errors.New("dataplane: UDP destination required")
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	peerTag := ""
	if routes != nil {
		peerTag = routes.users[request.InboundTag]
	}
	runtime, ok := p.currentRendr().(packetRuntime)
	if peerTag == "" || !ok || p.xray == nil {
		p.applyMu.RUnlock()
		return nil, errors.New("dataplane: UDP mesh route is unavailable")
	}
	lease, err := p.xray.PinStream(peerTag)
	if err != nil {
		p.applyMu.RUnlock()
		return nil, err
	}
	_, explicit := routes.intents[request.InboundTag]
	if fromManaged && !explicit {
		_ = lease.Close()
		p.applyMu.RUnlock()
		return nil, net.ErrClosed
	}
	ctx, binding, err := p.pinIntentLocked(ctx, routes, request.InboundTag, "udp", lease)
	exit := slices.Clone(routes.intents[request.InboundTag].Exit)
	p.applyMu.RUnlock()
	if err != nil {
		return nil, err
	}
	attachInboundRelease(binding, finishInbound)
	transferred = true
	target := rendradapter.Destination{Host: request.Target.Address.String(), Port: uint16(request.Target.Port), Exit: exit}
	conn, err := runtime.DialPacketWithCarrier(ctx, peerTag, target, binding)
	if err != nil || !explicit {
		return conn, err
	}
	return watchIntentPacket(ctx, conn)
}

// ErrEgressAuthorizationInvalid: the flow's origin claim is no longer the
// current principal of its account, or may not forward.
var ErrEgressAuthorizationInvalid = errors.New("dataplane: egress authorization is invalid")

// dialPacketEgress is dialEgress for packet flows. The endpoint re-checks
// the claim on every read and write.
func (p *Plane) dialPacketEgress(ctx context.Context, request rendradapter.EgressRequest) (rendradapter.PacketEndpoint, error) {
	if request.Validate() != nil {
		return nil, ErrEgressAuthorizationInvalid
	}
	if request.Destination.Handoff() {
		return p.dialPacketHandoff(ctx, request)
	}
	policy, allowed := p.forwardPolicy(request.Claim.Origin)
	if !allowed {
		p.egressDenials.Add(1)
		return nil, errors.New("dataplane: UDP egress is not authorized")
	}
	if p.fencedHost(request.Claim.Origin, request.Destination.Host) {
		p.egressDenials.Add(1)
		return nil, errEgressOtherTree
	}
	candidates, err := egresspolicy.Resolve(ctx, p.egressLookup, policy, request.Destination.Host, request.Destination.Port)
	if err != nil {
		p.egressDenials.Add(1)
		return nil, err
	}
	if p.fencedCandidates(request.Claim.Origin, candidates) {
		p.egressDenials.Add(1)
		return nil, errEgressOtherTree
	}
	for _, candidate := range candidates {
		authorized := func() bool { return p.egressTargetAuthorized(request.Claim.Origin, candidate) }
		if !authorized() {
			return nil, ErrEgressAuthorizationInvalid
		}
		connection, err := xrayegress.DialPacket(ctx, netip.AddrPortFrom(candidate, request.Destination.Port))
		if err != nil {
			continue
		}
		if !authorized() {
			_ = connection.Close()
			return nil, ErrEgressAuthorizationInvalid
		}
		return &authorizedPacketEndpoint{Conn: connection, authorized: authorized}, nil
	}
	return nil, errors.New("dataplane: no authorized UDP destination is available")
}

type authorizedPacketEndpoint struct {
	net.Conn
	authorized func() bool
}

func (c *authorizedPacketEndpoint) Read(payload []byte) (int, error) {
	if !c.authorized() {
		return 0, ErrEgressAuthorizationInvalid
	}
	n, err := c.Conn.Read(payload)
	if !c.authorized() {
		return 0, ErrEgressAuthorizationInvalid
	}
	return n, err
}
func (c *authorizedPacketEndpoint) Write(payload []byte) (int, error) {
	if !c.authorized() {
		return 0, ErrEgressAuthorizationInvalid
	}
	return c.Conn.Write(payload)
}
