package dataplane

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sort"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/directsession"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/common/session"
)

func (p *Plane) lockSecureLifecycle(ctx context.Context) error {
	if ctx == nil {
		return directsession.ErrUnavailable
	}
	p.secureOnce.Do(func() { p.secureGate = make(chan struct{}, 1); p.secureGate <- struct{}{} })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.secureGate:
		return nil
	}
}
func (p *Plane) unlockSecureLifecycle() { p.secureGate <- struct{}{} }
func (p *Plane) pauseSecureGeneration(ctx context.Context) error {
	if generation := p.secureGeneration.Load(); generation != nil {
		if err := generation.Close(ctx); err != nil {
			return errors.Join(directsession.ErrIncomplete, err)
		}
		p.secureGeneration.CompareAndSwap(generation, nil)
	}
	return nil
}
func (p *Plane) prepareSecureGeneration(ctx context.Context, compiled *xrayconfig.Compiled) (*directsession.Generation, error) {
	if compiled == nil || compiled.NodeSecurity == nil {
		return nil, nil
	}
	store, _ := p.certificates.(*statestore.Store)
	return directsession.Prepare(ctx, p.ctx, store, compiled.NodeSecurity, func(ctx context.Context, tag string) (net.Conn, func(), error) {
		p.applyMu.RLock()
		current := p.routes.Load()
		if current == nil || current.nodeSecurity == nil || current.nodeSecurity.SourceDigest != compiled.NodeSecurity.SourceDigest {
			p.applyMu.RUnlock()
			return nil, func() {}, directsession.ErrUnavailable
		}
		pin, err := p.xray.PinStream(tag)
		p.applyMu.RUnlock()
		if err != nil {
			return nil, func() {}, err
		}
		raw, err := pin.Dial(ctx, "127.0.0.1:1")
		if err != nil {
			_ = pin.Close()
			return nil, func() {}, err
		}
		return raw, func() { _ = pin.Close() }, nil
	})
}

// PauseBookSecurity holds the same lifecycle gate used by configuration Apply.
// No publication mutex is held while TLS and carrier jobs cancel and join.
func (p *Plane) PauseBookSecurity(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if err := p.lockSecureLifecycle(ctx); err != nil {
		return err
	}
	if err := p.pauseSecureGeneration(ctx); err != nil {
		p.unlockSecureLifecycle()
		return err
	}
	p.secureBookHeld.Store(true)
	return nil
}
func (p *Plane) ResumeBookSecurity(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if !p.secureBookHeld.CompareAndSwap(true, false) {
		return errors.New("dataplane: book security resume has no mutation lease")
	}
	defer p.unlockSecureLifecycle()
	if ctx == nil || p.ctx == nil {
		return directsession.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.beginOperation() {
		return net.ErrClosed
	}
	defer p.operationWG.Done()
	store, _ := p.certificates.(*statestore.Store)
	if store == nil {
		p.reconcileMu.Lock()
		defer p.reconcileMu.Unlock()
		if p.current == nil {
			return nil
		}
		generation, err := p.prepareSecureGeneration(ctx, p.current)
		if err != nil {
			return err
		}
		p.secureGeneration.Store(generation)
		return nil
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		return err
	}
	return p.applyOwnedSecurity(ctx, cfg, true)
}

func (p *Plane) NodeSecurityStatus() (int64, []directsession.BindingStatus) {
	if p == nil {
		return -1, nil
	}
	var plan *xrayconfig.NodeSecurityPlan
	if routes := p.routes.Load(); routes != nil {
		plan = routes.nodeSecurity
	}
	p.stateMu.RLock()
	revision := p.status.AppliedRevision
	p.stateMu.RUnlock()
	if plan == nil {
		return revision, []directsession.BindingStatus{}
	}
	if g := p.secureGeneration.Load(); g != nil && g.Matches(plan) && plan.Revision == revision {
		return revision, g.Status()
	}
	result := []directsession.BindingStatus{}
	for _, spec := range plan.Peers {
		state := "unavailable"
		reason := "generation_paused"
		if plan.Revision != revision {
			reason = "configuration_transition"
		}
		if !spec.Binding.Enabled {
			state, reason = "disabled", "disabled"
		}
		result = append(result, directsession.BindingStatus{ID: spec.ID, State: state, Reason: reason, DialState: state, AcceptState: state})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return revision, result
}

func denySecureCarrier(raw *rendradapter.CarrierBinding) *rendradapter.CarrierBinding {
	copy := *raw
	copy.ExpectedRuntime = [16]byte{}
	copy.Dial = func(context.Context) (net.Conn, error) { return nil, directsession.ErrUnavailable }
	return &copy
}

// Called under applyMu after a real Xray outbound generation has been pinned.
// Presence/book readiness may deny a required binding but never removes it.
func (p *Plane) wrapSecureCarrierLocked(ctx context.Context, routes *routeTable, peerTag, network string, raw *rendradapter.CarrierBinding) *rendradapter.CarrierBinding {
	if raw == nil || routes == nil || routes.nodeSecurity == nil {
		return raw
	}
	if _, required := routes.nodeSecurity.Outbounds[peerTag]; !required {
		return raw
	}
	generation := p.secureGeneration.Load()
	if generation == nil || !generation.Matches(routes.nodeSecurity) {
		return denySecureCarrier(raw)
	}
	return generation.Wrap(ctx, peerTag, network, raw)
}

func securePolicyChanged(previous, next *routeTable) bool {
	var a, b *xrayconfig.NodeSecurityPlan
	if previous != nil {
		a = previous.nodeSecurity
	}
	if next != nil {
		b = next.nodeSecurity
	}
	if a == nil && b == nil {
		return false
	}
	if a == nil {
		return len(b.Peers) != 0
	}
	if b == nil {
		return len(a.Peers) != 0
	}
	return a.LocalNodeID != b.LocalNodeID || a.AuthDigest != b.AuthDigest || !reflect.DeepEqual(a.Peers, b.Peers)
}

type reservedTerminalRuntime interface {
	ReserveTerminal(*nodesession.Conn) (*rendradapter.TerminalIngress, error)
}

// bindSecureIngressLocked accepts only Xray's non-reused concrete listener
// identity; a logical tag or a copied bearer claim is not an ingress receipt.
func (p *Plane) bindSecureIngressLocked(ctx context.Context, routes *routeTable, logicalTag, account, peer string, runtime rendrRuntime) (context.Context, func(), func(net.Conn) error, bool, error) {
	if routes == nil || routes.nodeSecurity == nil {
		return ctx, func() {}, nil, false, nil
	}
	spec, required := routes.nodeSecurity.Peers[peer]
	if !required {
		return ctx, func() {}, nil, false, nil
	}
	deny := func() (context.Context, func(), func(net.Conn) error, bool, error) {
		return ctx, func() {}, nil, true, directsession.ErrUnavailable
	}
	generation := p.secureGeneration.Load()
	if generation == nil || !generation.Matches(routes.nodeSecurity) || !spec.Binding.Enabled || !spec.CanAccept || logicalTag != spec.LocalInboundTag || p.xray == nil {
		return deny()
	}
	reserve, ok := runtime.(reservedTerminalRuntime)
	if !ok {
		return deny()
	}
	metadata := session.InboundFromContext(ctx)
	if metadata == nil || metadata.User == nil || metadata.User.Email != account {
		return deny()
	}
	bound, finish, err := p.xray.BindNativeInbound(ctx)
	if err != nil {
		return deny()
	}
	if !p.xray.ValidInboundContext(bound, logicalTag) {
		finish()
		return deny()
	}
	valid := func() bool {
		return p.routes.Load() == routes && p.xray.ValidInboundContext(bound, logicalTag) && p.secureGeneration.Load() == generation
	}
	packetAllowed := runtime.Status().PacketSupported
	accept := func(conn net.Conn) error {
		return generation.Accept(bound, directsession.ServerIngress{PeerNodeID: peer, InboundID: spec.Binding.LocalInboundID, Account: account, Valid: valid, PacketAllowed: packetAllowed}, conn, reserve.ReserveTerminal)
	}
	return bound, finish, accept, true, nil
}

// Terminal ingress uses stable resource IDs. Egress resolves that verified ID
// through the still-applied security binding to the actual Xray logical tag.
func secureEgressTag(routes *routeTable, claim rendradapter.OriginClaim) (string, bool) {
	if claim.Assurance != rendradapter.OriginAssuranceNodeSession {
		if routes != nil && routes.nodeSecurity != nil {
			if _, required := routes.nodeSecurity.Peers[claim.ClaimedPeerNodeID]; required {
				return "", false
			}
		}
		return claim.InboundTag, true
	}
	if routes == nil || routes.nodeSecurity == nil {
		return "", false
	}
	spec, ok := routes.nodeSecurity.Peers[claim.CarrierPeerNodeID()]
	if !ok || spec.Binding.BookID != claim.BookID() || !spec.Binding.Enabled || !spec.CanAccept || spec.Binding.LocalInboundID != claim.InboundTag || spec.ServerPrincipal != claim.PrincipalHandle {
		return "", false
	}
	return spec.LocalInboundTag, true
}

func (p *Plane) wrapCircuitCarrierLocked(ctx context.Context, routes *routeTable, lane xrayconfig.RouteLane, network string, raw *rendradapter.CarrierBinding) *rendradapter.CarrierBinding {
	g := p.secureGeneration.Load()
	if g == nil || routes == nil || routes.nodeSecurity == nil || !g.Matches(routes.nodeSecurity) {
		return denySecureCarrier(raw)
	}
	return g.WrapPath(ctx, lane.OutboundTag, network, lane.Path, raw)
}
