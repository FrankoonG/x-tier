package dataplane

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/proto"
)

var ErrRouteRevocationIncomplete = errors.New("dataplane: route session revocation is incomplete")

// Production Xray requests must retain their actual managed listener identity.
// Core-less direct callers are the trusted in-process Dial API used by tests;
// every Xray dispatch carries inbound metadata and takes this boundary.
func (p *Plane) bindIntentInbound(ctx context.Context, request xraybridge.UserRequest) (context.Context, xraybridge.UserRequest, func(), bool, error) {
	noop := func() {}
	if ctx == nil {
		return nil, request, noop, false, errors.New("dataplane: nil request context")
	}
	metadata := session.InboundFromContext(ctx)
	if metadata == nil {
		return ctx, request, noop, false, nil
	}
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	tag := request.InboundTag
	if p.xray != nil {
		if logical, ok := p.xray.ResolveInboundInstanceTag(tag); ok {
			tag = logical
		}
	}
	routes := p.routes.Load()
	if routes == nil {
		return nil, request, noop, false, net.ErrClosed
	}
	if _, explicit := routes.intents[tag]; !explicit {
		return ctx, request, noop, false, nil
	}
	if p.xray == nil || metadata.Tag != request.InboundTag {
		return nil, request, noop, false, net.ErrClosed
	}
	bound, finish, err := p.xray.BindNativeInbound(ctx)
	if err != nil {
		return nil, request, noop, false, err
	}
	request.InboundTag = tag
	return bound, request, finish, true, nil
}

func sameManagedInboundMode(previous, next *xrayconfig.Compiled, tag string) bool {
	a, b := previous.Routes[tag], next.Routes[tag]
	if a.Kind != b.Kind {
		return false
	}
	if managedUserRoute(a) {
		if !reflect.DeepEqual(previous.Users, next.Users) || !reflect.DeepEqual(previous.ManagedPrincipals[tag], next.ManagedPrincipals[tag]) {
			return false
		}
		if previous.VPNConfig != nil && next.VPNConfig != nil && !reflect.DeepEqual(previous.VPNConfig.VPN, next.VPNConfig.VPN) {
			return false
		}
		if a.ManagedUsers != b.ManagedUsers {
			return false
		}
		// Every policy generation uses fresh managed listener identity. Pending
		// protocol handshakes cannot cross a user or rule authorization change.
		if previous.Policy == nil || next.Policy == nil || previous.Policy.Describe().Digest != next.Policy.Describe().Digest {
			return false
		}
	}
	if a.RouteIntentID == "" && b.RouteIntentID == "" {
		return true
	}
	x, xok := previous.RouteIntents[a.RouteIntentID]
	y, yok := next.RouteIntents[b.RouteIntentID]
	return xok && yok && sameIntentAuthority(x, y)
}

func attachInboundRelease(binding *rendradapter.CarrierBinding, finish func()) {
	original := binding.Release
	binding.Release = func() error { defer finish(); return original() }
}

type intentRouteLifetime struct {
	binding xrayconfig.DirectRouteBinding
	inbound *core.InboundHandlerConfig
	ctx     context.Context
	cancel  context.CancelFunc
	active  sync.WaitGroup
	count   atomic.Int64
	done    chan struct{}
}

// Admission and retirement share applyMu. Locator/source changes affect new
// pins; a disable, unbind, credential/identity or network change retires all
// sessions of the old lifetime, including their future carrier recovery.
func (p *Plane) publishIntentLifetimesLocked(previous, next *routeTable) {
	next.intentLifetimes = map[string]*intentRouteLifetime{}
	for tag, binding := range next.intents {
		var old *intentRouteLifetime
		if previous != nil {
			old = previous.intentLifetimes[tag]
		}
		if old != nil && old.ctx.Err() == nil && sameIntentAuthority(old.binding, binding) && proto.Equal(old.inbound, next.intentInbounds[tag]) {
			next.intentLifetimes[tag] = old
			continue
		}
		parent := p.ctx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		next.intentLifetimes[tag] = &intentRouteLifetime{binding: binding, inbound: next.intentInbounds[tag], ctx: ctx, cancel: cancel, done: make(chan struct{})}
	}
	if previous != nil {
		for tag, old := range previous.intentLifetimes {
			if next.intentLifetimes[tag] == old {
				continue
			}
			old.cancel()
			p.intentRetirements = append(p.intentRetirements, old)
			go func() { old.active.Wait(); close(old.done) }()
		}
	}
}

func sameIntentAuthority(a, b xrayconfig.DirectRouteBinding) bool {
	return a.ID == b.ID && a.TerminalNodeID == b.TerminalNodeID && a.SecurityDigest == b.SecurityDigest && a.SecurityDigest != "" && slices.Equal(a.Networks, b.Networks)
}

func (p *Plane) waitIntentRetirements(ctx context.Context) error {
	p.applyMu.RLock()
	retired := append([]*intentRouteLifetime(nil), p.intentRetirements...)
	p.applyMu.RUnlock()
	defer func() {
		p.applyMu.Lock()
		remaining := p.intentRetirements[:0]
		for _, old := range p.intentRetirements {
			select {
			case <-old.done:
			default:
				remaining = append(remaining, old)
			}
		}
		clear(p.intentRetirements[len(remaining):])
		p.intentRetirements = remaining
		p.applyMu.Unlock()
	}()
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, old := range retired {
		select {
		case <-old.done:
			continue
		default:
		}
		select {
		case <-old.done:
		case <-waitCtx.Done():
			return errors.Join(ErrRouteRevocationIncomplete, waitCtx.Err())
		}
	}
	return nil
}

// Caller holds applyMu.RLock through PinStream so the selected route and
// installed Xray generation cannot come from different publications.
func (p *Plane) pinIntentLocked(parent context.Context, routes *routeTable, tag, network string, lease *xrayrt.StreamLease) (context.Context, *rendradapter.CarrierBinding, error) {
	binding, explicit := routes.intents[tag]
	if !explicit {
		raw := &rendradapter.CarrierBinding{Dial: func(ctx context.Context) (net.Conn, error) { return lease.Dial(ctx, rendradapter.CarrierTarget) }, Release: lease.Close}
		return parent, raw, nil
	}
	life := routes.intentLifetimes[tag]
	if life == nil || life.ctx.Err() != nil || !slices.Contains(binding.Networks, network) || parent == nil || parent.Err() != nil {
		_ = lease.Close()
		return nil, nil, errors.New("dataplane: route intent does not authorize this session")
	}
	if session.InboundFromContext(parent) != nil && (p.xray == nil || !p.xray.ValidInboundContext(parent, tag)) {
		_ = lease.Close()
		return nil, nil, errors.New("dataplane: route listener identity is no longer active")
	}
	life.active.Add(1)
	life.count.Add(1)
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(life.ctx, cancel)
	var once sync.Once
	var releaseErr error
	release := func() error {
		once.Do(func() {
			stop()
			cancel()
			releaseErr = lease.Close()
			life.count.Add(-1)
			life.active.Done()
		})
		return releaseErr
	}
	carrier, err := p.routeCarrierLocked(ctx, routes, binding, network, lease, release)
	return ctx, carrier, err
}

type intentConn struct {
	net.Conn
	stop func() bool
}

func (c *intentConn) Close() error { c.stop(); return c.Conn.Close() }
func (c *intentConn) CloseRead() error {
	if half, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return half.CloseRead()
	}
	return errors.New("dataplane: route stream read half-close unsupported")
}
func (c *intentConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("dataplane: route stream write half-close unsupported")
}
func watchIntentConn(ctx context.Context, raw net.Conn) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	if err := ctx.Err(); err != nil {
		stop()
		_ = raw.Close()
		return nil, err
	}
	return &intentConn{Conn: raw, stop: stop}, nil
}

type intentPacketConn struct {
	net.PacketConn
	stop func() bool
}

func (c *intentPacketConn) Close() error { c.stop(); return c.PacketConn.Close() }

// DropOversizedPacket passes the bridge's drop on to the session (13 §9.6).
func (c *intentPacketConn) DropOversizedPacket() bool { return dropOversizedOn(c.PacketConn) }
func watchIntentPacket(ctx context.Context, raw net.PacketConn) (net.PacketConn, error) {
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	if err := ctx.Err(); err != nil {
		stop()
		_ = raw.Close()
		return nil, err
	}
	return &intentPacketConn{PacketConn: raw, stop: stop}, nil
}

type DirectRouteStatus struct {
	AppliedRevision    int64                           `json:"applied_revision"`
	AttemptedRevision  int64                           `json:"attempted_revision"`
	State              string                          `json:"state"`
	OutboundGeneration uint64                          `json:"outbound_generation"`
	PublishedBindings  []xrayconfig.DirectRouteBinding `json:"published_bindings"`
	ActiveSessions     int64                           `json:"active_sessions"`
}

func (p *Plane) DirectRouteStatus(id string) DirectRouteStatus {
	result := DirectRouteStatus{AppliedRevision: -1, AttemptedRevision: -1, State: "unavailable", PublishedBindings: []xrayconfig.DirectRouteBinding{}}
	if p == nil {
		return result
	}
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	p.stateMu.RLock()
	result.AppliedRevision, result.AttemptedRevision, result.State = p.status.AppliedRevision, p.status.AttemptedRevision, p.status.State
	p.stateMu.RUnlock()
	if p.xray != nil {
		if current := p.xray.Status().Current; current != nil {
			result.OutboundGeneration = current.Generation
		}
	}
	if routes := p.routes.Load(); routes != nil {
		seen := map[string]bool{}
		for tag, binding := range routes.intents {
			if binding.ID != id {
				continue
			}
			if !seen[binding.DescriptorDigest] {
				binding.Networks = append([]string(nil), binding.Networks...)
				binding.SecurityDigest = ""
				result.PublishedBindings = append(result.PublishedBindings, binding)
				seen[binding.DescriptorDigest] = true
			}
			if life := routes.intentLifetimes[tag]; life != nil {
				result.ActiveSessions += life.count.Load()
			}
		}
		// A route chosen only by users or rules is bound to no inbound; its
		// compiled binding (state, plan, error) is still what explain shows.
		if binding, ok := routes.choices[id]; ok && !seen[binding.DescriptorDigest] {
			binding.Networks = append([]string(nil), binding.Networks...)
			binding.SecurityDigest = ""
			result.PublishedBindings = append(result.PublishedBindings, binding)
		}
	}
	sort.Slice(result.PublishedBindings, func(i, j int) bool {
		return result.PublishedBindings[i].DescriptorDigest < result.PublishedBindings[j].DescriptorDigest
	})
	return result
}
