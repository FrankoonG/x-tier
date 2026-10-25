package dataplane

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/proto"
)

var ErrNativeRevocationIncomplete = errors.New("dataplane: native route revocation is incomplete")

type nativeRouteLifetime struct {
	inbound *core.InboundHandlerConfig
	ctx     context.Context
	cancel  context.CancelFunc
	active  sync.WaitGroup
	done    chan struct{}
}

type nativeReceiptKey struct{}
type nativeRouteReceipt struct {
	owner     *Plane
	tag       string
	actualTag string
	lifetime  *nativeRouteLifetime
}

// storeRoutesLocked runs under applyMu, except for initial publication before
// listeners exist. Native admission increments its lifetime's WaitGroup under
// the same lock; after replacement no request can join a revoked lifetime.
func (p *Plane) storeRoutesLocked(next *routeTable) {
	previous := p.routes.Load()
	p.publishIntentLifetimesLocked(previous, next)
	p.publishChoiceLifetimesLocked(previous, next)
	p.publishHandoffLifetimesLocked(previous, next)
	defer p.routeSignal.broadcast()
	next.nativeLifetimes = make(map[string]*nativeRouteLifetime)
	for tag, config := range next.nativeInbounds {
		if next.kinds[tag] != xrayconfig.RouteNativeDirect {
			continue
		}
		var old *nativeRouteLifetime
		if previous != nil {
			old = previous.nativeLifetimes[tag]
		}
		if old != nil && old.ctx.Err() == nil && proto.Equal(old.inbound, config) {
			next.nativeLifetimes[tag] = old
			continue
		}
		parent := p.ctx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		next.nativeLifetimes[tag] = &nativeRouteLifetime{inbound: config, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	}
	p.routes.Store(next)
	if previous != nil {
		for tag, old := range previous.nativeLifetimes {
			if next.nativeLifetimes[tag] == old {
				continue
			}
			old.cancel()
			p.nativeRetirements = append(p.nativeRetirements, old)
			go func() { old.active.Wait(); close(old.done) }()
		}
	}
}

func (p *Plane) waitNativeRetirements(ctx context.Context) error {
	if ctx == nil {
		return errors.Join(ErrNativeRevocationIncomplete, errors.New("dataplane: nil native revocation context"))
	}
	defer p.pruneNativeRetirements()
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	p.applyMu.RLock()
	retired := append([]*nativeRouteLifetime(nil), p.nativeRetirements...)
	p.applyMu.RUnlock()
	for _, lifetime := range retired {
		select {
		case <-lifetime.done:
			continue
		default:
		}
		select {
		case <-lifetime.done:
		case <-waitCtx.Done():
			return errors.Join(ErrNativeRevocationIncomplete, waitCtx.Err())
		}
	}
	return p.waitIntentRetirements(ctx)
}

func (p *Plane) pruneNativeRetirements() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	remaining := p.nativeRetirements[:0]
	for _, lifetime := range p.nativeRetirements {
		select {
		case <-lifetime.done:
		default:
			remaining = append(remaining, lifetime)
		}
	}
	clear(p.nativeRetirements[len(remaining):])
	p.nativeRetirements = remaining
}

func (p *Plane) admitNativeDirect(parent context.Context) (context.Context, func(), error) {
	if parent == nil || parent.Err() != nil {
		return nil, nil, errors.New("dataplane: native request is unavailable")
	}
	inbound := session.InboundFromContext(parent)
	if inbound == nil {
		return nil, nil, errors.New("dataplane: native inbound is missing")
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	var lifetime *nativeRouteLifetime
	if routes != nil && routes.kinds[inbound.Tag] == xrayconfig.RouteNativeDirect {
		lifetime = routes.nativeLifetimes[inbound.Tag]
	}
	if lifetime == nil || lifetime.ctx.Err() != nil {
		p.applyMu.RUnlock()
		return nil, nil, errors.New("dataplane: native inbound is not active")
	}
	lifetime.active.Add(1)
	var actualTag string
	if p.xray != nil {
		actualTag, _ = p.xray.InboundInstanceTag(parent)
	}
	p.applyMu.RUnlock()
	flowCtx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(lifetime.ctx, cancel)
	flowCtx = context.WithValue(flowCtx, nativeReceiptKey{}, nativeRouteReceipt{owner: p, tag: inbound.Tag, actualTag: actualTag, lifetime: lifetime})
	var once sync.Once
	finish := func() { once.Do(func() { stop(); cancel(); lifetime.active.Done() }) }
	return flowCtx, finish, nil
}

func (p *Plane) resolveInboundRoute(tag string) (xraybridge.RouteKind, bool) {
	p.applyMu.RLock()
	runtime := p.xray
	p.applyMu.RUnlock()
	if runtime != nil {
		if logical, ok := runtime.ResolveInboundInstanceTag(tag); ok {
			tag = logical
		}
	}
	routes := p.routes.Load()
	if routes == nil {
		return 0, false
	}
	switch routes.kinds[tag] {
	case xrayconfig.RouteNode:
		return xraybridge.RouteNode, true
	case xrayconfig.RouteUser:
		return xraybridge.RouteUserEgress, true
	case xrayconfig.RouteNativeDirect:
		return xraybridge.RouteNativeDirect, true
	case xrayconfig.RouteNativePeer, xrayconfig.RouteManagedUser:
		return xraybridge.RouteNativePeer, true
	default:
		return 0, false
	}
}

func (p *Plane) authorizeNativeDirect(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("dataplane: native request is unavailable")
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return errors.New("dataplane: native inbound is missing")
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	receipt, ok := ctx.Value(nativeReceiptKey{}).(nativeRouteReceipt)
	allowed := ok && receipt.owner == p && receipt.tag == inbound.Tag && receipt.lifetime != nil && receipt.lifetime.ctx.Err() == nil &&
		routes != nil && routes.kinds[inbound.Tag] == xrayconfig.RouteNativeDirect && routes.nativeLifetimes[inbound.Tag] == receipt.lifetime
	if allowed && p.xray != nil {
		actualTag, current := p.xray.InboundInstanceTag(ctx)
		allowed = current && actualTag == receipt.actualTag
	}
	p.applyMu.RUnlock()
	if !allowed {
		return errors.New("dataplane: native inbound is not active")
	}
	return nil
}

func (p *Plane) dispatchNative(ctx context.Context, link *transport.Link) error {
	if ctx == nil {
		return errors.New("dataplane: native request is unavailable")
	}
	p.applyMu.RLock()
	runtime := p.xray
	p.applyMu.RUnlock()
	if runtime == nil {
		return errors.New("dataplane: native listener lifetime is not active")
	}
	bound, releaseBinding, err := runtime.BindNativeInbound(ctx)
	if err != nil {
		return err
	}
	ctx, finish, err := p.admitNativeDirect(bound)
	if err != nil {
		releaseBinding()
		return err
	}
	defer finish()
	defer releaseBinding()
	if err := p.authorizeNativeDirect(ctx); err != nil {
		return err
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil {
		return errors.New("dataplane: native destination is missing")
	}
	target := outbounds[len(outbounds)-1].Target
	if !target.IsValid() {
		return errors.New("dataplane: native destination is invalid")
	}
	if target.Network == xnet.Network_UDP {
		return runtime.DispatchFixed(ctx, nativeUDPOutboundTag, link)
	}
	if target.Network != xnet.Network_TCP {
		return errors.New("dataplane: native destination network is unsupported")
	}
	return runtime.DispatchFixed(ctx, nativeDirectOutboundTag, link)
}

func nativeInboundOptions(compiled *xrayconfig.Compiled, configs []*core.InboundHandlerConfig) xrayrt.InboundOptions {
	var options xrayrt.InboundOptions
	for _, config := range configs {
		if config != nil && (compiled.Routes[config.Tag].Kind == xrayconfig.RouteNativeDirect || managedUserRoute(compiled.Routes[config.Tag]) || compiled.Routes[config.Tag].RouteIntentID != "") {
			options.InstanceTags = append(options.InstanceTags, config.Tag)
		}
	}
	return options
}

func sameNativeInstanceModes(previous, next *xrayconfig.Compiled) bool {
	for tag := range previous.Routes {
		if !sameManagedInboundMode(previous, next, tag) {
			return false
		}
	}
	for tag := range next.Routes {
		if !sameManagedInboundMode(previous, next, tag) {
			return false
		}
	}
	return true
}

func retainNativeInstanceModes(previous, next *xrayconfig.Compiled, configs []*core.InboundHandlerConfig) []*core.InboundHandlerConfig {
	retained := configs[:0]
	for _, config := range configs {
		if sameManagedInboundMode(previous, next, config.Tag) {
			retained = append(retained, config)
		}
	}
	return retained
}

// isNodeRoute reports whether tag is a node or both inbound. The compiler's
// kind for it is xrayconfig.RouteNode; the bridge dispatches it as
// xraybridge.RouteNode.
func isNodeRoute(routes *routeTable, tag string) bool {
	return routes != nil && routes.kinds[tag] == xrayconfig.RouteNode
}

// managedUserRoute reports whether a route serves managed user accounts:
// a user inbound with managed users, or a both inbound.
func managedUserRoute(route xrayconfig.InboundRoute) bool {
	return route.Kind == xrayconfig.RouteManagedUser || (route.Kind == xrayconfig.RouteNode && route.ManagedUsers)
}

// hasPrincipalForTag reports whether any node account is applied on tag.
func hasPrincipalForTag(routes *routeTable, tag string) bool {
	if routes == nil {
		return false
	}
	for key := range routes.nodePrincipals {
		if keyTag, _ := accountKeyParts(key); keyTag == tag {
			return true
		}
	}
	return false
}
