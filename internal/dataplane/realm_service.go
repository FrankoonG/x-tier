package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

var (
	// ErrRealmServiceUnavailable: no realm-channel handler is installed.
	ErrRealmServiceUnavailable = fmt.Errorf("dataplane: realm service is unavailable: %w", xraybridge.ErrServiceRefused)
	// ErrRealmAdmissionLimit: a realm-channel connection limit is reached.
	ErrRealmAdmissionLimit = fmt.Errorf("dataplane: realm channel admission limit reached: %w", xraybridge.ErrAdmissionLimit)
)

// RealmHandler serves one realm-channel connection (12 §10.2): control,
// sync, transit, chosen by conn.Service(). The data plane has already
// checked that the account is current and that its class may use the
// service. The handler must not return before it has finished with conn.
//
// The channel is HTTP/1.1 and one connection carries many requests, so the
// handler must call conn.Principal() for every request rather than trust
// the principal of the first one; the connection is also closed when the
// account's class changes or the account is removed (12 §12.2). A stale
// principal reaches only the sync service, and there only catchup is
// allowed, which the handler enforces.
type RealmHandler func(ctx context.Context, conn *RealmConn) error

// RealmConn is an admitted realm-channel connection.
type RealmConn struct {
	net.Conn
	plane      *Plane
	service    string
	inboundTag string
	handle     string
	// fingerprint is the key fingerprint of the account when admitted.
	fingerprint string
	source      netip.Addr
}

// Service is the requested service label (xraybridge.ServiceControl,
// ServiceSync, ServiceTransit or a later one).
func (c *RealmConn) Service() string { return c.service }

// InboundTag is the logical tag of the node inbound the account came in on.
func (c *RealmConn) InboundTag() string { return c.inboundTag }

// Handle is the account handle; it is not secret and may be logged
// (11 §13.3), but it must never be parsed back into a principal.
func (c *RealmConn) Handle() string { return c.handle }

// Source is the address the connection came from, for display and limits
// only; it never authorises anything.
func (c *RealmConn) Source() netip.Addr { return c.source }

// Principal re-reads the current principal table. ok is false once the
// account is gone, its class may no longer use this connection's service,
// or the key of its epoch was replaced; the caller must then refuse the
// request.
func (c *RealmConn) Principal() (realm.Principal, bool) {
	if c == nil || c.plane == nil {
		return realm.Principal{}, false
	}
	c.plane.applyMu.RLock()
	defer c.plane.applyMu.RUnlock()
	principal, fingerprint, ok := c.plane.routes.Load().nodeAccount(c.inboundTag, c.handle)
	if !ok || fingerprint != c.fingerprint || !serviceAllowed(c.service, principal.Class) {
		return realm.Principal{}, false
	}
	return principal, true
}

// SetRealmHandler installs the realm-channel handler; nil removes it, after
// which every realm-channel request is refused. Connections already being
// served keep the handler they started with.
func (p *Plane) SetRealmHandler(handler RealmHandler) {
	if p == nil {
		return
	}
	if handler == nil {
		p.realmHandler.Store(nil)
		return
	}
	p.realmHandler.Store(&handler)
}

// ServeRealm implements xraybridge.RealmService.
func (p *Plane) ServeRealm(ctx context.Context, request xraybridge.RealmRequest, conn net.Conn) error {
	if p == nil || ctx == nil || conn == nil || request.AuthenticatedUser == "" {
		return fmt.Errorf("dataplane: realm principal is not authorized: %w", xraybridge.ErrUnknownPrincipal)
	}
	p.applyMu.RLock()
	tag := p.logicalInboundTag(request.InboundTag)
	principal, fingerprint, ok := p.routes.Load().nodeAccount(tag, request.AuthenticatedUser)
	if !ok {
		p.applyMu.RUnlock()
		return fmt.Errorf("dataplane: realm principal is not authorized: %w", xraybridge.ErrUnknownPrincipal)
	}
	if !serviceAllowed(request.Service, principal.Class) {
		p.applyMu.RUnlock()
		p.principalCounts.refusal(tag, principal)
		return fmt.Errorf("dataplane: realm service is not allowed: %w", xraybridge.ErrServiceRefused)
	}
	handler := p.realmHandler.Load()
	if handler == nil || *handler == nil {
		p.applyMu.RUnlock()
		return ErrRealmServiceUnavailable
	}
	tracked := newCloseObservedConn(conn)
	p.lifecycleMu.RLock()
	closing := p.closing
	p.serviceMu.Lock()
	staleFull := principal.Class == realm.ClassStale && p.services.classCount(realm.ClassStale) >= maxActiveStaleRealmConns
	admitted := !closing && !staleFull && p.services.admit(tracked, principalAdmission{
		inboundTag: tag, handle: request.AuthenticatedUser, principal: principal, fingerprint: fingerprint,
		service: request.Service, source: sourcePrefix(request.Source),
	}, maxActiveRealmConns, maxActiveRealmConnsPerPrincipal, maxActiveRealmConnsPerSource)
	p.serviceMu.Unlock()
	p.lifecycleMu.RUnlock()
	p.applyMu.RUnlock()
	if closing {
		return net.ErrClosed
	}
	if !admitted {
		p.principalCounts.refusal(tag, principal)
		return ErrRealmAdmissionLimit
	}
	p.principalCounts.connection(tag, principal)
	defer func() {
		p.serviceMu.Lock()
		p.services.release(tracked)
		p.serviceMu.Unlock()
	}()
	err := (*handler)(ctx, &RealmConn{
		Conn: tracked, plane: p, service: request.Service, inboundTag: tag,
		handle: request.AuthenticatedUser, fingerprint: fingerprint, source: request.Source,
	})
	tracked.Interrupt()
	return err
}

// revokeUnauthorizedServices closes every realm-channel connection whose
// account no longer resolves to the principal it was admitted under, or
// whose class may no longer use the service, or whose epoch key was
// replaced: no exception for a catch-up in progress, the caller reconnects
// (12 §12.2).
func (p *Plane) revokeUnauthorizedServices(routes *routeTable) {
	p.revokeServices(func(admission principalAdmission, service string) bool {
		return !routes.principalAllows(admission.inboundTag, admission.handle, admission.principal, admission.fingerprint, service)
	})
}

func (p *Plane) revokeAllServices() {
	p.revokeServices(func(principalAdmission, string) bool { return true })
}

func (p *Plane) revokeServices(revoke func(principalAdmission, string) bool) {
	p.serviceMu.Lock()
	conns := p.services.matching(func(admission principalAdmission) bool {
		return revoke(admission, admission.service)
	})
	p.serviceMu.Unlock()
	for _, conn := range conns {
		conn.Interrupt()
	}
}

// resolveNodePrincipal steers xraybridge's RouteNode dispatch. A handle in
// the node principal table is that principal; a managed user's handle on a
// both inbound is a user principal. A handle claimed by both is refused.
func (p *Plane) resolveNodePrincipal(inboundTag, handle string) (realm.Principal, bool) {
	if p == nil || handle == "" {
		return realm.Principal{}, false
	}
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	tag := p.logicalInboundTag(inboundTag)
	routes := p.routes.Load()
	principal, node := routes.nodePrincipal(tag, handle)
	user := false
	if managed, ok := routes.managed[tag]; ok && isNodeRoute(routes, tag) {
		user = managed.Principals[handle] != ""
	}
	switch {
	case node && user && principal.Class != realm.ClassUser:
		return realm.Principal{}, false
	case node:
		return principal, true
	case user:
		return realm.Principal{Class: realm.ClassUser}, true
	default:
		return realm.Principal{}, false
	}
}

// logicalInboundTag maps a per-generation instance tag to its configured
// tag. The caller holds applyMu.
func (p *Plane) logicalInboundTag(tag string) string {
	if p.xray != nil {
		if logical, ok := p.xray.ResolveInboundInstanceTag(tag); ok {
			return logical
		}
	}
	return tag
}

var errNodeRouteHasNoUserEgress = errors.New("dataplane: node inbound has no user egress for this account")

// isNodeRequest reports whether a user-egress request came in on a node
// or both inbound. Only its managed users have a user egress there.
func (p *Plane) isNodeRequest(tag string) bool {
	if p == nil {
		return false
	}
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	return isNodeRoute(p.routes.Load(), p.logicalInboundTag(tag))
}

// NodeRejections returns the bridge's refusal counters by inbound and
// reason (12 §10.3). They name no account, source or target.
func (p *Plane) NodeRejections() []xraybridge.Rejection {
	if p == nil || p.bridge == nil {
		return nil
	}
	return p.bridge.Rejections()
}
