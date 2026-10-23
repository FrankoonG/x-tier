package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Protocol nesting, relay side (13 §6.2): a node principal's request for an
// ordinary host:port on a node or both inbound is the inner dial of another
// node's nested outbound. This node checks the principal, has the target
// verified (13 §5.4), dials exactly the verified address once over TCP and
// copies opaque bytes; it never terminates the inner protocol or enters
// rendr.

// TransitTargets checks protocol-nesting targets; transit.Verifier
// implements it. VerifyAddress returns the exact address to dial, Still
// whether a verified target still holds in the current realm state.
type TransitTargets interface {
	VerifyAddress(ctx context.Context, principal realm.Principal, host string, port uint16, network transit.Network) (transit.Verified, error)
	Still(principal realm.Principal, verified transit.Verified) bool
}

// Nesting limits (13 §6.2, §9.5; default and changeable). Nesting has no
// lease, so it is bounded by principal: concurrent inner dials and the rate
// of new ones. Inbounds cannot tell members of one realm apart (12 §9.4),
// so the per-source limit bounds what one address takes across principals.
const (
	maxActiveNests             = 1024
	maxActiveNestsPerPrincipal = 256
	maxActiveNestsPerSource    = 256
	// nestOpenRate is new inner dials per second per principal.
	nestOpenRate = 32
	// nestDialTimeout bounds the dial to the verified address.
	nestDialTimeout = 3 * time.Second
	// nestIdleTimeout closes an inner dial with no bytes either way for as
	// long as Xray's connIdle (300 s), above rendr's 34 s retain (13 §9.5).
	nestIdleTimeout = 300 * time.Second
)

var (
	errNestPrincipal   = fmt.Errorf("dataplane: nesting principal is not authorized: %w", xraybridge.ErrUnknownPrincipal)
	errNestService     = fmt.Errorf("dataplane: nesting is not allowed for this principal: %w", xraybridge.ErrServiceRefused)
	errNestUnavailable = fmt.Errorf("dataplane: nesting is unavailable: %w", xraybridge.ErrTargetRefused)
	errNestTarget      = fmt.Errorf("dataplane: nesting target refused: %w", xraybridge.ErrTargetRefused)
	errNestRate        = fmt.Errorf("dataplane: nesting rate limit reached: %w", xraybridge.ErrAdmissionLimit)
	errNestAdmission   = fmt.Errorf("dataplane: nesting admission limit reached: %w", xraybridge.ErrAdmissionLimit)
	errNestDial        = errors.New("dataplane: nesting target could not be reached")
)

// nestState is the plane's nesting relay: the target checker, the admitted
// inner dials, per-principal open rates and counters.
type nestState struct {
	targets atomic.Pointer[transitTargetsBox]

	mu       sync.Mutex
	table    admissionTable
	verified map[*closeObservedConn]transit.Verified
	rates    map[string]*rate.Limiter
	counters map[string]*nestCounters
}

type transitTargetsBox struct{ targets TransitTargets }

type nestCounters struct {
	dials, refused, failed atomic.Uint64
	toTarget, fromTarget   atomic.Uint64
}

// SetTransitTargets installs the nesting target checker; nil removes it,
// after which every nesting request is refused. Inner dials already
// running keep going until they end or are revoked.
func (p *Plane) SetTransitTargets(targets TransitTargets) {
	if p == nil {
		return
	}
	if targets == nil {
		p.nest.targets.Store(nil)
		return
	}
	p.nest.targets.Store(&transitTargetsBox{targets: targets})
}

// Nest implements xraybridge.Nester.
func (p *Plane) Nest(ctx context.Context, request xraybridge.NestRequest, conn net.Conn) error {
	if p == nil || ctx == nil || conn == nil || request.AuthenticatedUser == "" {
		return errNestPrincipal
	}
	p.applyMu.RLock()
	tag := p.logicalInboundTag(request.InboundTag)
	principal, fingerprint, ok := p.routes.Load().nodeAccount(tag, request.AuthenticatedUser)
	p.applyMu.RUnlock()
	if !ok {
		return errNestPrincipal
	}
	counters := p.nest.countersFor(tag, request.AuthenticatedUser)
	refuse := func(err error) error {
		counters.refused.Add(1)
		return err
	}
	// Nesting is a transit service: realm and grant principals only (12 §10.2).
	if !serviceAllowed(xraybridge.ServiceTransit, principal.Class) {
		return refuse(errNestService)
	}
	box := p.nest.targets.Load()
	if box == nil || box.targets == nil {
		return refuse(errNestUnavailable)
	}
	if !p.nest.allowOpen(request.AuthenticatedUser) {
		return refuse(errNestRate)
	}
	verified, err := box.targets.VerifyAddress(ctx, principal, request.Host, request.Port, transit.NetworkTCP)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return refuse(errNestTarget)
	}

	tracked := newCloseObservedConn(conn)
	p.applyMu.RLock()
	p.lifecycleMu.RLock()
	closing := p.closing
	allowed := p.routes.Load().principalAllows(tag, request.AuthenticatedUser, principal, fingerprint, xraybridge.ServiceTransit)
	p.nest.mu.Lock()
	admitted := !closing && allowed && p.nest.table.admit(tracked, principalAdmission{
		inboundTag: tag, handle: request.AuthenticatedUser, principal: principal, fingerprint: fingerprint,
		service: xraybridge.ServiceTransit, source: sourcePrefix(request.Source),
	}, maxActiveNests, maxActiveNestsPerPrincipal, maxActiveNestsPerSource)
	if admitted {
		if p.nest.verified == nil {
			p.nest.verified = make(map[*closeObservedConn]transit.Verified)
		}
		p.nest.verified[tracked] = verified
	}
	p.nest.mu.Unlock()
	p.lifecycleMu.RUnlock()
	p.applyMu.RUnlock()
	switch {
	case closing:
		return net.ErrClosed
	case !allowed:
		return refuse(errNestPrincipal)
	case !admitted:
		return refuse(errNestAdmission)
	}
	defer func() {
		p.nest.mu.Lock()
		p.nest.table.release(tracked)
		delete(p.nest.verified, tracked)
		p.nest.mu.Unlock()
		tracked.Interrupt()
	}()

	dialCtx, cancel := context.WithTimeout(ctx, nestDialTimeout)
	upstream, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", verified.Dial.String())
	cancel()
	if err != nil {
		counters.failed.Add(1)
		return errNestDial
	}
	counters.dials.Add(1)
	relayNest(ctx, tracked, upstream, counters)
	return nil
}

// relayNest copies opaque bytes both ways until both directions end, either
// side fails, nothing moves for nestIdleTimeout, or ctx ends. A direction
// that ends cleanly half-closes the other side.
func relayNest(ctx context.Context, inner net.Conn, upstream net.Conn, counters *nestCounters) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = inner.Close()
			_ = upstream.Close()
		})
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		timer := time.NewTimer(nestIdleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				idle := time.Since(time.Unix(0, last.Load()))
				if idle >= nestIdleTimeout {
					closeBoth()
					return
				}
				timer.Reset(nestIdleTimeout - idle)
			}
		}
	}()
	copyOne := func(dst, src net.Conn, count *atomic.Uint64) error {
		buffer := make([]byte, 32<<10)
		for {
			n, readErr := src.Read(buffer)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				count.Add(uint64(n))
				if _, err := dst.Write(buffer[:n]); err != nil {
					return err
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
						return nil
					}
				}
				return readErr
			}
		}
	}
	results := make(chan error, 2)
	go func() { results <- copyOne(upstream, inner, &counters.toTarget) }()
	go func() { results <- copyOne(inner, upstream, &counters.fromTarget) }()
	if first := <-results; first != nil {
		closeBoth()
	}
	<-results
	closeBoth()
}

// allowOpen applies the per-principal rate of new inner dials.
func (s *nestState) allowOpen(handle string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rates == nil {
		s.rates = make(map[string]*rate.Limiter)
	}
	limiter := s.rates[handle]
	if limiter == nil {
		limiter = rate.NewLimiter(nestOpenRate, nestOpenRate)
		s.rates[handle] = limiter
	}
	return limiter.Allow()
}

func (s *nestState) countersFor(tag, handle string) *nestCounters {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counters == nil {
		s.counters = make(map[string]*nestCounters)
	}
	key := xrayconfig.CarrierAccountKey(tag, handle)
	counters := s.counters[key]
	if counters == nil {
		counters = &nestCounters{}
		s.counters[key] = counters
	}
	return counters
}

// revokeUnauthorizedNests closes every inner dial whose account no longer
// resolves to the principal it was admitted under (a new epoch, stale, a
// replaced key or gone), and forgets the rates and counters of accounts
// that are gone (12 §12.2). Inner dials whose target no longer holds in the
// current realm state are closed too, checked after the caller's lock is
// released: the check reads the realm service, which may itself wait for
// this plane to apply. The caller holds applyMu.
func (p *Plane) revokeUnauthorizedNests(routes *routeTable) {
	p.nest.mu.Lock()
	conns := p.nest.table.matching(func(admission principalAdmission) bool {
		return !routes.principalAllows(admission.inboundTag, admission.handle, admission.principal, admission.fingerprint, admission.service)
	})
	type check struct {
		conn      *closeObservedConn
		principal realm.Principal
		verified  transit.Verified
	}
	checks := make([]check, 0, len(p.nest.verified))
	for conn, verified := range p.nest.verified {
		if admission, ok := p.nest.table.active[conn]; ok {
			checks = append(checks, check{conn: conn, principal: admission.principal, verified: verified})
		}
	}
	if len(checks) > 0 {
		go func() {
			box := p.nest.targets.Load()
			for _, c := range checks {
				if box == nil || box.targets == nil || !box.targets.Still(c.principal, c.verified) {
					c.conn.Interrupt()
				}
			}
		}()
	}
	for key := range p.nest.counters {
		tag, handle := accountKeyParts(key)
		if _, ok := routes.nodePrincipal(tag, handle); !ok && p.nest.table.principals[handle] == 0 {
			delete(p.nest.counters, key)
		}
	}
	for handle := range p.nest.rates {
		if p.nest.table.principals[handle] == 0 && !routes.hasHandle(handle) {
			delete(p.nest.rates, handle)
		}
	}
	p.nest.mu.Unlock()
	for _, conn := range conns {
		conn.Interrupt()
	}
}

// revokeAllNests closes every inner dial.
func (p *Plane) revokeAllNests() {
	p.nest.mu.Lock()
	conns := p.nest.table.matching(func(principalAdmission) bool { return true })
	p.nest.mu.Unlock()
	for _, conn := range conns {
		conn.Interrupt()
	}
}

// hasHandle reports whether any node account of the table has handle.
func (r *routeTable) hasHandle(handle string) bool {
	if r == nil {
		return false
	}
	for key := range r.nodePrincipals {
		if _, own := accountKeyParts(key); own == handle {
			return true
		}
	}
	return false
}

// NestStatus is one node account's protocol-nesting use as a relay: inner
// dials running and made, requests refused, dials that failed, and the
// bytes carried each way. It names a realm and tier, never a node, and no
// target (12 §9.4).
type NestStatus struct {
	InboundTag string
	Handle     string
	Principal  realm.Principal
	Active     int
	Dials      uint64
	Refused    uint64
	Failed     uint64
	ToTarget   uint64
	FromTarget uint64
}

// NestStatuses lists the nesting counters of current node accounts, sorted
// by inbound tag and handle.
func (p *Plane) NestStatuses() []NestStatus {
	if p == nil {
		return nil
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	p.nest.mu.Lock()
	result := make([]NestStatus, 0, len(p.nest.counters))
	for key, counters := range p.nest.counters {
		tag, handle := accountKeyParts(key)
		principal, ok := routes.nodePrincipal(tag, handle)
		if !ok {
			continue
		}
		status := NestStatus{InboundTag: tag, Handle: handle, Principal: principal, Dials: counters.dials.Load(),
			Refused: counters.refused.Load(), Failed: counters.failed.Load(), ToTarget: counters.toTarget.Load(), FromTarget: counters.fromTarget.Load()}
		for _, admission := range p.nest.table.active {
			if admission.inboundTag == tag && admission.handle == handle {
				status.Active++
			}
		}
		result = append(result, status)
	}
	p.nest.mu.Unlock()
	p.applyMu.RUnlock()
	slices.SortFunc(result, func(a, b NestStatus) int {
		if c := strings.Compare(a.InboundTag, b.InboundTag); c != 0 {
			return c
		}
		return strings.Compare(a.Handle, b.Handle)
	})
	return result
}
