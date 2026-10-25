package realmsync

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// Transit is a transit node's side of port mapping (13 §5): the map call of
// the transit service, the forwarding.Authorizer of its leases, their
// budgets, renewal while they carry flows, idle reclaim and revocation when
// the requester's epoch, the target's record or this node's setting changes.
// Who may ask was decided when the inbound accounts were compiled: only
// realm and grant principals reach the service (13 §5.3). The service does
// not check the requester's rights over the target; the target's own inbound
// does that.

// Defaults of 13 §5.5 and §5.6 (default and changeable).
const (
	// TransitLeaseLifetime is the term of a new or renewed lease.
	TransitLeaseLifetime = 10 * time.Minute
	// TransitIdleReclaim revokes a lease that carried no flow this long.
	TransitIdleReclaim = 2 * time.Minute
	// TransitFlowIdle is the idle timeout of one flow.
	TransitFlowIdle = 120 * time.Second
	// TransitLeasesPerPrincipal bounds the leases of one principal.
	TransitLeasesPerPrincipal = 16
	// transitRenewMargin renews a lease that expires within this time and
	// carried flows recently.
	transitRenewMargin = 4 * time.Minute
	// transitPass is the period of a full check of every lease; a change of
	// the realm or route generation brings it forward.
	transitPass = 15 * time.Second
	// transitPoll is how often the generations are compared.
	transitPoll = 2 * time.Second
	// maxTransitStreams bounds concurrent transit connections of one
	// principal from one source prefix; maxTransitMaps bounds its map calls
	// in progress (each may dial a target check).
	maxTransitStreams = 4
	maxTransitMaps    = 2
	// portAttempts bounds the ports tried for one lease.
	portAttempts = 8
)

// transitLimits is every lease's budget (13 §5.6): 64 flows opened at 32
// per second, the engine's packet and byte limits, a UDP reply credit of 3.
var transitLimits = forwarding.Limits{MaxBytes: 1 << 44, ByteRate: 1 << 34, PacketRate: 1 << 16, OpenRate: 32, MaxFlows: 64,
	IdleTimeout: TransitFlowIdle, MaxDatagram: forwarding.MaxDatagram, AmplificationFactor: 3}

// TransitSettings is the node's transit setting as the service applies it.
type TransitSettings struct {
	Serve       bool
	PortMapping bool
	PortRange   *forwarding.PortRange
	Kernel      *forwarding.KernelSpec
}

// mapping reports whether the setting offers port mapping.
func (s TransitSettings) mapping() bool { return s.Serve && s.PortMapping }

// TransitOptions opens a Transit.
type TransitOptions struct {
	// Store is the lease journal (forwardstate.Store).
	Store forwarding.JournalStore
	// Kernel is the nftables driver, nil where there is none.
	Kernel forwarding.KernelDriver
	// OnCapacity is called, never under a lock, after the number of
	// mappings this node still accepts changed (Capacity).
	OnCapacity func()
}

// Transit is safe for concurrent use.
type Transit struct {
	owner      *forwarding.Owner
	onCapacity func()

	// idleReclaim, renewMargin and pass are the package defaults; tests
	// may shorten them before the service is used.
	idleReclaim time.Duration
	renewMargin time.Duration
	pass        time.Duration
	poll        time.Duration
	// listenOn lists the addresses a lease may listen on; nil asks the
	// attached service (TransitListenAddresses).
	listenOn func() []netip.Addr

	// checkMu serialises lease checks: a grant's activity fields are
	// read and written only under it.
	checkMu sync.Mutex

	mu       sync.Mutex
	service  *Service
	verifier forwarding.TargetVerifier
	settings TransitSettings
	grants   map[string]*transitGrant
	streams  map[streamKey]int
	maps     map[string]int
	failures map[string]string
	// revoked counts revocations by reason since the service opened.
	revoked  map[string]uint64
	capacity uint64
	closed   bool

	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}
}

// transitKey makes map calls idempotent (13 §5.2): one principal, one target
// address, one protocol, one source prefix hold one lease.
type transitKey struct {
	handle   string
	node     identity.NodeID
	inbound  string
	locator  string
	protocol forwarding.Protocol
	source   netip.Prefix
}

// transitGrant is the authority behind one lease: the principal, the proved
// target and the revocation context the lease's Evidence carries.
type transitGrant struct {
	id         string
	key        transitKey
	principal  realm.Principal
	target     forwarding.VerifiedTarget
	generation string
	scope      string
	ctx        context.Context
	cancel     context.CancelFunc
	created    time.Time
	lastActive time.Time
	lastBytes  uint64
	ready      bool
	response   MapResponse
	// skipped are backends this service did not let the owner try, with
	// why; the lease's attempts follow them.
	skipped []forwarding.Attempt
}

// NewTransit opens the lease owner. Leases a previous run left in the journal
// are recovered and revoked at once: their requesters ask again (13 §5.5,
// R restarted).
func NewTransit(ctx context.Context, options TransitOptions) (*Transit, error) {
	if ctx == nil || options.Store == nil {
		return nil, ErrInvalidConfig
	}
	runCtx, cancel := context.WithCancel(ctx)
	t := &Transit{onCapacity: options.OnCapacity, idleReclaim: TransitIdleReclaim, renewMargin: transitRenewMargin,
		pass: transitPass, poll: transitPoll, grants: map[string]*transitGrant{}, streams: map[streamKey]int{},
		maps: map[string]int{}, failures: map[string]string{}, revoked: map[string]uint64{}, ctx: runCtx, cancel: cancel,
		wake: make(chan struct{}, 1), done: make(chan struct{})}
	owner, err := forwarding.New(ctx, forwarding.Options{Store: options.Store, Authorize: t.authorize, Kernel: options.Kernel,
		MaxLeases: forwarding.MaxLeases, MaxFlows: forwarding.MaxOwnerFlows, MaxReservedBytes: forwarding.MaxLeases * transitLimits.MaxBytes,
		ByteRate: forwarding.MaxLeases * transitLimits.ByteRate, PacketRate: forwarding.MaxLeases * uint64(transitLimits.PacketRate),
		OpenRate: forwarding.MaxLeases * uint64(transitLimits.OpenRate)})
	if err != nil {
		cancel()
		return nil, err
	}
	t.owner = owner
	views, err := owner.Status(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	for _, view := range views {
		if err := owner.Recover(ctx, view.Handle); err != nil {
			t.failures[view.Handle.ID] = "recovery_required"
		}
	}
	go t.run()
	return t, nil
}

// Close revokes every lease and stops the service.
func (t *Transit) Close(ctx context.Context) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	for _, g := range t.grants {
		g.cancel()
	}
	t.mu.Unlock()
	t.cancel()
	<-t.done
	return t.owner.Close(ctx)
}

// Attach connects the realm service and the target verifier (the one
// protocol nesting uses, internal/transit); nil detaches them, which revokes
// every lease at the next check. Without a verifier no mapping is granted
// and the capacity reads zero. Attaching wakes a check.
func (t *Transit) Attach(service *Service, verifier forwarding.TargetVerifier) {
	t.mu.Lock()
	t.service, t.verifier = service, verifier
	t.mu.Unlock()
	t.Refresh()
}

// SetSettings applies the node's transit setting. Turning mapping off
// revokes every lease (13 §5.5).
func (t *Transit) SetSettings(settings TransitSettings) {
	t.mu.Lock()
	t.settings = settings
	t.mu.Unlock()
	t.Refresh()
}

// Settings returns the applied setting.
func (t *Transit) Settings() TransitSettings {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.settings
}

// Refresh checks every lease again soon: the realm keys, the directory or
// the setting changed.
func (t *Transit) Refresh() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Capacity is how many more mappings this node accepts now, zero when it
// offers none (member_presence.mapping_capacity, 13 §3).
func (t *Transit) Capacity() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.capacity
}

// authorize is the forwarding.Authorizer of every lease. It answers from
// memory, since the owner asks on every new flow: a lease holds while its
// grant's revocation context lives, and the checks of run cancel it.
func (t *Transit) authorize(_ context.Context, spec forwarding.Spec, _ forwarding.Phase) (forwarding.Evidence, error) {
	t.mu.Lock()
	g := t.grants[spec.ID]
	t.mu.Unlock()
	if g == nil || g.ctx.Err() != nil || g.scope != forwarding.ScopeDigest(spec) {
		return forwarding.Evidence{}, forwarding.ErrDenied
	}
	return forwarding.Evidence{ScopeDigest: g.scope, Generation: g.generation, Binding: forwarding.SourcePrefix,
		ValidUntil: time.Now().Add(forwarding.MaxLeaseLifetime), Revocation: g.ctx}, nil
}

// ingressPrefix is the source filter of a lease (13 §5.4 rule 4): the
// requester's IPv4 address, or its IPv6 /64.
func ingressPrefix(source netip.Addr) (netip.Prefix, bool) {
	source = source.Unmap()
	if !source.IsValid() || source.IsUnspecified() || source.IsMulticast() || source.Zone() != "" {
		return netip.Prefix{}, false
	}
	return sourcePrefix(source), true
}

// addressScope groups addresses for choosing a listen address.
type addressScope int

const (
	scopeOther addressScope = iota
	scopeLoopback
	scopePrivate
	scopePublic
)

// cgnat is the shared address space of RFC 6598.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func scopeOf(addr netip.Addr) addressScope {
	addr = addr.Unmap()
	switch {
	case !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast():
		return scopeOther
	case addr.IsLoopback():
		return scopeLoopback
	case addr.IsPrivate() || cgnat.Contains(addr):
		return scopePrivate
	case addr.IsGlobalUnicast():
		return scopePublic
	}
	return scopeOther
}

// chooseListen picks the address a lease listens on for a requester at
// source: one of this node's published node inbound addresses of the same
// family (13 §5.8). A requester on a public address gets a public one; one on
// a private address is in a network this node reaches privately and gets a
// private one first; loopback only serves loopback. Nothing else is offered.
func chooseListen(own []netip.Addr, source netip.Addr) (netip.Addr, bool) {
	source = source.Unmap()
	want := scopeOf(source)
	var order []addressScope
	switch want {
	case scopePublic:
		order = []addressScope{scopePublic}
	case scopePrivate:
		order = []addressScope{scopePrivate, scopePublic}
	case scopeLoopback:
		order = []addressScope{scopeLoopback}
	default:
		return netip.Addr{}, false
	}
	for _, scope := range order {
		for _, addr := range own {
			addr = addr.Unmap()
			if addr.Is4() == source.Is4() && scopeOf(addr) == scope {
				return addr, true
			}
		}
	}
	return netip.Addr{}, false
}

// sourceTowards is the local address this host sends from to reach target.
// No packet is sent: a UDP socket is only connected.
func sourceTowards(target netip.AddrPort) (netip.Addr, bool) {
	network := "udp4"
	if target.Addr().Is6() {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	addr := local.AddrPort().Addr().Unmap()
	return addr, addr.IsValid() && !addr.IsUnspecified()
}

// freePort asks the system for an ephemeral port on ip.
func freePort(ip netip.Addr, protocol forwarding.Protocol) (uint16, bool) {
	if protocol == forwarding.UDP {
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
		if err != nil {
			return 0, false
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(), true
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return 0, false
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).AddrPort().Port(), true
}

// candidatePorts lists ports to try: from the configured range at a random
// offset, else from the system.
func candidatePorts(ip netip.Addr, protocol forwarding.Protocol, portRange *forwarding.PortRange, used func(uint16) bool) []uint16 {
	var out []uint16
	if portRange == nil {
		for range portAttempts {
			if port, ok := freePort(ip, protocol); ok && !used(port) && !slices.Contains(out, port) {
				out = append(out, port)
			}
		}
		return out
	}
	size := int(portRange.Last) - int(portRange.First) + 1
	start := 0
	if n, err := rand.Int(rand.Reader, big.NewInt(int64(size))); err == nil {
		start = int(n.Int64())
	}
	for i := 0; i < size && len(out) < portAttempts; i++ {
		port := uint16(int(portRange.First) + (start+i)%size)
		if !used(port) {
			out = append(out, port)
		}
	}
	return out
}

func newLeaseID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// mapError is a refusal of the map call.
type mapError struct {
	status int
	code   string
}

func (e *mapError) Error() string { return "realmsync: transit map refused: " + e.code }

func refuseMap(status int, code string) error { return &mapError{status: status, code: code} }

// Map serves one map call for principal p from source (13 §5.2).
func (t *Transit) Map(ctx context.Context, p realm.Principal, source netip.Addr, request MapRequest) (MapResponse, error) {
	handle, err := p.Handle()
	if err != nil || p.Class != realm.ClassRealm && p.Class != realm.ClassGrant {
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeForbidden)
	}
	if _, err := identity.ParseNodeID(string(request.TargetNode)); err != nil || request.TargetInboundID == "" || len(request.TargetInboundID) > 64 ||
		request.TargetLocator == "" || len(request.TargetLocator) > 64 || request.Protocol != forwarding.TCP && request.Protocol != forwarding.UDP {
		return MapResponse{}, refuseMap(http.StatusBadRequest, CodeBadRequest)
	}
	ingress, ok := ingressPrefix(source)
	if !ok {
		return MapResponse{}, refuseMap(http.StatusBadRequest, CodeBadRequest)
	}
	key := transitKey{handle: handle, node: request.TargetNode, inbound: request.TargetInboundID, locator: request.TargetLocator, protocol: request.Protocol, source: ingress}

	t.mu.Lock()
	service, verifier, settings := t.service, t.verifier, t.settings
	if t.closed || service == nil || verifier == nil {
		t.mu.Unlock()
		return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
	}
	if !settings.mapping() {
		t.mu.Unlock()
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeTransitDisabled)
	}
	t.mu.Unlock()
	// The principal is checked before an existing lease is returned: one
	// of an epoch this node has left gets nothing, not even its old lease.
	if !service.TransitPrincipalCurrent(p) {
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeForbidden)
	}
	t.mu.Lock()
	for _, g := range t.grants {
		if g.key == key && g.ready && g.ctx.Err() == nil {
			response := g.response
			t.mu.Unlock()
			return response, nil
		}
	}
	if t.maps[handle] >= maxTransitMaps {
		t.mu.Unlock()
		return MapResponse{}, refuseMap(http.StatusTooManyRequests, CodeTransitCapacity)
	}
	t.maps[handle]++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		if t.maps[handle]--; t.maps[handle] <= 0 {
			delete(t.maps, handle)
		}
		t.mu.Unlock()
	}()

	if err := t.reserve(handle); err != nil {
		return MapResponse{}, err
	}
	verified, err := verifier.VerifyTarget(ctx, forwarding.TargetRef{Principal: p, Node: request.TargetNode, InboundID: request.TargetInboundID,
		Address: request.TargetLocator, Protocol: request.Protocol})
	switch {
	case errors.Is(err, forwarding.ErrDenied):
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeForbidden)
	case errors.Is(err, forwarding.ErrTargetUnknown):
		return MapResponse{}, refuseMap(http.StatusNotFound, CodeTransitTargetUnknown)
	case err != nil:
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeTransitTargetUnverified)
	}
	if verified.Node != request.TargetNode || verified.InboundID != request.TargetInboundID || verified.Protocol != request.Protocol {
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeTransitTargetUnverified)
	}
	own := service.TransitListenAddresses()
	if t.listenOn != nil {
		own = t.listenOn()
	}
	listenIP, ok := chooseListen(own, source)
	if !ok {
		return MapResponse{}, refuseMap(http.StatusForbidden, CodeTransitDisabled)
	}
	sourceIP, ok := sourceTowards(verified.Address)
	if !ok || sourceIP.Is4() != listenIP.Is4() {
		return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
	}
	return t.create(ctx, key, p, verified, request.Protocol, listenIP, sourceIP, ingress, settings)
}

// reserve refuses a call past the lease budgets (13 §5.6).
func (t *Transit) reserve(handle string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	held := 0
	for _, g := range t.grants {
		if g.key.handle == handle {
			held++
		}
	}
	if held >= TransitLeasesPerPrincipal || len(t.grants) >= forwarding.MaxLeases {
		return refuseMap(http.StatusTooManyRequests, CodeTransitCapacity)
	}
	return nil
}

// kernelInUse reports a lease on the kernel backend: the operator reserved
// one conntrack zone and mark, which one lease at a time can hold. A lease
// that fell back to userspace holds neither.
func (t *Transit) kernelInUse(ctx context.Context) bool {
	views, err := t.owner.Status(ctx)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(views, func(v forwarding.View) bool { return v.Backend == forwarding.KernelNFT })
}

// ReasonKernelReservationHeld is the attempt reason of a TCP mapping that
// did not try the kernel backend because another lease holds the one
// conntrack zone and mark transit.kernel reserves.
const ReasonKernelReservationHeld = "kernel_reservation_held"

// create builds the spec and asks the owner for the lease, trying further
// ports while a port is taken.
func (t *Transit) create(ctx context.Context, key transitKey, p realm.Principal, verified forwarding.VerifiedTarget, protocol forwarding.Protocol,
	listenIP, sourceIP netip.Addr, ingress netip.Prefix, settings TransitSettings) (MapResponse, error) {
	id, err := newLeaseID()
	if err != nil {
		return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
	}
	generation, err := newLeaseID()
	if err != nil {
		return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
	}
	grantCtx, cancel := context.WithCancel(t.ctx)
	now := time.Now()
	g := &transitGrant{id: id, key: key, principal: p, target: verified, generation: generation,
		ctx: grantCtx, cancel: cancel, created: now, lastActive: now}
	spec := forwarding.Spec{ID: id, RealmID: p.Realm, Principal: p, Epoch: p.Epoch, TargetNode: verified.Node,
		TargetInboundID: verified.InboundID, TargetLocatorID: verified.Locator, Protocol: protocol, Target: verified.Address,
		SourceIP: sourceIP, Ingress: forwarding.IngressFilter{Prefix: ingress}, Limits: transitLimits}
	if protocol == forwarding.TCP {
		spec.Preference = []forwarding.Backend{forwarding.UserspaceStream}
		if settings.Kernel != nil {
			if t.kernelInUse(ctx) {
				g.skipped = []forwarding.Attempt{{Backend: forwarding.KernelNFT, Reason: ReasonKernelReservationHeld}}
			} else {
				kernel := *settings.Kernel
				spec.Kernel = &kernel
				spec.Preference = []forwarding.Backend{forwarding.KernelNFT, forwarding.UserspaceStream}
			}
		}
	} else {
		spec.Preference = []forwarding.Backend{forwarding.UserspacePacket}
	}
	used := t.usedPorts(ctx, listenIP, protocol)
	for _, port := range candidatePorts(listenIP, protocol, settings.PortRange, used) {
		spec.Listen = netip.AddrPortFrom(listenIP, port)
		spec.ExpiresAt = time.Now().Add(TransitLeaseLifetime)
		g.scope = forwarding.ScopeDigest(spec)
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			cancel()
			return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
		}
		t.grants[id] = g
		t.mu.Unlock()
		view, err := t.owner.Create(ctx, spec)
		if err == nil {
			g.response = MapResponse{LeaseID: id, Listen: view.Spec.Listen.String(), IdleTimeoutS: int(TransitFlowIdle / time.Second)}
			t.mu.Lock()
			g.ready = true
			t.mu.Unlock()
			t.capacityChanged()
			return g.response, nil
		}
		t.mu.Lock()
		delete(t.grants, id)
		t.mu.Unlock()
		switch {
		case errors.Is(err, forwarding.ErrNoBackend):
			continue // the port is taken; try the next one
		case errors.Is(err, forwarding.ErrCapacity):
			cancel()
			return MapResponse{}, refuseMap(http.StatusTooManyRequests, CodeTransitCapacity)
		default:
			cancel()
			if errors.Is(err, forwarding.ErrUncertain) {
				t.mu.Lock()
				t.failures[id] = "outcome_uncertain"
				t.mu.Unlock()
			}
			return MapResponse{}, refuseMap(http.StatusServiceUnavailable, CodeUnavailable)
		}
	}
	cancel()
	return MapResponse{}, refuseMap(http.StatusTooManyRequests, CodeTransitCapacity)
}

// usedPorts reports the ports leases already listen on at ip.
func (t *Transit) usedPorts(ctx context.Context, ip netip.Addr, protocol forwarding.Protocol) func(uint16) bool {
	views, _ := t.owner.Status(ctx)
	used := map[uint16]bool{}
	for _, v := range views {
		if v.Spec.Listen.Addr() == ip && v.Spec.Protocol == protocol {
			used[v.Spec.Listen.Port()] = true
		}
	}
	return func(port uint16) bool { return used[port] }
}

// Listening reports whether a lease listens on addr: a target must never be
// one (13 §5.4 rule 2).
func (t *Transit) Listening(addr netip.AddrPort) bool {
	views, err := t.owner.Status(context.Background())
	if err != nil {
		return true
	}
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	return slices.ContainsFunc(views, func(v forwarding.View) bool { return v.Spec.Listen == addr })
}

// run checks every lease: at every pass, and sooner when the realm or route
// generation moved or Refresh was called.
func (t *Transit) run() {
	defer close(t.done)
	pass := time.NewTicker(t.pass)
	defer pass.Stop()
	poll := time.NewTicker(t.poll)
	defer poll.Stop()
	var seen [2]uint64
	var seenService *Service
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-pass.C:
		case <-t.wake:
		case <-poll.C:
			t.mu.Lock()
			service := t.service
			t.mu.Unlock()
			current := [2]uint64{}
			if service != nil {
				current = [2]uint64{service.KeyGeneration(), service.RouteGeneration()}
			}
			if service == seenService && current == seen {
				continue
			}
			seen, seenService = current, service
		}
		t.check(t.ctx)
	}
}

// revocation reasons, for the failures map and tests.
const (
	revokeDisabled  = "transit_disabled"
	revokeRealm     = "realm_unavailable"
	revokePrincipal = "principal_changed"
	revokeTarget    = "target_changed"
	revokeIdle      = "idle"
)

// check runs one pass over the leases (13 §5.5): revoke those whose
// authority changed or that idled out, renew those carrying flows, and drop
// the grants of leases the owner no longer holds.
func (t *Transit) check(ctx context.Context) {
	t.checkMu.Lock()
	defer t.checkMu.Unlock()
	views, err := t.owner.Status(ctx)
	if err != nil {
		return
	}
	t.mu.Lock()
	service, verifier, settings := t.service, t.verifier, t.settings
	t.mu.Unlock()
	trees := map[realm.TreeID]realmdir.View{}
	treeView := func(tree realm.TreeID) (realmdir.View, bool) {
		if view, ok := trees[tree]; ok {
			return view, true
		}
		view, err := service.View(tree)
		if err != nil {
			return realmdir.View{}, false
		}
		trees[tree] = view
		return view, true
	}
	held := map[string]bool{}
	now := time.Now()
	for _, view := range views {
		held[view.Handle.ID] = true
		t.mu.Lock()
		g := t.grants[view.Handle.ID]
		ready := g != nil && g.ready
		t.mu.Unlock()
		if g == nil {
			if view.State == "active" {
				_ = t.owner.Revoke(ctx, view.Handle)
			}
			continue
		}
		if !ready {
			continue
		}
		reason := ""
		switch {
		case !settings.mapping():
			reason = revokeDisabled
		case service == nil:
			reason = revokeRealm
		case verifier == nil:
			reason = revokeRealm
		default:
			tree, ok := treeView(g.principal.Tree)
			if !ok || !service.transitHolder(g.principal) || !principalCurrentIn(tree, g.principal) {
				reason = revokePrincipal
				break
			}
			if !verifier.StillVerified(g.principal, g.target) {
				reason = revokeTarget
			}
		}
		if reason == "" {
			bytes := view.Bytes
			if view.Backend == forwarding.KernelNFT {
				if stats, err := t.owner.Counters(ctx, view.Handle); err == nil {
					bytes = stats.Bytes
				}
			}
			if view.ActiveFlows > 0 || bytes != g.lastBytes {
				g.lastActive, g.lastBytes = now, bytes
			}
			if now.Sub(g.lastActive) >= t.idleReclaim {
				reason = revokeIdle
			}
		}
		if reason != "" {
			g.cancel()
			_ = t.owner.Revoke(ctx, view.Handle)
			t.mu.Lock()
			t.revoked[reason]++
			t.mu.Unlock()
			continue
		}
		if view.State == "active" && view.Spec.ExpiresAt.Sub(now) < t.renewMargin {
			_, _ = t.owner.Renew(ctx, view.Handle, now.Add(TransitLeaseLifetime))
		}
	}
	t.mu.Lock()
	for id, g := range t.grants {
		if g.ready && !held[id] {
			g.cancel()
			delete(t.grants, id)
		}
	}
	t.mu.Unlock()
	t.capacityChanged()
}

// capacityChanged recomputes Capacity and reports a change.
func (t *Transit) capacityChanged() {
	t.mu.Lock()
	capacity := uint64(0)
	if t.settings.mapping() && t.service != nil && t.verifier != nil && !t.closed && len(t.grants) < forwarding.MaxLeases {
		capacity = uint64(forwarding.MaxLeases - len(t.grants))
	}
	changed := capacity != t.capacity
	t.capacity = capacity
	callback := t.onCapacity
	t.mu.Unlock()
	if changed && callback != nil {
		callback()
	}
}

// TransitLease is one mapping this node grants, as the transit view shows
// it (13 §12.3). It carries no secret: the principal is a realm, a class and
// epochs. The requester's source address is not shown: the view is
// readable remotely, and a source is not an identity anyway.
type TransitLease struct {
	ID              string              `json:"id"`
	Principal       realm.Principal     `json:"principal"`
	TargetNode      identity.NodeID     `json:"target_node"`
	TargetInboundID string              `json:"target_inbound_id"`
	Target          string              `json:"target"`
	Protocol        forwarding.Protocol `json:"protocol"`
	Listen          string              `json:"listen"`
	Backend         forwarding.Backend  `json:"backend"`
	State           string              `json:"state"`
	ActiveFlows     int                 `json:"active_flows"`
	Bytes           uint64              `json:"bytes"`
	CountersKnown   bool                `json:"counters_available"`
	CreatedAt       time.Time           `json:"created_at"`
	ExpiresAt       time.Time           `json:"expires_at"`
	// Attempts are the backends tried for the lease in order, each with
	// why it was not used, and the one selected (13 §5.1): a TCP mapping
	// on userspace_stream while transit.kernel is set says here why the
	// kernel backend was passed over.
	Attempts []forwarding.Attempt `json:"attempts"`
}

// TransitStatus is the transit node's side of the transit view.
type TransitStatus struct {
	Serve       bool              `json:"serve"`
	PortMapping bool              `json:"port_mapping"`
	Capacity    uint64            `json:"mapping_capacity"`
	Leases      []TransitLease    `json:"leases"`
	Failures    map[string]string `json:"failures,omitempty"`
	// Revoked counts leases revoked by reason: transit_disabled,
	// realm_unavailable, principal_changed, target_changed, idle.
	Revoked map[string]uint64 `json:"revoked,omitempty"`
}

// Status lists the leases this node grants.
func (t *Transit) Status(ctx context.Context) (TransitStatus, error) {
	views, err := t.owner.Status(ctx)
	if err != nil {
		return TransitStatus{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := TransitStatus{Serve: t.settings.Serve, PortMapping: t.settings.mapping(), Capacity: t.capacity, Leases: []TransitLease{}}
	for _, v := range views {
		lease := TransitLease{ID: v.Handle.ID, Principal: v.Spec.Principal, TargetNode: v.Spec.TargetNode, TargetInboundID: v.Spec.TargetInboundID,
			Target: v.Spec.TargetLocatorID, Protocol: v.Spec.Protocol, Listen: v.Spec.Listen.String(),
			Backend: v.Backend, State: v.State, ActiveFlows: v.ActiveFlows, Bytes: v.Bytes, CountersKnown: v.CountersAvailable, ExpiresAt: v.Spec.ExpiresAt}
		if g := t.grants[v.Handle.ID]; g != nil {
			lease.CreatedAt = g.created
			lease.Attempts = append(lease.Attempts, g.skipped...)
		}
		lease.Attempts = append(lease.Attempts, v.Attempts...)
		if lease.Attempts == nil {
			lease.Attempts = []forwarding.Attempt{}
		}
		out.Leases = append(out.Leases, lease)
	}
	if len(t.revoked) > 0 {
		out.Revoked = map[string]uint64{}
		for reason, count := range t.revoked {
			out.Revoked[reason] = count
		}
	}
	if len(t.failures) > 0 {
		out.Failures = map[string]string{}
		for id, reason := range t.failures {
			out.Failures[id] = reason
		}
	}
	return out, nil
}

// ServeConn serves one transit-channel connection until the peer closes it,
// it idles out, the principal stops resolving, or ctx ends (12 §10.2). The
// principal is read again for every request.
func (t *Transit) ServeConn(ctx context.Context, conn Conn) error {
	if conn == nil {
		return ErrServiceUnavailable
	}
	defer conn.Close()
	if conn.Service() != xraybridge.ServiceTransit {
		return ErrServiceUnavailable
	}
	key := streamKey{handle: conn.Handle(), source: sourcePrefix(conn.Source())}
	t.mu.Lock()
	if t.streams[key] >= maxTransitStreams {
		t.mu.Unlock()
		return nil
	}
	t.streams[key]++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		if t.streams[key]--; t.streams[key] <= 0 {
			delete(t.streams, key)
		}
		t.mu.Unlock()
	}()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	limited := &requestLimiter{reader: conn}
	reader := bufio.NewReaderSize(limited, 8<<10)
	writer := bufio.NewWriterSize(conn, 4<<10)
	for {
		if ctx.Err() != nil {
			return nil
		}
		limited.reset(MaxHeaderBytes)
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := reader.Peek(1); err != nil {
			return nil
		}
		_ = conn.SetDeadline(time.Now().Add(requestTimeout))
		request, err := http.ReadRequest(reader)
		if err != nil {
			return nil
		}
		limited.reset(MaxTransitBodyBytes + MaxHeaderBytes)
		if request.ContentLength > MaxTransitBodyBytes {
			_ = writeResponse(writer, http.StatusRequestEntityTooLarge, errorBody{Error: CodeBadRequest})
			return nil
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, MaxTransitBodyBytes+1))
		if err != nil || len(body) > MaxTransitBodyBytes {
			_ = writeResponse(writer, http.StatusRequestEntityTooLarge, errorBody{Error: CodeBadRequest})
			return nil
		}
		_ = request.Body.Close()
		principal, ok := conn.Principal()
		if !ok {
			_ = writeResponse(writer, http.StatusForbidden, errorBody{Error: CodeForbidden})
			return nil
		}
		status, response := t.handle(ctx, principal, conn.Source(), request, body)
		if err := writeResponse(writer, status, response); err != nil {
			return nil
		}
		if request.Close {
			return nil
		}
	}
}

// handle dispatches one transit request.
func (t *Transit) handle(ctx context.Context, p realm.Principal, source netip.Addr, request *http.Request, body []byte) (int, any) {
	if request.Method != http.MethodPost {
		return refuse(http.StatusMethodNotAllowed, CodeBadRequest)
	}
	switch request.URL.Path {
	case PathTransitMap:
		var mapRequest MapRequest
		if decodeStrict(body, &mapRequest) != nil {
			return refuse(http.StatusBadRequest, CodeBadRequest)
		}
		response, err := t.Map(ctx, p, source, mapRequest)
		var refusal *mapError
		if errors.As(err, &refusal) {
			return refuse(refusal.status, refusal.code)
		}
		if err != nil {
			return refuse(http.StatusServiceUnavailable, CodeUnavailable)
		}
		return http.StatusOK, response
	}
	return refuse(http.StatusNotFound, CodeNotFound)
}
