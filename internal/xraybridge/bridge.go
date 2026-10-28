// Package xraybridge adapts Xray outbound links to caller-owned stream
// runtimes. It owns neither an Xray instance nor the stream runtime behind the
// injected interfaces.
package xraybridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"

	"github.com/FrankoonG/x-tier/internal/realm"
)

var (
	ErrNotRunning           = errors.New("xraybridge: handler is not running")
	ErrClosed               = errors.New("xraybridge: handler is closed")
	ErrUnknownInbound       = errors.New("xraybridge: unknown inbound tag")
	ErrUnauthenticated      = errors.New("xraybridge: authenticated user is required")
	ErrInvalidTarget        = errors.New("xraybridge: invalid target")
	ErrUnsupportedUDP       = errors.New("xraybridge: UDP is unsupported")
	ErrInvalidLink          = errors.New("xraybridge: invalid transport link")
	ErrNilConnection        = errors.New("xraybridge: callback returned a nil connection")
	ErrInvalidRouteKind     = errors.New("xraybridge: invalid route kind")
	ErrHalfCloseUnsupported = errors.New("xraybridge: directional half-close is unsupported")

	// ErrUnknownPrincipal: the authenticated account of a node inbound is
	// not in the current principal table (a removed or expired account).
	ErrUnknownPrincipal = errors.New("xraybridge: account is not a current principal")
	// ErrServiceRefused: the principal's class may not use the requested
	// service, such as grant asking for control or stale asking for carrier.
	ErrServiceRefused = errors.New("xraybridge: principal may not use the requested service")
	// ErrTargetRefused: a node principal asked for a target that is neither
	// a reserved service nor a protocol-nesting target the Nest callback
	// accepted (13 §6.2), or for a malformed reserved target.
	ErrTargetRefused = errors.New("xraybridge: node account target refused")
	// ErrReservedTarget: a user account asked for a reserved target.
	ErrReservedTarget = errors.New("xraybridge: reserved target requested by a user account")
	// ErrAdmissionLimit: a carrier or realm-channel limit is reached.
	ErrAdmissionLimit = errors.New("xraybridge: admission limit reached")
)

// RouteKind selects what an authenticated Xray inbound may do.
type RouteKind uint8

const (
	RouteUserEgress RouteKind = iota + 1
	RouteNativeDirect
	RouteNativePeer
	// RouteNode marks a node or both inbound (12 §10.1). The authenticated
	// handle is resolved to a realm.Principal first: user principals take
	// the user egress path, node principals are dispatched by request target
	// to the reserved services below and refused anything else.
	RouteNode
)

// Reserved request targets of node principals (12 §10.2). The .invalid
// top-level domain never resolves (RFC 6761), so a target leaking to a real
// egress fails instead of reaching a host.
const (
	// ReservedTargetSuffix is the host suffix shared by every reserved target;
	// any host ending in it belongs to the realm service handler.
	ReservedTargetSuffix = ".xtier.invalid"
	// ReservedTargetPort is the port of every reserved target.
	ReservedTargetPort = 1

	// CarrierTarget hands the stream to the rendr carrier, replacing the
	// magic 127.0.0.1:1 target.
	CarrierTarget = "carrier.xtier.invalid:1"
	// ControlTarget is remote full control over the /v1/domain/* contract.
	ControlTarget = "control.xtier.invalid:1"
	// SyncTarget is directory sync: summary, fetch, push and catchup.
	SyncTarget = "sync.xtier.invalid:1"
	// TransitTarget is the transit service: port-mapping requests.
	TransitTarget = "transit.xtier.invalid:1"
)

// Service labels: the first label of a reserved target host.
const (
	ServiceCarrier = "carrier"
	ServiceControl = "control"
	ServiceSync    = "sync"
	ServiceTransit = "transit"
)

// UserRequest is the authenticated request passed to the user egress.
type UserRequest struct {
	InboundTag string
	Username   string
	Target     xnet.Destination
}

// CarrierRequest identifies the node account Xray authenticated for a stream
// that named CarrierTarget. The caller must resolve it against its current
// principal table, and admit only a principal whose class may carry, before
// handing the stream to its carrier runtime.
type CarrierRequest struct {
	InboundTag        string
	AuthenticatedUser string
	// Source is the address the inbound connection came from, the zero Addr
	// when Xray reports none. It feeds per-source admission limits only and
	// never authorises anything.
	Source netip.Addr
}

// RealmRequest identifies a node account's stream that named a reserved
// realm-channel target: control., sync., transit. or any other single
// label under ReservedTargetSuffix, so a new service needs no change here.
type RealmRequest struct {
	InboundTag        string
	AuthenticatedUser string
	// Service is the label before ReservedTargetSuffix, lower case. It is
	// never ServiceCarrier.
	Service string
	// Source is as in CarrierRequest.
	Source netip.Addr
}

// NestRequest is a node principal's ordinary host:port target: the inner
// dial of protocol nesting (13 §6.2). Host is an IP literal or a domain
// name as the requester sent it.
type NestRequest struct {
	InboundTag        string
	AuthenticatedUser string
	Host              string
	Port              uint16
	// Source is as in CarrierRequest.
	Source netip.Addr
}

// Nester dials the inner target of protocol nesting. Like Carrier.Handoff,
// Nest must not return until it has finished using conn, and it must
// resolve the principal and check the target (13 §5.4) before dialling
// anything; a refusal must wrap ErrTargetRefused, ErrServiceRefused or
// ErrUnknownPrincipal so it is counted.
type Nester interface {
	Nest(ctx context.Context, request NestRequest, conn net.Conn) error
}

// RealmService serves the realm channel (12 §10.2). Like Carrier.Handoff,
// ServeRealm must not return until it has finished using conn, and it must
// resolve the principal and check its class before serving anything.
type RealmService interface {
	ServeRealm(ctx context.Context, request RealmRequest, conn net.Conn) error
}

// Carrier accepts an authenticated carrier stream. Handoff must not return
// until it has finished using conn, and it must honor ctx cancellation.
type Carrier interface {
	Handoff(ctx context.Context, request CarrierRequest, conn net.Conn) error
}

// UserEgress opens the caller-owned stream used for an authenticated user
// request. The returned connection is owned and closed by Handler.
type UserEgress interface {
	Dial(ctx context.Context, request UserRequest) (net.Conn, error)
}

type PacketEgress interface {
	DialPacket(context.Context, UserRequest) (net.PacketConn, error)
	// PacketLimit is the largest datagram DialPacket's sessions carry.
	PacketLimit() int
	// DropOversizedPacket counts a user's datagram above PacketLimit, which
	// the bridge drops whole instead of writing it; the association and its
	// sessions carry on (13 §9.6). session is the association's session to
	// the datagram's destination, or nil when it has none yet; no payload
	// is passed.
	DropOversizedPacket(session net.PacketConn)
}

// Config contains only routing and injected stream ownership boundaries.
type Config struct {
	Tag          string
	Routes       map[string]RouteKind
	Carrier      Carrier
	UserEgress   UserEgress
	PacketEgress PacketEgress
	// ResolveRoute reads the applied immutable route table. Unknown tags fail
	// closed; arbitrary protocol credentials never imply a node principal.
	ResolveRoute   func(string) (RouteKind, bool)
	NativeDispatch func(context.Context, *transport.Link) error
	// ResolvePrincipal looks the authenticated handle of a RouteNode inbound
	// up in the current principal table. It only steers dispatch: user
	// principals to the user egress, node principals by target. Carrier and
	// Realm re-check the principal themselves.
	ResolvePrincipal func(inboundTag, handle string) (realm.Principal, bool)
	// Realm serves realm-channel targets of node principals.
	Realm RealmService
	// Nest serves the other TCP targets of node principals: the inner
	// dial of protocol nesting. Without it they are refused.
	Nest Nester
}

// Handler is an Xray feature outbound handler. It is safe for concurrent use.
type Handler struct {
	tag            string
	routes         map[string]RouteKind
	carrier        Carrier
	userEgress     UserEgress
	packetEgress   PacketEgress
	resolveRoute   func(string) (RouteKind, bool)
	nativeDispatch func(context.Context, *transport.Link) error
	principals     func(inboundTag, handle string) (realm.Principal, bool)
	realm          RealmService
	nest           Nester

	rejectionsMu sync.Mutex
	rejections   map[rejectionKey]uint64

	mu        sync.Mutex
	state     handlerState
	active    map[*activeDispatch]struct{}
	wg        sync.WaitGroup
	closeDone chan struct{}
}

type handlerState uint8

const (
	stateNew handlerState = iota
	stateRunning
	stateClosing
	stateClosed
)

type activeDispatch struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	closed bool
	conns  []io.Closer
}

var _ featureoutbound.Handler = (*Handler)(nil)

// New constructs a stopped handler. Xray's outbound manager calls Start when
// it installs the handler into an already-running core.
func New(config Config) (*Handler, error) {
	if strings.TrimSpace(config.Tag) == "" {
		return nil, errors.New("xraybridge: outbound tag is required")
	}
	if len(config.Routes) == 0 && config.ResolveRoute == nil {
		return nil, errors.New("xraybridge: at least one inbound route is required")
	}

	routes := make(map[string]RouteKind, len(config.Routes))
	needsUserEgress := false
	needsNode := false
	for tag, kind := range config.Routes {
		if strings.TrimSpace(tag) == "" {
			return nil, errors.New("xraybridge: inbound route tag is required")
		}
		switch kind {
		case RouteUserEgress:
			needsUserEgress = true
		case RouteNode:
			needsNode = true
		default:
			return nil, fmt.Errorf("%w for inbound %q: %d", ErrInvalidRouteKind, tag, kind)
		}
		routes[tag] = kind
	}
	if needsUserEgress && config.UserEgress == nil {
		return nil, errors.New("xraybridge: user egress callback is required")
	}
	if needsNode && (config.ResolvePrincipal == nil || config.Carrier == nil || config.Realm == nil || config.UserEgress == nil) {
		return nil, errors.New("xraybridge: node routes require principal, carrier, realm and user egress callbacks")
	}

	return &Handler{
		tag:            config.Tag,
		routes:         routes,
		carrier:        config.Carrier,
		userEgress:     config.UserEgress,
		packetEgress:   config.PacketEgress,
		resolveRoute:   config.ResolveRoute,
		nativeDispatch: config.NativeDispatch,
		principals:     config.ResolvePrincipal,
		realm:          config.Realm,
		nest:           config.Nest,
		active:         make(map[*activeDispatch]struct{}),
		closeDone:      make(chan struct{}),
	}, nil
}

// Tag implements outbound.Handler.
func (h *Handler) Tag() string {
	return h.tag
}

// Start implements common.Runnable.
func (h *Handler) Start() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	switch h.state {
	case stateNew:
		h.state = stateRunning
		return nil
	case stateRunning:
		return nil
	case stateClosing, stateClosed:
		return ErrClosed
	default:
		return ErrNotRunning
	}
}

// Close prevents new dispatches, cancels and closes every active stream, then
// waits for all callbacks and copy loops to return. Concurrent calls share the
// same completion barrier.
func (h *Handler) Close() error {
	h.mu.Lock()
	switch h.state {
	case stateClosed:
		h.mu.Unlock()
		return nil
	case stateClosing:
		done := h.closeDone
		h.mu.Unlock()
		<-done
		return nil
	case stateNew, stateRunning:
		h.state = stateClosing
		active := make([]*activeDispatch, 0, len(h.active))
		for dispatch := range h.active {
			active = append(active, dispatch)
		}
		h.mu.Unlock()

		for _, dispatch := range active {
			dispatch.stop()
		}
		h.wg.Wait()

		h.mu.Lock()
		h.state = stateClosed
		close(h.closeDone)
		h.mu.Unlock()
		return nil
	default:
		h.mu.Unlock()
		return ErrClosed
	}
}

// SenderSettings implements outbound.Handler. The bridge does not dial through
// Xray sender settings.
func (*Handler) SenderSettings() *serial.TypedMessage {
	return nil
}

// ProxySettings implements outbound.Handler. The bridge is installed directly
// rather than constructed from an Xray proxy protobuf.
func (*Handler) ProxySettings() *serial.TypedMessage {
	return nil
}

// Dispatch implements outbound.Handler. Every rejected request interrupts both
// sides of link and reports the reason to Xray's request originator.
func (h *Handler) Dispatch(ctx context.Context, link *transport.Link) {
	if ctx == nil {
		ctx = context.Background()
	}
	if link == nil || link.Reader == nil || link.Writer == nil {
		h.reject(ctx, link, ErrInvalidLink)
		return
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		kind, ok := h.route(inbound.Tag)
		if ok && kind == RouteNativeDirect {
			h.mu.Lock()
			running := h.state == stateRunning
			h.mu.Unlock()
			if !running || h.nativeDispatch == nil {
				h.reject(ctx, link, ErrNotRunning)
				return
			}
			if target, ok := requestTarget(ctx); ok && reservedTarget(target) {
				h.reject(ctx, link, ErrReservedTarget)
				return
			}
			if err := h.nativeDispatch(ctx, link); err != nil {
				h.reject(ctx, link, err)
			}
			return
		}
	}

	route, request, source, err := h.requestFromContext(ctx)
	if err != nil {
		h.reject(ctx, link, err)
		return
	}
	service, nest := "", false
	if route == RouteNode {
		route, service, nest, err = h.dispatchNode(request)
		if err != nil {
			h.reject(ctx, link, refusal{cause: err})
			return
		}
	}
	if service == "" && reservedTarget(request.Target) {
		h.reject(ctx, link, ErrReservedTarget)
		return
	}

	rawLinkConn := cnc.NewConnection(
		cnc.ConnectionInputMulti(link.Writer),
		cnc.ConnectionOutputMulti(link.Reader),
	)
	linkConn := newDirectionalLinkConn(rawLinkConn, link)
	dispatchCtx, dispatch, stopWatch, err := h.begin(ctx, linkConn)
	if err != nil {
		_ = linkConn.Close()
		h.reject(ctx, link, err)
		return
	}
	defer h.finish(dispatch, stopWatch)

	if request.Target.Network == xnet.Network_UDP {
		err = h.dispatchPackets(dispatchCtx, dispatch, link, request)
	} else {
		switch route {
		case RouteNode:
			switch {
			case nest:
				err = h.nest.Nest(dispatchCtx, NestRequest{
					InboundTag: request.InboundTag, AuthenticatedUser: request.Username,
					Host: targetHost(request.Target), Port: uint16(request.Target.Port), Source: source,
				}, linkConn)
			case service == ServiceCarrier:
				err = h.carrier.Handoff(dispatchCtx, CarrierRequest{
					InboundTag: request.InboundTag, AuthenticatedUser: request.Username, Source: source,
				}, linkConn)
			default:
				err = h.realm.ServeRealm(dispatchCtx, RealmRequest{
					InboundTag: request.InboundTag, AuthenticatedUser: request.Username,
					Service: service, Source: source,
				}, linkConn)
			}
			if err != nil {
				err = refusal{cause: err}
			}
		case RouteUserEgress, RouteNativePeer:
			err = h.dispatchUser(dispatchCtx, dispatch, linkConn, request)
		default:
			err = ErrInvalidRouteKind
		}
	}
	if err != nil && !expectedTermination(dispatchCtx, err) {
		h.reject(ctx, link, err)
	}
}

// dispatchNode decides what a RouteNode request becomes (12 §10.1-10.3). A
// user principal on a both inbound takes the user egress (RouteNativePeer).
// A node principal may name a reserved service, or another host:port that
// is the inner dial of protocol nesting (13 §6.2), over TCP; the service
// owner, or Nest, checks its class and the target. Anything else is
// refused: unknown accounts, UDP (the carrier and the realm channel are
// streams; inner UDP is 13 §6.3), malformed reserved targets, and ordinary
// targets when no Nest callback is installed.
//
// nest is true for a request that goes to Nest; service is then empty.
func (h *Handler) dispatchNode(request UserRequest) (route RouteKind, service string, nest bool, err error) {
	if h.principals == nil {
		return 0, "", false, ErrUnknownPrincipal
	}
	principal, ok := h.principals(request.InboundTag, request.Username)
	if !ok {
		return 0, "", false, ErrUnknownPrincipal
	}
	if principal.Class == realm.ClassUser {
		if request.Target.Network == xnet.Network_UDP && h.packetEgress == nil {
			return 0, "", false, ErrUnsupportedUDP
		}
		return RouteNativePeer, "", false, nil
	}
	if request.Target.Network != xnet.Network_TCP {
		return 0, "", false, ErrUnsupportedUDP
	}
	service, ok = reservedService(request.Target)
	if !ok {
		if h.nest == nil || reservedTarget(request.Target) || request.Target.Port == 0 {
			return 0, "", false, ErrTargetRefused
		}
		return RouteNode, "", true, nil
	}
	if service != ServiceCarrier && h.realm == nil {
		return 0, "", false, ErrServiceRefused
	}
	return RouteNode, service, false, nil
}

// targetHost is the host of a request target as the requester sent it.
func targetHost(target xnet.Destination) string {
	if target.Address == nil {
		return ""
	}
	if target.Address.Family().IsDomain() {
		return target.Address.Domain()
	}
	return target.Address.IP().String()
}

// refusal hides why a node request was refused: the peer and anything
// Xray reports to it see one fixed text, while errors.Is still finds the
// cause for counting and tests (12 §10.3).
type refusal struct{ cause error }

func (refusal) Error() string   { return "xraybridge: request refused" }
func (r refusal) Unwrap() error { return r.cause }

// requestTarget returns the destination Xray resolved for this request.
func requestTarget(ctx context.Context) (xnet.Destination, bool) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil {
		return xnet.Destination{}, false
	}
	target := outbounds[len(outbounds)-1].Target
	return target, target.IsValid()
}

// reservedHost reports whether target names a host under the reserved
// .xtier.invalid domain, compared case-insensitively and without a trailing
// dot. Reserved hosts exist only for node principals.
func reservedHost(target xnet.Destination) (string, bool) {
	if target.Address == nil || !target.Address.Family().IsDomain() {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(target.Address.Domain(), "."))
	if host == strings.TrimPrefix(ReservedTargetSuffix, ".") || strings.HasSuffix(host, ReservedTargetSuffix) {
		return host, true
	}
	return "", false
}

func reservedTarget(target xnet.Destination) bool {
	_, reserved := reservedHost(target)
	return reserved
}

// reservedService returns the service label of a well-formed reserved
// target: one label under ReservedTargetSuffix, on ReservedTargetPort.
func reservedService(target xnet.Destination) (string, bool) {
	host, reserved := reservedHost(target)
	if !reserved || target.Port != ReservedTargetPort {
		return "", false
	}
	label, ok := strings.CutSuffix(host, ReservedTargetSuffix)
	if !ok || label == "" || strings.Contains(label, ".") {
		return "", false
	}
	return label, true
}

func (h *Handler) requestFromContext(ctx context.Context) (RouteKind, UserRequest, netip.Addr, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return 0, UserRequest{}, netip.Addr{}, ErrUnknownInbound
	}
	route, ok := h.route(inbound.Tag)
	if !ok {
		return 0, UserRequest{}, netip.Addr{}, fmt.Errorf("%w: %q", ErrUnknownInbound, inbound.Tag)
	}
	if route != RouteNativePeer && (inbound.User == nil || strings.TrimSpace(inbound.User.Email) == "") {
		return 0, UserRequest{}, netip.Addr{}, ErrUnauthenticated
	}

	target, ok := requestTarget(ctx)
	if !ok {
		return 0, UserRequest{}, netip.Addr{}, ErrInvalidTarget
	}
	// A RouteNode request is decided once its principal is known: a user
	// principal on a both inbound keeps the packet egress, a node
	// principal is TCP-only (12 §10.3).
	if target.Network == xnet.Network_UDP && route != RouteNode {
		if h.packetEgress == nil {
			return 0, UserRequest{}, netip.Addr{}, ErrUnsupportedUDP
		}
	}
	if target.Network != xnet.Network_TCP && target.Network != xnet.Network_UDP {
		return 0, UserRequest{}, netip.Addr{}, fmt.Errorf("%w: network %s", ErrInvalidTarget, target.Network)
	}

	username := ""
	if inbound.User != nil {
		username = inbound.User.Email
	}
	return route, UserRequest{
		InboundTag: inbound.Tag,
		Username:   username,
		Target:     target,
	}, sourceAddr(inbound.Source), nil
}

// sourceAddr is the IP the inbound connection came from, or the zero Addr.
func sourceAddr(source xnet.Destination) netip.Addr {
	if !source.IsValid() || source.Address == nil || !source.Address.Family().IsIP() {
		return netip.Addr{}
	}
	address, ok := netip.AddrFromSlice(source.Address.IP())
	if !ok {
		return netip.Addr{}
	}
	return address.Unmap()
}

func (h *Handler) route(tag string) (RouteKind, bool) {
	if h.resolveRoute != nil {
		return h.resolveRoute(tag)
	}
	kind, ok := h.routes[tag]
	return kind, ok
}

func (h *Handler) begin(parent context.Context, linkConn net.Conn) (context.Context, *activeDispatch, func() bool, error) {
	ctx, cancel := context.WithCancel(parent)
	dispatch := &activeDispatch{
		cancel: cancel,
		conns:  []io.Closer{linkConn},
	}

	h.mu.Lock()
	switch h.state {
	case stateRunning:
		h.active[dispatch] = struct{}{}
		h.wg.Add(1)
		h.mu.Unlock()
		stopWatch := context.AfterFunc(ctx, dispatch.closeConnections)
		return ctx, dispatch, stopWatch, nil
	case stateClosing, stateClosed:
		h.mu.Unlock()
		dispatch.stop()
		return nil, nil, nil, ErrClosed
	default:
		h.mu.Unlock()
		dispatch.stop()
		return nil, nil, nil, ErrNotRunning
	}
}

func (h *Handler) finish(dispatch *activeDispatch, stopWatch func() bool) {
	if stopWatch != nil {
		stopWatch()
	}
	dispatch.stop()

	h.mu.Lock()
	delete(h.active, dispatch)
	h.mu.Unlock()
	h.wg.Done()
}

func (h *Handler) dispatchUser(ctx context.Context, dispatch *activeDispatch, linkConn net.Conn, request UserRequest) error {
	peerConn, err := h.userEgress.Dial(ctx, request)
	if err != nil {
		return fmt.Errorf("xraybridge: dial user egress: %w", err)
	}
	if peerConn == nil {
		return ErrNilConnection
	}
	if err := dispatch.addConnection(peerConn); err != nil {
		return err
	}
	return copyBidirectional(ctx, linkConn, peerConn)
}

func (h *Handler) reject(ctx context.Context, link *transport.Link, err error) {
	h.countRejection(ctx, err)
	session.SubmitOutboundErrorToOriginator(ctx, err)
	interruptLink(link)
}

// Rejection counts the requests refused on one inbound for one reason
// (12 §10.3). Reasons are fixed words; nothing from the request is kept.
type Rejection struct {
	InboundTag string
	Reason     string
	Count      uint64
}

type rejectionKey struct{ tag, reason string }

// maxRejectionKeys bounds the counter table; inbound tags come from the
// applied configuration, so it is only a backstop.
const maxRejectionKeys = 1024

var rejectionReasons = []struct {
	err    error
	reason string
}{
	{ErrUnknownPrincipal, "unknown_principal"},
	{ErrServiceRefused, "service_refused"},
	{ErrTargetRefused, "target_refused"},
	{ErrReservedTarget, "reserved_target"},
	{ErrUnsupportedUDP, "udp_unsupported"},
	{ErrAdmissionLimit, "admission_limit"},
	{ErrUnauthenticated, "unauthenticated"},
	{ErrUnknownInbound, "unknown_inbound"},
	{ErrInvalidTarget, "invalid_target"},
}

func (h *Handler) countRejection(ctx context.Context, err error) {
	reason := ""
	for _, candidate := range rejectionReasons {
		if errors.Is(err, candidate.err) {
			reason = candidate.reason
			break
		}
	}
	if reason == "" {
		return
	}
	tag := ""
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		tag = inbound.Tag
	}
	key := rejectionKey{tag: tag, reason: reason}
	h.rejectionsMu.Lock()
	defer h.rejectionsMu.Unlock()
	if h.rejections == nil {
		h.rejections = make(map[rejectionKey]uint64)
	}
	if _, known := h.rejections[key]; !known && len(h.rejections) >= maxRejectionKeys {
		key.tag = ""
	}
	h.rejections[key]++
}

// Rejections returns the refusal counters by inbound tag and reason,
// sorted by tag then reason.
func (h *Handler) Rejections() []Rejection {
	h.rejectionsMu.Lock()
	result := make([]Rejection, 0, len(h.rejections))
	for key, count := range h.rejections {
		result = append(result, Rejection{InboundTag: key.tag, Reason: key.reason, Count: count})
	}
	h.rejectionsMu.Unlock()
	slices.SortFunc(result, func(a, b Rejection) int {
		if c := strings.Compare(a.InboundTag, b.InboundTag); c != 0 {
			return c
		}
		return strings.Compare(a.Reason, b.Reason)
	})
	return result
}

func interruptLink(link *transport.Link) {
	if link == nil {
		return
	}
	if link.Reader != nil {
		interruptLinkObject(link.Reader, 0)
	}
	if link.Writer != nil {
		interruptLinkObject(link.Writer, 0)
	}
}

// Follow only public wrappers owned by this request. Inbound.Conn may be a
// shared protocol transport and must never be closed to interrupt one flow.
func interruptLinkObject(object any, depth int) {
	if object == nil || depth > 16 {
		return
	}
	switch wrapper := object.(type) {
	case *buf.TimeoutWrapperReader:
		interruptLinkObject(wrapper.Reader, depth+1)
	case *buf.BufferedReader:
		interruptLinkObject(wrapper.Reader, depth+1)
	case *buf.SingleReader:
		interruptLinkObject(wrapper.Reader, depth+1)
	case *buf.PacketReader:
		interruptLinkObject(wrapper.Reader, depth+1)
	case *dispatcher.SizeStatWriter:
		interruptLinkObject(wrapper.Writer, depth+1)
	case *buf.SequentialWriter:
		interruptLinkObject(wrapper.Writer, depth+1)
	case *buf.BufferToBytesWriter:
		interruptLinkObject(wrapper.Writer, depth+1)
	default:
		if interruptNativeReader(object, depth) {
			return
		}
		_ = common.Interrupt(object)
	}
}

// directionalLinkConn preserves Xray's directional stream lifecycle. The
// public cnc.Connection erases CloseWrite/CloseRead even though transport.Link
// exposes the two directions independently.
type directionalLinkConn struct {
	net.Conn
	link      *transport.Link
	writeOnce sync.Once
	readOnce  sync.Once
	writeErr  error
}

func newDirectionalLinkConn(conn net.Conn, link *transport.Link) *directionalLinkConn {
	return &directionalLinkConn{Conn: conn, link: link}
}

func (c *directionalLinkConn) Close() error {
	// cnc.Close only interrupts the outer Reader. Native SOCKS wraps its
	// socket in TimeoutWrapperReader, which erases Close/Interrupt. Follow
	// the request-owned public wrappers on both directions before joining.
	interruptLinkObject(c.link.Reader, 0)
	closeLinkOutput(c.link.Writer, 0)
	return c.Conn.Close()
}

func closeLinkOutput(writer any, depth int) {
	if writer == nil || depth > 16 {
		return
	}
	switch current := writer.(type) {
	case *dispatcher.SizeStatWriter:
		closeLinkOutput(current.Writer, depth+1)
	case *buf.BufferToBytesWriter:
		closeLinkOutput(current.Writer, depth+1)
	case *buf.SequentialWriter:
		closeLinkOutput(current.Writer, depth+1)
	default:
		// A pipe Writer.Close drains queued replies. Interrupt would discard
		// those bytes during an otherwise successful request completion.
		_ = common.Close(current)
	}
}

func (c *directionalLinkConn) CloseWrite() error {
	c.writeOnce.Do(func() {
		if handled, err := closeXrayLinkWriter(c.link.Writer); handled {
			c.writeErr = err
			return
		}
		// Some pinned Xray inbounds wrap the socket in a buf.Writer that
		// erases Close. A full link close is the only bounded fallback; a
		// successful no-op would strand the peer waiting for a FIN forever.
		// Keep the fallback observable so a future Xray writer shape cannot
		// turn a truncated stream into a reported clean EOF.
		c.writeErr = errors.Join(ErrHalfCloseUnsupported, c.Close())
	})
	return c.writeErr
}

func closeXrayLinkWriter(writer buf.Writer) (bool, error) {
	switch current := writer.(type) {
	case *dispatcher.SizeStatWriter:
		return closeXrayLinkWriter(current.Writer)
	case *buf.BufferToBytesWriter:
		return closeXrayIOWriter(current.Writer)
	case *buf.SequentialWriter:
		return closeXrayIOWriter(current.Writer)
	case interface{ CloseWrite() error }:
		return true, current.CloseWrite()
	case io.Closer:
		return true, current.Close()
	default:
		return false, nil
	}
}

func closeXrayIOWriter(writer io.Writer) (bool, error) {
	if closer, ok := writer.(interface{ CloseWrite() error }); ok {
		return true, closer.CloseWrite()
	}
	if closer, ok := writer.(io.Closer); ok {
		return true, closer.Close()
	}
	return false, nil
}

func (c *directionalLinkConn) CloseRead() error {
	c.readOnce.Do(func() { interruptLinkObject(c.link.Reader, 0) })
	return nil
}

func (d *activeDispatch) addConnection(conn io.Closer) error {
	if conn == nil {
		return ErrNilConnection
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = conn.Close()
		return ErrClosed
	}
	d.conns = append(d.conns, conn)
	d.mu.Unlock()
	return nil
}

func (d *activeDispatch) stop() {
	d.cancel()
	d.closeConnections()
}

func (d *activeDispatch) closeConnections() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	conns := append([]io.Closer(nil), d.conns...)
	d.conns = nil
	d.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
}

func copyBidirectional(ctx context.Context, left, right net.Conn) error {
	results := make(chan error, 2)
	copyOne := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if closeWriter, ok := dst.(interface{ CloseWrite() error }); ok {
				err = closeWriter.CloseWrite()
			}
		}
		results <- err
	}

	go copyOne(right, left)
	go copyOne(left, right)

	first := <-results
	if first != nil {
		_ = left.Close()
		_ = right.Close()
	}
	second := <-results

	if ctx.Err() != nil {
		return ctx.Err()
	}
	first = normalizeCopyError(first)
	second = normalizeCopyError(second)
	return errors.Join(first, second)
}

func normalizeCopyError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe), errors.Is(err, net.ErrClosed):
		return nil
	default:
		return err
	}
}

func expectedTermination(ctx context.Context, err error) bool {
	return ctx.Err() != nil || normalizeCopyError(err) == nil
}
