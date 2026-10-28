package rendradapter

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/rendr/v2"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// CarrierTarget is the request target a carrier stream names inside the Xray
// tunnel to a node inbound (12 §10.2). The .invalid top-level domain never
// resolves (RFC 6761), so a carrier that reaches a real egress by mistake
// fails instead of reaching a host. It must equal xraybridge.CarrierTarget.
const CarrierTarget = "carrier.xtier.invalid:1"

const (
	xrayStreamFactory = "xray-stream"
	carrierTarget     = CarrierTarget
	openVersion       = 1
	openNetworkTCP    = 1
	// openFlagExit marks a business OPEN that carries a hand-off sequence
	// after its host (Destination.Exit).
	openFlagExit = 1
	// maxExitNodeID bounds one node of a hand-off sequence on the wire; a
	// canonical NodeID is far shorter.
	maxExitNodeID                                = 128
	maxTargetHost                                = 253
	maxOpenError                                 = 1024
	openHandshakeTimeout                         = 15 * time.Second
	ackWriteTimeout                              = time.Second
	runtimeCloseTimeout                          = 5 * time.Second
	maxClaimField                                = 1024
	maxConcurrentRuntimeRendrWriteHalfCallbacks  = 24
	maxConcurrentRuntimeRendrCloseCallbacks      = 24
	maxConcurrentLiveRendrWriteHalfCallbacks     = 16
	maxConcurrentRetiringRendrWriteHalfCallbacks = 32
	maxConcurrentLiveRendrCloseCallbacks         = 16
	maxConcurrentRetiringRendrCloseCallbacks     = 32

	// carrierDialTimeout bounds one lane factory call inside Rendr.
	carrierDialTimeout = 20 * time.Second
	// sessionLinger bounds the background delivery of a gracefully closed
	// session before Rendr resets it.
	sessionLinger = 10 * time.Second
	// sessionNoPathGrace is how long a session waits for a carrier after
	// its last one died. A carrier dies DeadMax (4 s) into an outage, so
	// Rendr's 15 s default ends a session 19 s into one; a 30 s outage
	// must not (13 §9.5, 15 fault/outage-30s), with room for the redial
	// backoff and handshake after it. The passive side then keeps a
	// session NoPathGrace + PingIdle + DeadMax + 5 s = 59 s, still under
	// every tunnel's idle timeout (xrayconfig.MinCarrierIdle, 60 s).
	sessionNoPathGrace = 40 * time.Second

	// The OPEN metadata names X-Tier's in-band session protocol. It carries
	// no destination: the business OPEN is written in-band only after Rendr
	// bound the session to its terminal runtime.
	streamSessionMetadata = "xtier-stream/1"
	packetSessionMetadata = "xtier-packet/1"

	// CertifiedConcurrentStreams is the regression-qualified load carried by
	// one peer.
	CertifiedConcurrentStreams = 256
	// MaxClientSessions and MaxAcceptedSessions partition admission by trust
	// direction so remote accepted traffic cannot starve local client dials.
	MaxClientSessions   = CertifiedConcurrentStreams
	MaxAcceptedSessions = 512
	// MaxActiveSessions is the derived maximum after both independently
	// enforced direction caps are full.
	MaxActiveSessions = MaxClientSessions + MaxAcceptedSessions
)

// Rendr application reject and abort codes (Rendr reserves values below 256).
// Messages are fixed protocol text: no cause.Error() is ever sent.
const (
	rejectInvalidRequest uint32 = 0x7800 + iota
	rejectCapacity
	rejectOrigin
	rejectUnsupported
	rejectDuplicateOpen
)

const (
	abortRevoked rendr.AbortCode = 0x7880 + iota
	abortProtocol
)

func rejectMessage(code uint32) string {
	switch code {
	case rejectInvalidRequest:
		return "invalid request"
	case rejectCapacity:
		return "capacity"
	case rejectOrigin:
		return "origin unavailable"
	case rejectUnsupported:
		return "unsupported session"
	case rejectDuplicateOpen:
		return "carrier already admitted a session"
	default:
		return "rejected"
	}
}

// runtimeConfig is the Rendr v2 configuration of an X-Tier runtime. Both
// directions use it, so a session's packet limit is exactly MaxPacketPayload
// plus X-Tier's one-byte frame type.
func runtimeConfig() rendr.Config {
	return rendr.Config{
		NoPathGrace:           sessionNoPathGrace,
		DialTimeout:           carrierDialTimeout,
		Linger:                sessionLinger,
		MaxCarriersPerSession: MaxGroupLeaves,
		// Probe carriers are refused on X-Tier lanes; never wait for them.
		Probe:  rendr.ProbePolicy{DialWait: -1},
		Packet: rendr.PacketPolicy{MaxPayload: MaxPacketPayload + packetHeader},
	}
}

// Closing a Rendr v2 session never blocks, but test fakes and unowned
// net.Conn values may. Live and retiring process lanes keep any number of
// old generations from consuming the live lane. Unowned net.Conn values
// bypass these adapter budgets.
var (
	liveRendrWriteHalfCallbacks     = make(chan struct{}, maxConcurrentLiveRendrWriteHalfCallbacks)
	retiringRendrWriteHalfCallbacks = make(chan struct{}, maxConcurrentRetiringRendrWriteHalfCallbacks)
	liveRendrCloseCallbacks         = make(chan struct{}, maxConcurrentLiveRendrCloseCallbacks)
	retiringRendrCloseCallbacks     = make(chan struct{}, maxConcurrentRetiringRendrCloseCallbacks)
)

const (
	RuntimeStatusErrorCanceled          = "operation_canceled"
	RuntimeStatusErrorCarrier           = "carrier_failure"
	RuntimeStatusErrorHandshakeTimeout  = "handshake_timeout"
	RuntimeStatusErrorProtocol          = "protocol_failure"
	RuntimeStatusErrorEgressUnavailable = "egress_unavailable"
	RuntimeStatusErrorEgressTimeout     = "egress_timeout"
	RuntimeStatusErrorStream            = "stream_failure"
	RuntimeStatusErrorInternal          = "internal_failure"
)

type runtimeErrorCategory uint8

const (
	runtimeErrorInternal runtimeErrorCategory = iota
	runtimeErrorCanceled
	runtimeErrorCarrier
	runtimeErrorHandshakeTimeout
	runtimeErrorProtocol
	runtimeErrorEgressUnavailable
	runtimeErrorEgressTimeout
	runtimeErrorStream
)

type ackCode byte

const (
	ackOK ackCode = iota
	ackInvalidRequest
	ackEgressUnavailable
	ackEgressTimeout
	ackSessionFailure
)

var (
	openMagic = [4]byte{'X', 'T', 'O', '1'}
	ackMagic  = [4]byte{'X', 'T', 'A', '1'}

	ErrHalfCloseUnsupported   = errors.New("rendradapter: directional half-close is unsupported")
	ErrSessionCapacity        = errors.New("rendradapter: active session capacity reached")
	ErrShutdownIncomplete     = errors.New("rendradapter: runtime shutdown incomplete")
	ErrRevocationIncomplete   = errors.New("rendradapter: origin revocation incomplete")
	errInvalidAck             = errors.New("rendradapter: invalid egress acknowledgement")
	errTerminalInvalidRequest = errors.New("rendradapter: terminal rejected session request")
	errTerminalUnavailable    = errors.New("rendradapter: terminal egress unavailable")
	errTerminalTimeout        = errors.New("rendradapter: terminal egress timeout")
	errTerminalSessionFailure = errors.New("rendradapter: terminal session failed")
)

type categorizedError struct {
	category runtimeErrorCategory
	cause    error
}

func (e *categorizedError) Error() string { return e.cause.Error() }
func (e *categorizedError) Unwrap() error { return e.cause }

// StreamDialer opens one ordered carrier stream through a logical Xray peer
// outbound tag. innerTarget is X-Tier-owned and must not be user-controlled.
type StreamDialer func(ctx context.Context, peerTag, innerTarget string) (net.Conn, error)

// OriginClaim is the Xray bearer claim bound to the initial carrier path:
// Xray authenticated the account, and that is the only proof there is. The
// account resolves to a realm principal (12 §9.3): which realm and tier, never
// which node. Only realm and grant principals may carry; the terminal
// re-checks the principal against the current principal table before every
// egress dial, so a claim outlives neither its epoch nor its class.
const OriginAssuranceXrayBearer = "xray_bearer"

type OriginClaim struct {
	Assurance string
	// Principal is what the account resolved to when the carrier was
	// admitted. It names a realm and tier, not a source node.
	Principal realm.Principal
	// InboundTag is the logical tag of the node inbound that admitted the
	// carrier.
	InboundTag string
	// PrincipalHandle is the account handle Xray authenticated. It must be
	// Principal.Handle(): a claim cannot pair one account with another
	// account's principal.
	PrincipalHandle string
	// KeyFingerprint is the public fingerprint of the realm key the account
	// was derived from (11 §3.4). The handle names realm and epoch only;
	// when the key of an epoch is replaced (11 §10.5 rule 6) the fingerprint
	// is what ends the claim. It is not secret.
	KeyFingerprint string
}

func (c OriginClaim) Validate() error {
	if c.Assurance != OriginAssuranceXrayBearer {
		return errors.New("rendradapter: unsupported origin assurance")
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "inbound tag", value: c.InboundTag},
		{name: "principal", value: c.PrincipalHandle},
	} {
		if field.value == "" || len(field.value) > maxClaimField || strings.TrimSpace(field.value) != field.value || strings.ContainsAny(field.value, "\x00\r\n") {
			return fmt.Errorf("rendradapter: invalid %s claim", field.name)
		}
	}
	if len(c.KeyFingerprint) > maxClaimField || strings.TrimSpace(c.KeyFingerprint) != c.KeyFingerprint || strings.ContainsAny(c.KeyFingerprint, "\x00\r\n") {
		return errors.New("rendradapter: invalid key fingerprint claim")
	}
	if c.Principal.Class != realm.ClassRealm && c.Principal.Class != realm.ClassGrant {
		return errors.New("rendradapter: origin principal may not carry")
	}
	if handle, err := c.Principal.Handle(); err != nil || handle != c.PrincipalHandle {
		return errors.New("rendradapter: invalid principal claim")
	}
	return nil
}

// FlowClaim binds an origin to one Rendr session: FlowID is the Rendr v2
// SessionID and PeerInstanceID the dialer Runtime's bound InstanceID.
type FlowClaim struct {
	Origin         OriginClaim
	FlowID         [16]byte
	PeerInstanceID PeerInstanceID
}

type PeerInstanceID [16]byte

func (c FlowClaim) Validate() error {
	if err := c.Origin.Validate(); err != nil {
		return err
	}
	if c.FlowID == ([16]byte{}) {
		return errors.New("rendradapter: invalid flow claim ID")
	}
	if c.PeerInstanceID == (PeerInstanceID{}) {
		return errors.New("rendradapter: invalid flow peer instance ID")
	}
	return nil
}

type EgressRequest struct {
	Claim       FlowClaim
	Destination Destination
}

func (r EgressRequest) Validate() error {
	if err := r.Claim.Validate(); err != nil {
		return err
	}
	return r.Destination.Validate()
}

// EgressDialer opens the final TCP connection on the accepting node. The
// destination remains a domain until this callback, so the terminal node owns
// resolution and authorization before handing a frozen literal to its dialer.
// An error wrapping ErrRefused ends the session without an acknowledgement.
type EgressDialer func(ctx context.Context, request EgressRequest) (net.Conn, error)

// ErrRefused, wrapped by an egress dialer's error, refuses a session the way
// a refused carrier is closed (12 §10.3): no acknowledgement is written and
// the session is reset, so the dialer learns nothing about why. A hand-off
// the hand-off rules refuse ends this way; an egress that merely failed
// still answers egress unavailable.
var ErrRefused = errors.New("rendradapter: session refused")

// TerminalAnswered reports whether err, returned by a dial, came after the
// session's terminal acknowledged the business OPEN with a refusal of its
// egress (unavailable, timeout, invalid request, session failure): the
// terminal took the session and could not complete it, rather than
// resetting it unanswered. A nil err also counts as answered.
func TerminalAnswered(err error) bool {
	return err == nil || errors.Is(err, errTerminalUnavailable) || errors.Is(err, errTerminalTimeout) ||
		errors.Is(err, errTerminalInvalidRequest) || errors.Is(err, errTerminalSessionFailure)
}

// MaxExitHops bounds Destination.Exit: a hand-off sequence is the tail of a
// route path, which has at most settings.HardMaxPathHops hops.
const MaxExitHops = 10

// Destination is what a business OPEN asks the session's terminal for: the
// host and port the flow leaves to and, for a via-forward hand-off
// (13 §8.2), the nodes the terminal is to carry it through first.
type Destination struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
	// Exit is optional. Empty, the terminal is the exit and dials Host
	// itself. Set, the terminal ends this session and starts one of its
	// own through Exit in order, with its own authority, but only when the
	// hand-off rules of 12 §10.2 hold for the principal that carried the
	// session there; Host and Port then leave at the last node of Exit.
	// The dialer's Exit is a request the terminal checks, never an
	// authority.
	Exit []identity.NodeID `json:"exit,omitempty"`
}

func (d Destination) Validate() error {
	if d.Host == "" || len(d.Host) > maxTargetHost || strings.ContainsAny(d.Host, "\x00\r\n") {
		return errors.New("rendradapter: invalid target host")
	}
	if d.Port == 0 {
		return errors.New("rendradapter: invalid target port")
	}
	if len(d.Exit) > MaxExitHops {
		return errors.New("rendradapter: hand-off sequence too long")
	}
	for index, node := range d.Exit {
		if _, err := identity.ParseNodeID(string(node)); err != nil {
			return errors.New("rendradapter: invalid hand-off node")
		}
		if slices.Contains(d.Exit[:index], node) {
			return errors.New("rendradapter: hand-off node repeated")
		}
	}
	return nil
}

// Handoff reports a destination that asks its terminal to hand off.
func (d Destination) Handoff() bool { return len(d.Exit) > 0 }

func (d Destination) Address() string {
	return net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
}

type RuntimeStatus struct {
	State          string `json:"state"`
	ActiveClient   int64  `json:"active_client_sessions"`
	ActiveAccepted int64  `json:"active_accepted_sessions"`
	// ReservedAccepted counted NodeSession ingress reservations. They are
	// gone; it stays zero until the status contract drops it.
	ReservedAccepted int64  `json:"reserved_accepted_sessions"`
	PendingCleanup   int64  `json:"pending_cleanup_tasks"`
	AcceptedFlowIDs  int    `json:"accepted_flow_ids"`
	TotalClient      uint64 `json:"total_client_sessions"`
	TotalAccepted    uint64 `json:"total_accepted_sessions"`
	RejectedClient   uint64 `json:"rejected_client_sessions"`
	RejectedAccepted uint64 `json:"rejected_accepted_sessions"`
	// LastError is empty or one of the RuntimeStatusError constants. It never
	// contains an underlying transport, target, or credential-bearing error.
	LastError        string    `json:"last_error,omitempty"`
	ObservedAt       time.Time `json:"observed_at"`
	StreamFactory    string    `json:"stream_factory"`
	StreamCarrier    string    `json:"stream_carrier"`
	MobilityMode     string    `json:"mobility_mode"`
	EndpointOwned    bool      `json:"endpoint_owned"`
	PacketSupported  bool      `json:"packet_supported"`
	PacketMaxPayload int       `json:"packet_max_payload,omitempty"`
	InstanceID       string    `json:"instance_id,omitempty"`
	InstanceIDSource string    `json:"instance_id_source,omitempty"`

	// PacketsDroppedOversizeUpload and PacketsDroppedOversizeDownload count
	// the datagrams above PacketMaxPayload this runtime dropped whole since
	// it started (13 §9.6): a user's, which the inbound bridge dropped before
	// it entered a packet session, and a destination's reply at a terminal.
	// The sessions and the association carry on.
	PacketsDroppedOversizeUpload   uint64 `json:"packets_dropped_oversize_upload"`
	PacketsDroppedOversizeDownload uint64 `json:"packets_dropped_oversize_download"`
}

// Runtime owns exactly one rendr.Runtime for one xtierd process.
type Runtime struct {
	observedMu sync.Mutex
	observed   map[string]observedSession
	ctx        context.Context
	cancel     context.CancelFunc
	rt         *rendr.Runtime

	// Every admitted carrier has its own push-only Rendr Listener (see
	// carrierIngress); pendingIngress counts carriers whose claim was not
	// consumed by a session yet.
	ingressMu      sync.Mutex
	ingresses      map[*carrierIngress]struct{}
	pendingIngress int

	// accepted records every confirmed passive session with the origin
	// claim it was admitted under, so RevokeOrigins can end exactly the
	// sessions of a principal that lost its authority.
	acceptedMu sync.Mutex
	accepted   map[*acceptedSession]struct{}

	dialMu             sync.RWMutex
	streamDialer       StreamDialer
	egressDialer       EgressDialer
	packetEgressDialer PacketEgressDialer

	activeClient     atomic.Int64
	activeAccepted   atomic.Int64
	totalClient      atomic.Uint64
	totalAccepted    atomic.Uint64
	rejectedClient   atomic.Uint64
	rejectedAccepted atomic.Uint64
	// oversize counts the datagrams dropped for exceeding MaxPacketPayload,
	// per direction (13 §9.6).
	oversize packetDrops

	errMu     sync.RWMutex
	lastError string

	clientsMu               sync.Mutex
	clients                 map[applicationSession]struct{}
	clientsWG               sync.WaitGroup
	dialWG                  sync.WaitGroup
	admissionMu             sync.Mutex
	activeSessions          int64
	sessionsDrained         bool
	sessionsClosed          chan struct{}
	sessionCloseWG          sync.WaitGroup
	pendingCleanup          atomic.Int64
	closing                 atomic.Bool
	acceptFailed            atomic.Bool
	rendrWriteHalfCallbacks chan struct{}
	rendrCloseCallbacks     chan struct{}
	handshakeTimeout        time.Duration

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
	closeErr  error
}

// NewRuntime starts one Rendr v2 Runtime. ctx bounds the adapter's lifetime;
// cancelling it behaves like BeginClose for new work.
func NewRuntime(ctx context.Context) (*Runtime, error) {
	if ctx == nil {
		return nil, errors.New("rendradapter: nil runtime context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rr, err := rendr.NewRuntime(runtimeConfig())
	if err != nil {
		return nil, err
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	r := &Runtime{
		ctx:                     runtimeCtx,
		cancel:                  cancel,
		rt:                      rr,
		closed:                  make(chan struct{}),
		clients:                 make(map[applicationSession]struct{}),
		sessionsClosed:          make(chan struct{}),
		rendrWriteHalfCallbacks: make(chan struct{}, maxConcurrentRuntimeRendrWriteHalfCallbacks),
		rendrCloseCallbacks:     make(chan struct{}, maxConcurrentRuntimeRendrCloseCallbacks),
		handshakeTimeout:        openHandshakeTimeout,
		ingresses:               make(map[*carrierIngress]struct{}),
	}
	return r, nil
}

func (r *Runtime) SetDialers(stream StreamDialer, egress EgressDialer) error {
	if r == nil {
		return errors.New("rendradapter: nil runtime")
	}
	if stream == nil || egress == nil {
		return errors.New("rendradapter: both stream and egress dialers are required")
	}
	if r.closing.Load() {
		return net.ErrClosed
	}
	r.dialMu.Lock()
	defer r.dialMu.Unlock()
	if r.closing.Load() {
		return net.ErrClosed
	}
	r.streamDialer = stream
	r.egressDialer = egress
	return nil
}

// InjectCarrier transfers one authenticated, decrypted Xray stream and its
// local bearer claim to Rendr through the carrier's own Listener. The claim
// can admit at most one session. Ownership of conn transfers only after a
// successful return.
func (r *Runtime) InjectCarrier(ctx context.Context, claim OriginClaim, conn net.Conn) error {
	if r == nil || r.rt == nil {
		return errors.New("rendradapter: runtime unavailable")
	}
	if ctx == nil {
		return errors.New("rendradapter: nil carrier context")
	}
	if err := claim.Validate(); err != nil {
		return err
	}
	if conn == nil {
		return errors.New("rendradapter: nil carrier connection")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ingress, err := r.admitCarrier(claim)
	if err != nil {
		return err
	}
	return ingress.handle(conn)
}

func (r *Runtime) Dial(ctx context.Context, peerTag string, target Destination) (net.Conn, error) {
	return r.DialWithCarrier(ctx, peerTag, target, nil)
}

// dialedSession is the part of *rendr.Conn and *rendr.PacketConn the dial
// path needs before X-Tier's business OPEN.
type dialedSession interface {
	io.Closer
	SetDeadline(time.Time) error
	PeerInstance() rendr.InstanceID
}

// flowDial is one logical flow's dial state shared by stream and packet
// sessions: the caller-bounded dial context, the authority that outlives the
// dial (binding authorities and the runtime), and the lane gate.
type flowDial struct {
	dialCtx           context.Context
	cancelDial        func()
	openCtx           context.Context
	cancelOpen        context.CancelCauseFunc
	authority         context.Context
	cancelAuthority   func()
	stopRuntimeCancel func() bool
	gate              *laneGate
	cfg               rendr.PeerConfig
	mode              rendr.Mode
}

func (f *flowDial) abandon() {
	f.stopRuntimeCancel()
	f.cancelOpen(nil)
	f.cancelDial()
	f.cancelAuthority()
	if f.gate != nil {
		f.gate.retire()
	}
}

func (r *Runtime) prepareFlow(ctx context.Context, peerTag string, binding *CarrierBinding) (*flowDial, error) {
	f := &flowDial{}
	f.dialCtx, f.cancelDial = carrierAuthority(ctx, binding)
	f.authority, f.cancelAuthority = carrierAuthority(r.ctx, binding)
	f.stopRuntimeCancel = context.AfterFunc(r.ctx, f.cancelDial)
	f.openCtx, f.cancelOpen = context.WithCancelCause(f.dialCtx)
	cfg, mode, gate, err := r.peerConfig(peerTag, binding, f.authority)
	if err != nil {
		f.abandon()
		return nil, err
	}
	gate.failOpen = func(err error) { f.cancelOpen(fmt.Errorf("%w: %w", errEveryLaneFailed, err)) }
	f.cfg, f.mode, f.gate = cfg, mode, gate
	return f, nil
}

// errEveryLaneFailed ends an opening dial whose every lane failed.
var errEveryLaneFailed = errors.New("rendradapter: every carrier lane failed")

// opened ends the flow's opening phase after Rendr's Dial returned. The
// opening context bounds only that Dial.
func (f *flowDial) opened(dialErr error) error {
	f.gate.opened()
	cause := context.Cause(f.openCtx)
	f.cancelOpen(nil)
	if dialErr != nil && errors.Is(cause, errEveryLaneFailed) && f.dialCtx.Err() == nil {
		return cause
	}
	return dialErr
}

// openPeer creates the flow's own Peer. Callers close it as soon as Dial
// returns: the session keeps redialling from its factory snapshot, carriers
// are never shared between flows, and no health-layer probing outlives the
// dial.
func (r *Runtime) openPeer(f *flowDial) (*rendr.Peer, error) {
	return r.rt.NewPeer(f.cfg)
}

func (r *Runtime) DialWithCarrier(ctx context.Context, peerTag string, target Destination, binding *CarrierBinding) (_ net.Conn, resultErr error) {
	releaseBinding := carrierRelease(binding)
	frozen, freezeErr := cloneCarrierGroup(binding)
	if freezeErr != nil {
		releaseBinding()
		return nil, freezeErr
	}
	binding = frozen
	defer func() {
		if resultErr != nil {
			releaseBinding()
		}
	}()
	if r == nil || r.rt == nil {
		return nil, errors.New("rendradapter: runtime unavailable")
	}
	if ctx == nil {
		return nil, errors.New("rendradapter: nil dial context")
	}
	if peerTag == "" {
		return nil, errors.New("rendradapter: peer tag required")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if err := r.beginClientAttempt(); err != nil {
		return nil, err
	}
	applicationOwned := true
	defer func() {
		r.dialWG.Done()
		if applicationOwned {
			r.finishSession(&r.activeClient)
		}
	}()
	flow, err := r.prepareFlow(ctx, peerTag, binding)
	if err != nil {
		return nil, err
	}
	flowOwned := true
	defer func() {
		if flowOwned {
			flow.abandon()
		}
	}()
	peer, err := r.openPeer(flow)
	if err != nil {
		r.recordError(runtimeErrorInternal)
		return nil, err
	}
	conn, err := peer.Dial(flow.openCtx, rendr.DialOptions{Mode: flow.mode, Metadata: []byte(streamSessionMetadata)})
	_ = peer.Close()
	err = flow.opened(err)
	if err != nil {
		r.recordError(classifyRendrDialError(err))
		return nil, err
	}
	var interruptOnce sync.Once
	interrupt := func() {
		interruptOnce.Do(func() { r.scheduleSessionAbort(conn, abortProtocol) })
	}
	if err := r.openSession(flow.dialCtx, conn, target, interrupt); err != nil {
		interrupt()
		r.recordError(categoryOf(err))
		return nil, err
	}
	tracked := &trackedConn{Conn: conn, rendrOwner: r, flow: flow.authority, applicationDone: make(chan struct{}), done: make(chan struct{})}
	forget := func() {}
	tracked.release = func() { flow.abandon(); forget(); releaseBinding(); r.releaseClient(tracked) }
	tracked.finishApplication = func() { r.finishSession(&r.activeClient) }
	tracked.interruptApplication = func() {
		flow.stopRuntimeCancel()
		flow.cancelDial()
		r.scheduleSessionAbort(conn, abortRevoked)
	}
	r.admissionMu.Lock()
	r.clientsMu.Lock()
	if r.closing.Load() {
		r.clientsMu.Unlock()
		r.admissionMu.Unlock()
		interrupt()
		return nil, net.ErrClosed
	}
	forget = r.observe("client", conn, labelOf(binding))
	r.clients[tracked] = struct{}{}
	r.clientsWG.Add(1)
	r.totalClient.Add(1)
	applicationOwned = false
	flowOwned = false
	r.clientsMu.Unlock()
	r.admissionMu.Unlock()
	go watchFlow(flow, tracked, tracked.done)
	return tracked, nil
}

// watchFlow ends a dialled application session with its dial context. A
// revoked authority or a closing runtime aborts the session; a caller
// cancellation closes it gracefully.
func watchFlow(flow *flowDial, session applicationSession, done <-chan struct{}) {
	select {
	case <-flow.dialCtx.Done():
		if flow.authority.Err() != nil {
			session.revokeApplicationIO()
		}
		_ = session.Close()
	case <-done:
	}
}

func (r *Runtime) beginClientAttempt() error {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	if r.closing.Load() {
		return net.ErrClosed
	}
	if r.activeClient.Load() >= MaxClientSessions {
		r.rejectedClient.Add(1)
		return ErrSessionCapacity
	}
	r.dialWG.Add(1)
	r.activeSessions++
	r.activeClient.Add(1)
	return nil
}

func (r *Runtime) openSession(ctx context.Context, conn net.Conn, target Destination, interrupts ...func()) error {
	if r.handshakeTimeout <= 0 {
		return categorized(runtimeErrorInternal, errors.New("rendradapter: invalid handshake timeout"))
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, r.handshakeTimeout)
	defer cancel()
	interrupt := func() { r.scheduleSessionConnInterrupt(conn, nil) }
	if len(interrupts) > 0 && interrupts[0] != nil {
		interrupt = interrupts[0]
	}
	watcher := watchConnectionCancellation(handshakeCtx, r.ctx, interrupt)
	defer watcher.Stop()

	err := writeOpen(conn, target)
	if err == nil {
		err = readAck(conn)
	}
	if err == nil {
		err = watcher.Commit()
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return categorized(runtimeErrorCanceled, ctxErr)
	}
	if r.ctx.Err() != nil {
		return categorized(runtimeErrorCanceled, net.ErrClosed)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(handshakeCtx.Err(), context.DeadlineExceeded) {
		return categorized(runtimeErrorHandshakeTimeout, fmt.Errorf("rendradapter: opening terminal session: %w", errors.Join(err, handshakeCtx.Err())))
	}
	return categorized(classifyOpenError(err), err)
}

type cancellationWatcherState uint8

const (
	cancellationPending cancellationWatcherState = iota
	cancellationCommitted
	cancellationFailed
)

type connectionCancellationWatcher struct {
	ctx        context.Context
	runtimeCtx context.Context
	interrupt  func()
	stop       chan struct{}
	done       chan struct{}
	stopOnce   sync.Once

	mu    sync.Mutex
	state cancellationWatcherState
	cause error
}

func watchConnectionCancellation(ctx, runtimeCtx context.Context, interrupt func()) *connectionCancellationWatcher {
	if ctx == nil {
		ctx = context.Background()
	}
	watcher := &connectionCancellationWatcher{
		ctx: ctx, runtimeCtx: runtimeCtx, interrupt: interrupt,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	var runtimeDone <-chan struct{}
	if runtimeCtx != nil {
		runtimeDone = runtimeCtx.Done()
	}
	go func() {
		defer close(watcher.done)
		select {
		case <-ctx.Done():
			watcher.fail(context.Cause(ctx))
		case <-runtimeDone:
			watcher.fail(net.ErrClosed)
		case <-watcher.stop:
		}
	}()
	return watcher
}

func (w *connectionCancellationWatcher) Commit() error {
	if w == nil {
		return context.Canceled
	}
	interrupt := false
	w.mu.Lock()
	switch w.state {
	case cancellationFailed:
		// The watcher already owns the failure and interruption.
	case cancellationCommitted:
		w.mu.Unlock()
		w.Stop()
		return nil
	default:
		if cause := w.currentCause(); cause != nil {
			w.state = cancellationFailed
			w.cause = cause
			interrupt = true
		} else {
			w.state = cancellationCommitted
		}
	}
	cause := w.cause
	w.mu.Unlock()
	if interrupt && w.interrupt != nil {
		w.interrupt()
	}
	w.Stop()
	return cause
}

func (w *connectionCancellationWatcher) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() { close(w.stop) })
	<-w.done
}

func (w *connectionCancellationWatcher) fail(cause error) {
	if cause == nil {
		cause = context.Canceled
	}
	interrupt := false
	w.mu.Lock()
	if w.state == cancellationPending {
		w.state = cancellationFailed
		w.cause = cause
		interrupt = true
	}
	w.mu.Unlock()
	if interrupt && w.interrupt != nil {
		w.interrupt()
	}
}

func (w *connectionCancellationWatcher) currentCause() error {
	if cause := context.Cause(w.ctx); cause != nil {
		return cause
	}
	if deadline, ok := w.ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if w.runtimeCtx != nil && context.Cause(w.runtimeCtx) != nil {
		return net.ErrClosed
	}
	return nil
}

func (w *connectionCancellationWatcher) Cause() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cause
}

func (r *Runtime) releaseClient(conn applicationSession) {
	released := false
	r.clientsMu.Lock()
	if _, ok := r.clients[conn]; ok {
		delete(r.clients, conn)
		released = true
	}
	r.clientsMu.Unlock()
	if released {
		r.clientsWG.Done()
	}
}

func (r *Runtime) Status() RuntimeStatus {
	if r == nil {
		return RuntimeStatus{State: "unavailable", ObservedAt: time.Now().UTC()}
	}
	state := "running"
	select {
	case <-r.closed:
		state = "stopped"
	default:
		if r.closing.Load() {
			state = "stopping"
		}
	}
	if state == "running" && r.acceptFailed.Load() {
		state = "failed"
	}
	r.errMu.RLock()
	lastError := r.lastError
	r.errMu.RUnlock()
	flows := r.acceptedFlowCount()
	r.dialMu.RLock()
	packetSupported := r.packetEgressDialer != nil
	r.dialMu.RUnlock()
	packetMax := 0
	if packetSupported {
		packetMax = MaxPacketPayload
	}
	return RuntimeStatus{
		State:            state,
		ActiveClient:     r.activeClient.Load(),
		ActiveAccepted:   r.activeAccepted.Load(),
		PendingCleanup:   r.pendingCleanup.Load(),
		AcceptedFlowIDs:  flows,
		TotalClient:      r.totalClient.Load(),
		TotalAccepted:    r.totalAccepted.Load(),
		RejectedClient:   r.rejectedClient.Load(),
		RejectedAccepted: r.rejectedAccepted.Load(),
		LastError:        lastError,
		ObservedAt:       time.Now().UTC(),
		StreamFactory:    xrayStreamFactory,
		StreamCarrier:    "unknown",
		MobilityMode:     "redial_attach",
		EndpointOwned:    false,
		PacketSupported:  packetSupported,
		PacketMaxPayload: packetMax,
		InstanceID:       runtimeInstanceText(r.rt),
		InstanceIDSource: "rendr_runtime",

		PacketsDroppedOversizeUpload:   r.oversize.upload.Load(),
		PacketsDroppedOversizeDownload: r.oversize.download.Load(),
	}
}

func runtimeInstanceText(runtime *rendr.Runtime) string {
	if runtime == nil {
		return ""
	}
	id := runtime.InstanceID()
	if id.IsZero() {
		return ""
	}
	return hex.EncodeToString(id[:])
}

// LocalInstanceID is available before any leaf factory/session executes. It
// reports the owned Rendr Runtime's public immutable identity, not an app ID or
// a value learned from a peer. A closed runtime cannot authorize a new binding.
func (r *Runtime) LocalInstanceID() (rendr.InstanceID, error) {
	if r == nil || r.rt == nil || r.closing.Load() {
		return rendr.InstanceID{}, net.ErrClosed
	}
	id := r.rt.InstanceID()
	if id.IsZero() {
		return id, net.ErrClosed
	}
	return id, nil
}

func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), runtimeCloseTimeout)
	defer cancel()
	return r.CloseContext(ctx)
}

// CloseContext starts shutdown exactly once and bounds only the caller's wait.
// The shutdown goroutine remains responsible for joining every owned worker if
// a broken transport violates net.Conn's prompt-Close contract.
func (r *Runtime) CloseContext(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(ErrShutdownIncomplete, errors.New("rendradapter: nil shutdown context"))
	}
	r.beginClose()
	select {
	case <-r.closed:
		return r.closeErr
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}

// BeginClose synchronously publishes cancellation to every session owned by
// this runtime. Callers may then finish the bounded join through CloseContext.
func (r *Runtime) BeginClose() {
	if r != nil {
		r.beginClose()
	}
}

// RevokeContext waits only for application sessions owned by this runtime to
// stop carrying data. Listener and transport retirement continues under the
// ordinary CloseContext lifecycle and is intentionally not part of this
// authorization barrier.
func (r *Runtime) RevokeContext(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(ErrShutdownIncomplete, errors.New("rendradapter: nil revocation context"))
	}
	r.beginClose()
	select {
	case <-r.sessionsClosed:
		return nil
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}

// ForceClose repeats all non-blocking cancellation and close signals without
// waiting for a misbehaving transport. It cannot kill a Go goroutine, so an
// incomplete result remains explicit to the daemon shutdown boundary.
func (r *Runtime) ForceClose() error {
	if r == nil {
		return nil
	}
	r.beginClose()
	r.forceUnblock()
	select {
	case <-r.closed:
		return r.closeErr
	default:
		return ErrShutdownIncomplete
	}
}

func (r *Runtime) beginClose() {
	r.closeOnce.Do(func() {
		r.closing.Store(true)
		r.admissionMu.Lock()
		if r.cancel != nil {
			r.cancel()
		}
		r.closeSessionsIfDrainedLocked()
		r.admissionMu.Unlock()
		// Barrier: an admission that observed closing == false has finished
		// its WaitGroup accounting before shutdown starts waiting.
		r.ingressMu.Lock()
		r.ingressMu.Unlock()
		r.revokeClientSessions()
		r.closeIngresses()
		go r.shutdown()
	})
}

func (r *Runtime) revokeClientSessions() {
	r.clientsMu.Lock()
	clients := make([]applicationSession, 0, len(r.clients))
	for conn := range r.clients {
		clients = append(clients, conn)
	}
	r.clientsMu.Unlock()
	for _, conn := range clients {
		conn.revokeApplicationIO()
	}
}

func (r *Runtime) finishSession(active *atomic.Int64) {
	r.admissionMu.Lock()
	active.Add(-1)
	r.activeSessions--
	r.closeSessionsIfDrainedLocked()
	r.admissionMu.Unlock()
}

func (r *Runtime) closeSessionsIfDrainedLocked() {
	if r.closing.Load() && r.activeSessions == 0 && !r.sessionsDrained {
		r.sessionsDrained = true
		close(r.sessionsClosed)
	}
}

func (r *Runtime) shutdown() {
	r.clientsMu.Lock()
	clients := make([]applicationSession, 0, len(r.clients))
	for conn := range r.clients {
		clients = append(clients, conn)
	}
	r.clientsMu.Unlock()

	closeErrors := make(chan error, len(clients)+1)
	var closeWG sync.WaitGroup
	closeAsync := func(closeFn func() error) {
		if closeFn == nil {
			return
		}
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			closeErrors <- closeFn()
		}()
	}
	for _, conn := range clients {
		closeAsync(conn.Close)
	}
	closeWG.Wait()
	// Rendr resets every session that has not ended, closes every Listener
	// and carrier, and joins its own goroutines (bounded; stragglers stuck in
	// embedder code are abandoned and counted by Rendr).
	if r.rt != nil {
		closeAsync(r.rt.Close)
		closeWG.Wait()
	}
	close(closeErrors)
	for err := range closeErrors {
		r.closeErr = errors.Join(r.closeErr, actionableCloseError(err))
	}
	r.wg.Wait()
	r.dialWG.Wait()
	r.clientsWG.Wait()
	r.sessionCloseWG.Wait()
	close(r.closed)
}

func (r *Runtime) forceUnblock() {
	if r.cancel != nil {
		r.cancel()
	}
	r.clientsMu.Lock()
	clients := make([]applicationSession, 0, len(r.clients))
	for conn := range r.clients {
		clients = append(clients, conn)
	}
	r.clientsMu.Unlock()
	for _, conn := range clients {
		go func(conn applicationSession) { conn.revokeApplicationIO(); _ = conn.Close() }(conn)
	}
	r.closeIngresses()
	if r.rt != nil {
		go func() { _ = r.rt.Close() }()
	}
}

func classifyRendrDialError(err error) runtimeErrorCategory {
	var rejected *rendr.RejectError
	switch {
	case errors.As(err, &rejected):
		switch rejected.Code {
		case rejectCapacity:
			return runtimeErrorCarrier
		case rejectUnsupported:
			return runtimeErrorEgressUnavailable
		default:
			return runtimeErrorProtocol
		}
	case errors.Is(err, rendr.ErrVersion), errors.Is(err, rendr.ErrProtocol), errors.Is(err, rendr.ErrSessionLost):
		return runtimeErrorProtocol
	case isRendrLocalBoundaryError(err):
		return runtimeErrorInternal
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return runtimeErrorCanceled
	default:
		return runtimeErrorCarrier
	}
}

// isRendrLocalBoundaryError reports local refusals that are not carrier or
// peer evidence: the adapter's own metadata exceeding a limit.
func isRendrLocalBoundaryError(err error) bool {
	return err != nil && errors.Is(err, rendr.ErrMetadataTooLarge)
}

// actionableCloseError removes only benign leaves from a possibly joined or
// wrapped error tree. A graceful timeout must not hide an unrelated teardown
// failure returned alongside it.
func actionableCloseError(err error) error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var result error
		for _, child := range joined.Unwrap() {
			result = errors.Join(result, actionableCloseError(child))
		}
		return result
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return actionableCloseError(wrapped.Unwrap())
	}
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (r *Runtime) beginAcceptedSession() error {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	if r.closing.Load() {
		return net.ErrClosed
	}
	if r.activeAccepted.Load() >= MaxAcceptedSessions {
		r.rejectedAccepted.Add(1)
		return ErrSessionCapacity
	}
	r.activeAccepted.Add(1)
	r.totalAccepted.Add(1)
	r.wg.Add(1)
	r.activeSessions++
	return nil
}

// acceptedStream is the part of a passive *rendr.Conn that X-Tier serves.
type acceptedStream interface {
	net.Conn
	ID() rendr.SessionID
	PeerInstance() rendr.InstanceID
}

// sessionRetirement ends one accepted Rendr session exactly once, joined by
// the runtime's session cleanup. A graceful end lingers within Rendr's bound
// unless the runtime ends first, which turns it into an abort.
type sessionRetirement struct {
	owner *Runtime
	conn  io.Closer
	once  sync.Once
}

func (s *sessionRetirement) retire(abort bool) {
	s.once.Do(func() {
		s.owner.scheduleSessionTask(func() {
			if abort {
				_ = abortRendrConnection(s.conn, s.owner, abortRevoked)
			} else {
				_ = closeRendrConnection(s.conn, s.owner)
			}
			awaitSessionEnd(s.conn, s.owner.ctx)
		})
	})
}

func (r *Runtime) serveAccepted(conn acceptedStream, origin OriginClaim) (resultErr error) {
	return r.serveAcceptedContext(r.ctx, conn, origin)
}

// serveAcceptedContext serves one accepted stream session within flowCtx,
// which ends with the runtime or when the session's origin is revoked; the
// egress dial and the proxy both stop with it.
func (r *Runtime) serveAcceptedContext(flowCtx context.Context, conn acceptedStream, origin OriginClaim) (resultErr error) {
	forget := r.observe("accepted", conn)
	defer forget()
	retirement := &sessionRetirement{owner: r, conn: conn}
	closeCarrier := func() { retirement.retire(true) }
	// graceful is set where X-Tier's last frame must still reach the dialer
	// (a refusal acknowledgement) or the exchange completed in both
	// directions; every other end resets the session at once.
	graceful := false
	defer func() { retirement.retire(!graceful) }()
	handshakeCtx, cancel := context.WithTimeout(flowCtx, r.handshakeTimeout)
	defer cancel()
	handshakeWatcher := watchConnectionCancellation(handshakeCtx, nil, func() {
		r.scheduleSessionTask(func() { _ = conn.SetDeadline(time.Now()) })
		closeCarrier()
	})
	defer handshakeWatcher.Stop()
	if deadline, ok := handshakeCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return categorized(runtimeErrorInternal, err)
		}
	}
	target, err := readOpen(conn)
	if err != nil {
		if errors.Is(handshakeCtx.Err(), context.DeadlineExceeded) {
			return categorized(runtimeErrorHandshakeTimeout, errors.Join(handshakeCtx.Err(), err))
		}
		if errors.Is(handshakeCtx.Err(), context.Canceled) {
			return categorized(runtimeErrorCanceled, errors.Join(handshakeCtx.Err(), err))
		}
		graceful = writeAck(conn, ackInvalidRequest) == nil
		return categorized(runtimeErrorProtocol, err)
	}
	r.dialMu.RLock()
	dialer := r.egressDialer
	r.dialMu.RUnlock()
	if dialer == nil {
		err := errors.New("rendradapter: egress dialer unavailable")
		graceful = writeAck(conn, ackEgressUnavailable) == nil
		return categorized(runtimeErrorEgressUnavailable, err)
	}
	request := EgressRequest{
		Claim: FlowClaim{
			Origin:         origin,
			FlowID:         [16]byte(conn.ID()),
			PeerInstanceID: PeerInstanceID(conn.PeerInstance()),
		},
		Destination: target,
	}
	if err := request.Validate(); err != nil {
		graceful = writeAck(conn, ackInvalidRequest) == nil
		return categorized(runtimeErrorProtocol, err)
	}
	upstream, err := dialer(handshakeCtx, request)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(handshakeCtx.Err(), context.Canceled) {
			return categorized(runtimeErrorCanceled, errors.Join(err, handshakeCtx.Err()))
		}
		if errors.Is(err, ErrRefused) {
			// No acknowledgement: the session is reset (12 §10.3).
			return categorized(runtimeErrorProtocol, err)
		}
		category := runtimeErrorEgressUnavailable
		code := ackEgressUnavailable
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(handshakeCtx.Err(), context.DeadlineExceeded) {
			category = runtimeErrorEgressTimeout
			code = ackEgressTimeout
		}
		graceful = writeAck(conn, code) == nil
		return categorized(category, err)
	}
	var upstreamCloseOnce sync.Once
	closeUpstream := func() {
		upstreamCloseOnce.Do(func() { r.scheduleSessionTask(func() { _ = upstream.Close() }) })
	}
	defer closeUpstream()
	if err := handshakeWatcher.Commit(); err != nil {
		category := runtimeErrorCanceled
		if errors.Is(err, context.DeadlineExceeded) {
			category = runtimeErrorHandshakeTimeout
		}
		return categorized(category, err)
	}
	cancel()
	if err := r.writeSuccessAck(conn, r); err != nil {
		category := runtimeErrorCarrier
		if errors.Is(err, context.DeadlineExceeded) {
			category = runtimeErrorHandshakeTimeout
		} else if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
			category = runtimeErrorCanceled
		}
		return categorized(category, err)
	}
	proxyErr := proxyStreamWithInterrupt(flowCtx, conn, upstream, func() {
		closeCarrier()
		closeUpstream()
	}, r.scheduleSessionTask, r, nil)
	graceful = proxyErr == nil
	return categorized(runtimeErrorStream, proxyErr)
}

func (r *Runtime) writeSuccessAck(conn net.Conn, rendrOwner *Runtime) error {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	ackCtx, cancel := context.WithTimeout(r.ctx, ackWriteTimeout)
	defer cancel()
	watcher := watchConnectionCancellation(ackCtx, nil, func() {
		r.scheduleSessionConnClose(conn, rendrOwner)
	})
	err := writeAck(conn, ackOK)
	watcher.Stop()
	if err == nil {
		// A complete protocol frame is the success linearization point. A
		// concurrent runtime cancellation may close the new stream, but cannot
		// retroactively turn an acknowledgement already delivered into failure.
		return nil
	}
	cause := watcher.Cause()
	if cause == nil {
		cause = context.Cause(ackCtx)
	}
	return errors.Join(cause, err)
}

// scheduleSessionConnClose resets an interrupted session: undelivered data
// is discarded and blocked calls return at once.
func (r *Runtime) scheduleSessionConnClose(conn net.Conn, rendrOwner *Runtime) {
	if conn == nil {
		return
	}
	r.scheduleSessionTask(func() { _ = abortRendrConnection(conn, rendrOwner, abortRevoked) })
}

// scheduleSessionAbort resets a dialled session that must not carry data.
func (r *Runtime) scheduleSessionAbort(conn io.Closer, code rendr.AbortCode) {
	if conn == nil {
		return
	}
	r.scheduleSessionTask(func() { _ = abortRendrConnection(conn, r, code) })
}

type sessionAborter interface {
	Abort(rendr.AbortCode, string) error
}

type sessionEnder interface {
	Done() <-chan struct{}
}

// abortRendrSession resets a Rendr stream session (an RST to the peer, local
// calls return net.ErrClosed). A session without Abort (a packet session or
// a non-Rendr conn) is closed instead: a packet Close discards received
// datagrams and ends within Packet.MaxAge plus one round trip, else Linger.
func abortRendrSession(conn io.Closer, code rendr.AbortCode) error {
	if conn == nil {
		return nil
	}
	if aborter, ok := conn.(sessionAborter); ok {
		if err := aborter.Abort(code, "x-tier session revoked"); err == nil {
			return nil
		}
	}
	return conn.Close()
}

func abortRendrConnection(conn io.Closer, owner *Runtime, code rendr.AbortCode) error {
	if owner == nil {
		return abortRendrSession(conn, code)
	}
	return invokeRendrLifecycleCallback(
		owner,
		owner.rendrCloseCallbacks,
		liveRendrCloseCallbacks,
		retiringRendrCloseCallbacks,
		func() error { return abortRendrSession(conn, code) },
	)
}

// awaitSessionEnd joins a Rendr session: it returns once Rendr has released
// the session's carriers and goroutines (Done). If authority ends first a
// stream session is reset, which Rendr completes within its own bound. A
// packet session has no reset: it was already closed for application I/O,
// and Rendr releases it within Linger in the background, so the revocation
// barrier does not wait for that. Values that are not Rendr sessions return
// at once.
func awaitSessionEnd(conn any, authority context.Context) {
	ender, ok := conn.(sessionEnder)
	if !ok {
		return
	}
	done := ender.Done()
	if authority != nil {
		select {
		case <-done:
			return
		case <-authority.Done():
		}
		aborter, ok := conn.(sessionAborter)
		if !ok {
			if closer, ok := conn.(io.Closer); ok {
				_ = closer.Close()
			}
			return
		}
		_ = aborter.Abort(abortRevoked, "x-tier session revoked")
	}
	<-done
}

// sessionEnded reports whether a Rendr session has already fully ended.
func sessionEnded(conn any) bool {
	ender, ok := conn.(sessionEnder)
	if !ok {
		return true
	}
	select {
	case <-ender.Done():
		return true
	default:
		return false
	}
}

func (r *Runtime) scheduleSessionConnInterrupt(conn net.Conn, rendrOwner *Runtime) {
	if conn == nil {
		return
	}
	r.scheduleSessionTask(func() { _ = conn.SetDeadline(time.Now()) })
	r.scheduleSessionConnClose(conn, rendrOwner)
}

func (r *Runtime) scheduleSessionTask(task func()) {
	if task == nil {
		return
	}
	r.pendingCleanup.Add(1)
	r.sessionCloseWG.Add(1)
	go func() {
		defer r.sessionCloseWG.Done()
		defer r.pendingCleanup.Add(-1)
		task()
	}()
}

func invokeBoundedRendrCallback(
	runtimePermits chan struct{},
	processPermits chan struct{},
	callback func() error,
) error {
	if callback == nil {
		return nil
	}
	if runtimePermits == nil || processPermits == nil {
		return callback()
	}
	runtimePermits <- struct{}{}
	defer func() { <-runtimePermits }()
	processPermits <- struct{}{}
	defer func() { <-processPermits }()
	return callback()
}

func invokeRendrLifecycleCallback(
	owner *Runtime,
	runtimePermits chan struct{},
	livePermits chan struct{},
	retiringPermits chan struct{},
	callback func() error,
) error {
	if owner == nil {
		return callback()
	}
	processPermits := livePermits
	if owner.closing.Load() {
		processPermits = retiringPermits
	}
	return invokeBoundedRendrCallback(runtimePermits, processPermits, callback)
}

func closeRendrConnection(conn io.Closer, owner *Runtime) error {
	if conn == nil {
		return nil
	}
	if owner == nil {
		return conn.Close()
	}
	return invokeRendrLifecycleCallback(
		owner,
		owner.rendrCloseCallbacks,
		liveRendrCloseCallbacks,
		retiringRendrCloseCallbacks,
		conn.Close,
	)
}

func closeRendrWriteHalf(closer interface{ CloseWrite() error }, owner *Runtime) error {
	if closer == nil {
		return nil
	}
	if owner == nil {
		return closer.CloseWrite()
	}
	return invokeRendrLifecycleCallback(
		owner,
		owner.rendrWriteHalfCallbacks,
		liveRendrWriteHalfCallbacks,
		retiringRendrWriteHalfCallbacks,
		closer.CloseWrite,
	)
}

func (r *Runtime) recordError(category runtimeErrorCategory) {
	r.errMu.Lock()
	r.lastError = category.statusMessage()
	r.errMu.Unlock()
}

func categorized(category runtimeErrorCategory, cause error) error {
	if cause == nil {
		return nil
	}
	return &categorizedError{category: category, cause: cause}
}

func categoryOf(err error) runtimeErrorCategory {
	var classified *categorizedError
	if errors.As(err, &classified) {
		return classified.category
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return runtimeErrorCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return runtimeErrorHandshakeTimeout
	}
	return runtimeErrorInternal
}

func classifyOpenError(err error) runtimeErrorCategory {
	switch {
	case err == nil:
		return runtimeErrorInternal
	case errors.Is(err, errTerminalInvalidRequest), errors.Is(err, errInvalidAck), errors.Is(err, ErrPacketProtocol):
		return runtimeErrorProtocol
	case errors.Is(err, errTerminalUnavailable):
		return runtimeErrorEgressUnavailable
	case errors.Is(err, errTerminalTimeout):
		return runtimeErrorEgressTimeout
	case errors.Is(err, errTerminalSessionFailure):
		return runtimeErrorInternal
	case errors.Is(err, context.DeadlineExceeded):
		return runtimeErrorHandshakeTimeout
	default:
		return runtimeErrorCarrier
	}
}

func (category runtimeErrorCategory) statusMessage() string {
	switch category {
	case runtimeErrorCanceled:
		return RuntimeStatusErrorCanceled
	case runtimeErrorCarrier:
		return RuntimeStatusErrorCarrier
	case runtimeErrorHandshakeTimeout:
		return RuntimeStatusErrorHandshakeTimeout
	case runtimeErrorProtocol:
		return RuntimeStatusErrorProtocol
	case runtimeErrorEgressUnavailable:
		return RuntimeStatusErrorEgressUnavailable
	case runtimeErrorEgressTimeout:
		return RuntimeStatusErrorEgressTimeout
	case runtimeErrorStream:
		return RuntimeStatusErrorStream
	default:
		return RuntimeStatusErrorInternal
	}
}

// trackedConn is a dialled application stream. Close is graceful: Rendr
// delivers what was written within its linger bound, and the flow's pinned
// carriers are released only after Rendr has ended the session (a release
// before that would cut a lingering session's carriers). Revocation resets
// the session at once.
type trackedConn struct {
	net.Conn
	closeOnce  sync.Once
	release    func()
	closeErr   error
	rendrOwner *Runtime
	// flow is the flow authority (binding authorities and the runtime). Its
	// end turns a lingering graceful close into a reset.
	flow context.Context

	applicationMu        sync.Mutex
	applicationRevoked   bool
	applicationActive    int
	applicationFinished  bool
	finishApplication    func()
	interruptApplication func()
	applicationDone      chan struct{}
	done                 chan struct{}
}

func (c *trackedConn) Close() error {
	c.stopApplicationIO(false)
	c.closeOnce.Do(func() {
		c.closeErr = closeRendrConnection(c.Conn, c.rendrOwner)
		if c.applicationDone != nil {
			<-c.applicationDone
		}
		end := func() {
			awaitSessionEnd(c.Conn, c.flow)
			if c.release != nil {
				c.release()
			}
			if c.done != nil {
				close(c.done)
			}
		}
		// A session that already ended (reset by the peer, revoked) releases
		// its carriers before Close returns; a lingering one in background.
		if c.rendrOwner != nil && !sessionEnded(c.Conn) {
			c.rendrOwner.scheduleSessionTask(end)
		} else {
			end()
		}
	})
	return c.closeErr
}

func (c *trackedConn) Read(payload []byte) (int, error) {
	if !c.beginApplicationIO() {
		return 0, net.ErrClosed
	}
	defer c.finishApplicationIO()
	return c.Conn.Read(payload)
}

func (c *trackedConn) Write(payload []byte) (int, error) {
	if !c.beginApplicationIO() {
		return 0, net.ErrClosed
	}
	defer c.finishApplicationIO()
	return c.Conn.Write(payload)
}

func (c *trackedConn) CloseWrite() error {
	if !c.beginApplicationIO() {
		return net.ErrClosed
	}
	defer c.finishApplicationIO()
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closeRendrWriteHalf(closer, c.rendrOwner)
	}
	return ErrHalfCloseUnsupported
}

func (c *trackedConn) beginApplicationIO() bool {
	c.applicationMu.Lock()
	defer c.applicationMu.Unlock()
	if c.applicationRevoked {
		return false
	}
	c.applicationActive++
	return true
}

func (c *trackedConn) finishApplicationIO() {
	var finish func()
	c.applicationMu.Lock()
	c.applicationActive--
	if c.applicationRevoked && c.applicationActive == 0 && !c.applicationFinished {
		c.applicationFinished = true
		finish = c.finishApplication
	}
	c.applicationMu.Unlock()
	if finish != nil {
		finish()
	}
	if finish != nil && c.applicationDone != nil {
		close(c.applicationDone)
	}
}

// revokeApplicationIO stops application I/O and resets the session at once.
func (c *trackedConn) revokeApplicationIO() { c.stopApplicationIO(true) }

func (c *trackedConn) stopApplicationIO(interrupt bool) {
	var finish func()
	c.applicationMu.Lock()
	if !c.applicationRevoked {
		c.applicationRevoked = true
		// Scheduling the interrupt while holding applicationMu prevents the
		// runtime shutdown waiter from racing ahead of the WaitGroup Add. A
		// session already closed gracefully is reset by its end waiter when
		// the flow authority ends.
		if interrupt && c.interruptApplication != nil {
			c.interruptApplication()
		}
	}
	if c.applicationActive == 0 && !c.applicationFinished {
		c.applicationFinished = true
		finish = c.finishApplication
	}
	c.applicationMu.Unlock()
	if finish != nil {
		finish()
	}
	if finish != nil && c.applicationDone != nil {
		close(c.applicationDone)
	}
}

func writeOpen(w io.Writer, target Destination) error {
	if err := target.Validate(); err != nil {
		return err
	}
	header := make([]byte, 12)
	copy(header[:4], openMagic[:])
	header[4] = openVersion
	header[5] = openNetworkTCP
	binary.BigEndian.PutUint16(header[8:10], target.Port)
	binary.BigEndian.PutUint16(header[10:12], uint16(len(target.Host)))
	if target.Handoff() {
		header[6] = openFlagExit
	}
	frame := append(header, target.Host...)
	return writeFull(w, appendExit(frame, target.Exit))
}

func readOpen(r io.Reader) (Destination, error) {
	header := make([]byte, 12)
	if _, err := io.ReadFull(r, header); err != nil {
		return Destination{}, err
	}
	if string(header[:4]) != string(openMagic[:]) || header[4] != openVersion {
		return Destination{}, errors.New("rendradapter: invalid open header")
	}
	if header[5] != openNetworkTCP || header[6]&^openFlagExit != 0 || header[7] != 0 {
		return Destination{}, errors.New("rendradapter: unsupported open network")
	}
	length := int(binary.BigEndian.Uint16(header[10:12]))
	if length < 1 || length > maxTargetHost {
		return Destination{}, errors.New("rendradapter: target host length out of range")
	}
	host := make([]byte, length)
	if _, err := io.ReadFull(r, host); err != nil {
		return Destination{}, err
	}
	target := Destination{Host: string(host), Port: binary.BigEndian.Uint16(header[8:10])}
	if header[6]&openFlagExit != 0 {
		exit, err := readExit(r)
		if err != nil {
			return Destination{}, err
		}
		target.Exit = exit
	}
	return target, target.Validate()
}

// appendExit appends the wire form of a hand-off sequence: a count byte,
// then each node as a length byte and its text. An empty sequence appends
// nothing. The caller has validated the sequence.
func appendExit(frame []byte, exit []identity.NodeID) []byte {
	if len(exit) == 0 {
		return frame
	}
	frame = append(frame, byte(len(exit)))
	for _, node := range exit {
		frame = append(frame, byte(len(node)))
		frame = append(frame, node...)
	}
	return frame
}

// readExit reads the wire form appendExit writes. The nodes are checked by
// Destination.Validate.
func readExit(r io.Reader) ([]identity.NodeID, error) {
	var size [1]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	count := int(size[0])
	if count < 1 || count > MaxExitHops {
		return nil, errors.New("rendradapter: hand-off sequence length out of range")
	}
	exit := make([]identity.NodeID, 0, count)
	for range count {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		length := int(size[0])
		if length < 1 || length > maxExitNodeID {
			return nil, errors.New("rendradapter: hand-off node length out of range")
		}
		node := make([]byte, length)
		if _, err := io.ReadFull(r, node); err != nil {
			return nil, err
		}
		exit = append(exit, identity.NodeID(node))
	}
	return exit, nil
}

func writeAck(w io.Writer, code ackCode) error {
	// The caller supplies only a protocol-owned code. Arbitrary cause.Error()
	// text can therefore never become part of the acknowledgement frame.
	message, valid := ackMessage(code)
	if !valid {
		return errInvalidAck
	}
	header := make([]byte, 8)
	copy(header[:4], ackMagic[:])
	header[4] = byte(code)
	binary.BigEndian.PutUint16(header[6:8], uint16(len(message)))
	if err := writeFull(w, header); err != nil {
		return err
	}
	if message == "" {
		return nil
	}
	return writeFull(w, []byte(message))
}

func writeFull(w io.Writer, payload []byte) error {
	for len(payload) > 0 {
		written, err := w.Write(payload)
		if written < 0 || written > len(payload) {
			return io.ErrShortWrite
		}
		payload = payload[written:]
		if len(payload) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readAck(r io.Reader) error {
	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil {
		return err
	}
	if string(header[:4]) != string(ackMagic[:]) || header[5] != 0 {
		return errInvalidAck
	}
	length := int(binary.BigEndian.Uint16(header[6:8]))
	if length > maxOpenError {
		return errInvalidAck
	}
	message := make([]byte, length)
	if _, err := io.ReadFull(r, message); err != nil {
		return err
	}
	code := ackCode(header[4])
	wantMessage, valid := ackMessage(code)
	if !valid || string(message) != wantMessage {
		return errInvalidAck
	}
	switch code {
	case ackOK:
		return nil
	case ackInvalidRequest:
		return errTerminalInvalidRequest
	case ackEgressUnavailable:
		return errTerminalUnavailable
	case ackEgressTimeout:
		return errTerminalTimeout
	case ackSessionFailure:
		return errTerminalSessionFailure
	default:
		return errInvalidAck
	}
}

func ackMessage(code ackCode) (string, bool) {
	switch code {
	case ackOK:
		return "", true
	case ackInvalidRequest:
		return "invalid request", true
	case ackEgressUnavailable:
		return "egress unavailable", true
	case ackEgressTimeout:
		return "egress timeout", true
	case ackSessionFailure:
		return "session failed", true
	default:
		return "", false
	}
}

func proxyStream(ctx context.Context, left, right net.Conn) error {
	schedule := func(task func()) { go task() }
	return proxyStreamWithInterrupt(ctx, left, right, func() {
		schedule(func() { _ = left.Close() })
		schedule(func() { _ = right.Close() })
	}, schedule, nil, nil)
}

func proxyStreamWithInterrupt(
	ctx context.Context,
	left, right net.Conn,
	closeBoth func(),
	schedule func(func()),
	leftRendrOwner *Runtime,
	rightRendrOwner *Runtime,
) error {
	if schedule == nil {
		schedule = func(task func()) { go task() }
	}
	leftHalf, leftOK := left.(interface{ CloseWrite() error })
	rightHalf, rightOK := right.(interface{ CloseWrite() error })
	if !leftOK || !rightOK {
		if closeBoth != nil {
			closeBoth()
		} else {
			schedule(func() { _ = left.Close() })
			schedule(func() { _ = right.Close() })
		}
		return fmt.Errorf("%w: left=%t right=%t", ErrHalfCloseUnsupported, leftOK, rightOK)
	}
	done := make(chan error, 2)
	var interruptOnce sync.Once
	var interrupted atomic.Bool
	interruptedCh := make(chan struct{})
	interruptBoth := func() bool {
		initiated := false
		interruptOnce.Do(func() {
			initiated = true
			interrupted.Store(true)
			close(interruptedCh)
			if closeBoth != nil {
				closeBoth()
			}
			now := time.Now()
			_ = left.SetDeadline(now)
			_ = right.SetDeadline(now)
		})
		return initiated
	}
	copyOne := func(dst, src net.Conn, half interface{ CloseWrite() error }, owner *Runtime) {
		_, err := io.Copy(dst, src)
		if err != nil {
			initiated := interruptBoth()
			if !initiated && isExpectedProxyClose(err) {
				err = nil
			}
			done <- err
			return
		}
		if interrupted.Load() {
			done <- nil
			return
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			interruptBoth()
			done <- ctxErr
			return
		}
		halfClosed := make(chan error, 1)
		schedule(func() { halfClosed <- closeRendrWriteHalf(half, owner) })
		select {
		case err = <-halfClosed:
		case <-interruptedCh:
			done <- nil
			return
		case <-ctx.Done():
			interruptBoth()
			done <- ctx.Err()
			return
		}
		if isExpectedProxyClose(err) {
			err = nil
		} else if err != nil {
			interruptBoth()
		}
		done <- err
	}
	go copyOne(left, right, leftHalf, leftRendrOwner)
	go copyOne(right, left, rightHalf, rightRendrOwner)

	ctxDone := ctx.Done()
	var contextErr error
	var resultErr error
	for completed := 0; completed < 2; {
		select {
		case err := <-done:
			completed++
			resultErr = errors.Join(resultErr, err)
		case <-ctxDone:
			contextErr = ctx.Err()
			ctxDone = nil
			interruptBoth()
		}
	}
	return errors.Join(resultErr, contextErr)
}

func isExpectedProxyClose(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}
