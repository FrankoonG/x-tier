package dataplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayegress"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/FrankoonG/x-tier/internal/xrayudp"
	"github.com/xtls/xray-core/core"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"google.golang.org/protobuf/proto"
)

const bridgeOutboundTag = "xtier-runtime-bridge"
const nativeDirectOutboundTag = "xtier-native-direct"
const nativeUDPOutboundTag = "xtier-native-udp"

const applyRecoveryTimeout = 5 * time.Second

const planeShutdownTimeout = 5 * time.Second

const rendrRestartMinimumInterval = time.Second

const rendrForceCloseAttemptTimeout = 250 * time.Millisecond

const rendrRevocationTimeout = 2 * time.Second

// ErrCarrierAdmissionLimit: the global, per-principal or per-source carrier
// limit is reached. No single principal or source prefix can take more than
// half of the accepted carrier pool; two can still exhaust it.
var ErrCarrierAdmissionLimit = fmt.Errorf("dataplane: carrier admission limit reached: %w", xraybridge.ErrAdmissionLimit)

// errCarrierPrincipal refuses a carrier whose account is not a current
// principal that may carry.
var errCarrierPrincipal = fmt.Errorf("dataplane: carrier principal is not authorized: %w", xraybridge.ErrUnknownPrincipal)

var ErrRendrRevocationIncomplete = errors.New("dataplane: rendr session revocation incomplete")

var ErrRendrAuthorizationUpdateFailStopped = errors.New("dataplane: rendr authorization update fail-stopped")

type rendrRuntime interface {
	SetDialers(rendradapter.StreamDialer, rendradapter.EgressDialer) error
	Dial(context.Context, string, rendradapter.Destination) (net.Conn, error)
	InjectCarrier(context.Context, rendradapter.OriginClaim, net.Conn) error
	// RevokeOrigins ends the accepted sessions whose origin claim matches
	// and waits until they stopped serving (rendradapter.Runtime).
	RevokeOrigins(context.Context, func(rendradapter.OriginClaim) bool) error
	Status() rendradapter.RuntimeStatus
	BeginClose()
	RevokeContext(context.Context) error
	CloseContext(context.Context) error
	ForceClose() error
}

type rendrRuntimeFactory func(context.Context) (rendrRuntime, error)

type rendrRetirement struct {
	runtime rendrRuntime
	done    chan struct{}
	err     error
}

type routeTable struct {
	userPolicies    map[string]configstore.User
	sourceDigest    [32]byte
	managed         map[string]managedUserInbound
	choices         map[string]xrayconfig.DirectRouteBinding
	choiceLifetimes map[string]*intentRouteLifetime
	policy          *routingpolicy.Router
	intents         map[string]xrayconfig.DirectRouteBinding
	intentInbounds  map[string]*core.InboundHandlerConfig
	intentLifetimes map[string]*intentRouteLifetime
	nativeInbounds  map[string]*core.InboundHandlerConfig
	nativeLifetimes map[string]*nativeRouteLifetime
	users           map[string]string
	// nodePrincipals is the applied principal table of node and both
	// inbounds, keyed by xrayconfig.CarrierAccountKey(tag, handle). It is
	// the only authority for node accounts.
	nodePrincipals map[string]realm.Principal
	// nodeFingerprints holds the public key fingerprint of each account in
	// nodePrincipals (xrayconfig.Compiled.NodeAccountFingerprints).
	nodeFingerprints map[string]string
	waitingForRealm  map[string]bool
	kinds            map[string]xrayconfig.RouteKind
	// The published authorisation summary: the configuration revision the
	// table was applied with (-1 when fail-stopped), its digest and the
	// number of principals that may forward.
	authorizationRevision int64
	authorizationDigest   [32]byte
	forwardSources        int
	// fence keeps the flows each principal carries out of the hosts of
	// this node's other trees (tree_fence.go). It goes with nodePrincipals.
	fence *treeFence
	// handoffs are the compiled onward legs of via-forward hand-offs by
	// leg key, with their lifetimes, and handoffViews this node's realm
	// and tree snapshot in each tree, which the hand-off rules read
	// (handoff.go).
	handoffs         map[string]xrayconfig.DirectRouteBinding
	handoffLifetimes map[string]*intentRouteLifetime
	handoffViews     map[realm.TreeID]handoffView
}

type Status struct {
	State                       string
	AppliedRevision             int64
	AttemptedRevision           int64
	AppliedDigest               [32]byte
	AttemptedDigest             [32]byte
	EgressAuthorizationRevision int64
	EgressAuthorizationDigest   [32]byte
	EgressAuthorizationSources  int
	EgressAuthorizationDenials  uint64
	// NodeRefusals are the bridge's refusal counters (NodeRejections).
	NodeRefusals []xraybridge.Rejection
	// PrincipalCounts are the per-principal counters (PrincipalCounts).
	PrincipalCounts  []PrincipalCount
	LastError        string
	LastErrorCode    string
	ObservedAt       time.Time
	ObservationFresh bool
	FailStopped      bool
	Rendr            rendradapter.RuntimeStatus
	Xray             xrayrt.Status
	Listeners        []ListenerStatus
}

type ListenerStatus struct {
	Tag      string
	Listen   string
	State    string
	Required bool
}

// ListenerWaitingForRealm is the state of an enabled node or both listener:
// its node accounts are derived from realm keys (M2), so until then it has
// no account and no socket.
const ListenerWaitingForRealm = "waiting_for_realm"

// Plane owns one Xray instance and one Rendr runtime for one daemon process.
type Plane struct {
	buildingVPN   atomic.Pointer[configstore.Config]
	applyGateOnce sync.Once
	applyGate     chan struct{}
	userManager   *userruntime.Manager
	ctx           context.Context
	cancel        context.CancelFunc

	lifecycleMu          sync.RWMutex
	rendr                rendrRuntime
	rendrFactory         rendrRuntimeFactory
	closing              bool
	rendrDone            chan struct{}
	factoryDone          chan struct{}
	factoryWG            sync.WaitGroup
	operationDone        chan struct{}
	operationWG          sync.WaitGroup
	retirements          []*rendrRetirement
	retirementCloseError error
	lastRendrRestart     time.Time
	xray                 *xrayrt.Runtime
	bridge               *xraybridge.Handler
	routes               atomic.Pointer[routeTable]
	egressLookup         egresspolicy.LookupNetIP
	// forwardEgressOverride replaces forwardEgressPolicy in tests whose
	// origin sits on a private address; production leaves it nil.
	forwardEgressOverride *egresspolicy.Policy
	// flowDecided runs, in tests, after a user or VPN flow decided its
	// route and before it takes applyMu again; production leaves it nil.
	flowDecided   func()
	egressDenials atomic.Uint64

	reconcileMu       sync.Mutex
	applyMu           sync.RWMutex
	carrierMu         sync.Mutex
	stateMu           sync.RWMutex
	status            Status
	listeners         map[string]string
	requiredListeners map[string]bool
	current           *xrayconfig.Compiled
	// realms is the realm input current was compiled with, nil before the
	// first ApplyRealms. Guarded by reconcileMu.
	realms       *realmInputs
	certificates xrayconfig.CertificateSource
	failStopped  bool
	carriers     admissionTable
	// principalCounts are the cumulative per-principal counters
	// (principal_counts.go).
	principalCounts principalCounters
	serviceMu       sync.Mutex
	services        admissionTable
	realmHandler    atomic.Pointer[RealmHandler]
	nest            nestState // the protocol-nesting relay (transit_dial.go)
	// handoffs is the demand for onward legs of via-forward hand-offs and
	// the sessions carried on along them (handoff.go); routeSignal wakes
	// a hand-off waiting for its leg to be compiled.
	handoffs          handoffDemand
	routeSignal       routeSignal
	nativeRetirements []*nativeRouteLifetime
	intentRetirements []*intentRouteLifetime

	closeMu    sync.Mutex
	rendrOnce  sync.Once
	rendrError error
	closed     bool
	closeErr   error
}

func Start(ctx context.Context, cfg configstore.Config) (*Plane, error) {
	return StartWithCertificates(ctx, cfg, nil)
}

func StartWithCertificates(ctx context.Context, cfg configstore.Config, certificates xrayconfig.CertificateSource) (*Plane, error) {
	if ctx == nil {
		return nil, errors.New("dataplane: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	compiled, err := xrayconfig.CompileWithCertificates(cfg, certificates)
	if err != nil {
		return nil, fmt.Errorf("dataplane: compile revision %d: %w", cfg.Revision, err)
	}
	keepPolicy := false
	defer func() {
		if !keepPolicy && compiled.Policy != nil {
			_ = compiled.Policy.Close(context.Background())
		}
	}()
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		return nil, fmt.Errorf("dataplane: digest initial configuration: %w", err)
	}
	initialRoutes, err := routesFrom(compiled, cfg.Revision, nil)
	if err != nil {
		return nil, fmt.Errorf("dataplane: initial principal table: %w", err)
	}

	planeCtx, cancel := context.WithCancel(ctx)
	p := &Plane{
		certificates: certificates,
		ctx:          planeCtx,
		cancel:       cancel,
		rendrFactory: func(ctx context.Context) (rendrRuntime, error) {
			return rendradapter.NewRuntime(ctx)
		},
		rendrDone:     make(chan struct{}),
		factoryDone:   make(chan struct{}),
		operationDone: make(chan struct{}),
		status: Status{
			State:             "starting",
			AppliedRevision:   -1,
			AttemptedRevision: cfg.Revision,
			ObservedAt:        time.Now().UTC(),
		},
		listeners:         make(map[string]string),
		requiredListeners: make(map[string]bool),
	}
	p.routes.Store(newEmptyRouteTable())

	runtime, err := p.rendrFactory(planeCtx)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("dataplane: start rendr: %w", err)
	}
	p.rendr = runtime

	bridge, err := xraybridge.New(xraybridge.Config{
		Tag: bridgeOutboundTag,
		Routes: map[string]xraybridge.RouteKind{
			xrayconfig.NodeVLESSTag: xraybridge.RouteNode,
			xrayconfig.UserSOCKSTag: xraybridge.RouteUserEgress,
		},
		Carrier:          p,
		Realm:            p,
		Nest:             p,
		UserEgress:       p,
		PacketEgress:     p,
		ResolveRoute:     p.resolveInboundRoute,
		ResolvePrincipal: p.resolveNodePrincipal,
		NativeDispatch:   p.dispatchNative,
	})
	if err != nil {
		_ = closeRendrRuntime(runtime)
		cancel()
		return nil, fmt.Errorf("dataplane: create Xray bridge: %w", err)
	}
	p.bridge = bridge
	egress, err := xrayegress.New(xrayconfig.EgressOutboundTag)
	if err != nil {
		_ = closeRendrRuntime(runtime)
		cancel()
		return nil, fmt.Errorf("dataplane: create Xray egress: %w", err)
	}

	udpEgress, err := xrayudp.New(nativeUDPOutboundTag)
	if err != nil {
		_ = closeRendrRuntime(runtime)
		cancel()
		return nil, fmt.Errorf("dataplane: create native UDP egress: %w", err)
	}
	nativeEgress, err := xrayegress.NewNativeDirect(nativeDirectOutboundTag, p.authorizeNativeDirect)
	if err != nil {
		_ = closeRendrRuntime(runtime)
		cancel()
		return nil, fmt.Errorf("dataplane: create native TCP egress: %w", err)
	}
	xrayRuntime, err := xrayrt.StartRuntime(planeCtx, xrayrt.StartOptions{
		InboundContext:  p.vpnInboundContext,
		DefaultOutbound: bridge,
		FixedOutbounds:  []featureoutbound.Handler{egress, udpEgress, nativeEgress},
	})
	if err != nil {
		_ = closeRendrRuntime(runtime)
		cancel()
		return nil, fmt.Errorf("dataplane: start Xray: %w", err)
	}
	p.xray = xrayRuntime
	store, _ := certificates.(*statestore.Store)
	if store == nil && len(cfg.Users) != 0 {
		return nil, errors.Join(errors.New("dataplane: managed users require protected persistent storage"), closeStartedPlane(p))
	}
	p.userManager, err = userruntime.New(planeCtx, store)
	if err != nil {
		return nil, errors.Join(err, closeStartedPlane(p))
	}
	if err = p.userManager.Apply(planeCtx, cfg.Users); err != nil {
		return nil, errors.Join(err, closeStartedPlane(p))
	}
	if _, err := xrayRuntime.Apply(planeCtx, compiled.Outbound); err != nil {
		return nil, errors.Join(
			fmt.Errorf("dataplane: apply initial Xray generation: %w", err),
			closeStartedPlane(p),
		)
	}
	if err := p.bindRendrDialers(runtime); err != nil {
		return nil, errors.Join(
			fmt.Errorf("dataplane: bind Rendr dialers: %w", err),
			closeStartedPlane(p),
		)
	}
	p.storeRoutesLocked(initialRoutes)
	if err := p.replaceVPNInbounds(planeCtx, compiled.Inbounds, &compiled); err != nil {
		return nil, errors.Join(
			fmt.Errorf("dataplane: install initial Xray inbounds: %w", err),
			closeStartedPlane(p),
		)
	}
	p.current = &compiled
	keepPolicy = true
	p.setApplied(cfg.Revision, digest, compiled.Listeners, compiled.RequiredListeners)
	return p, nil
}

func closeStartedPlane(plane *Plane) error {
	ctx, cancel := context.WithTimeout(context.Background(), planeShutdownTimeout)
	err := plane.CloseContext(ctx)
	cancel()
	if errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		return errors.Join(err, plane.ForceClose())
	}
	return err
}

func closeRendrRuntime(runtime rendrRuntime) error {
	if runtime == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), planeShutdownTimeout)
	err := runtime.CloseContext(ctx)
	cancel()
	if errors.Is(err, rendradapter.ErrShutdownIncomplete) {
		err = errors.Join(err, runtime.ForceClose())
	}
	return err
}

func closeRendrRuntimeForRevocation(ctx context.Context, runtime rendrRuntime) error {
	if runtime == nil {
		return nil
	}
	runtime.BeginClose()
	if ctx == nil {
		return errors.Join(ErrRendrRevocationIncomplete, errors.New("dataplane: nil revocation context"))
	}
	waitCtx, cancel := context.WithTimeout(ctx, rendrRevocationTimeout)
	err := runtime.RevokeContext(waitCtx)
	cancel()
	if errors.Is(err, rendradapter.ErrShutdownIncomplete) {
		forceErr, completed := forceRendrRuntime(runtime, rendrForceCloseAttemptTimeout)
		if !completed {
			forceErr = errors.Join(forceErr, rendradapter.ErrShutdownIncomplete)
		}
		return errors.Join(ErrRendrRevocationIncomplete, err, forceErr)
	}
	return err
}

func (p *Plane) currentRendr() rendrRuntime {
	p.lifecycleMu.RLock()
	defer p.lifecycleMu.RUnlock()
	return p.rendr
}

func (p *Plane) ensureRendrRunning(ctx context.Context) error {
	if ctx == nil {
		return errors.New("dataplane: nil rendr recovery context")
	}
	if p.ctx == nil || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	current := p.currentRendr()
	if current == nil {
		return errors.New("dataplane: rendr runtime unavailable")
	}
	status := current.Status()
	if status.State == "running" {
		return nil
	}
	if status.State != "failed" && status.State != "stopping" && status.State != "stopped" {
		return fmt.Errorf("dataplane: rendr runtime is %s", status.State)
	}

	now := time.Now()
	p.lifecycleMu.Lock()
	if p.closing || p.ctx.Err() != nil {
		p.lifecycleMu.Unlock()
		return net.ErrClosed
	}
	if p.rendr != current {
		p.lifecycleMu.Unlock()
		return nil
	}
	p.collectCompletedRetirementsLocked()
	if !p.lastRendrRestart.IsZero() && now.Sub(p.lastRendrRestart) < rendrRestartMinimumInterval {
		next := p.lastRendrRestart.Add(rendrRestartMinimumInterval)
		p.lifecycleMu.Unlock()
		return fmt.Errorf("dataplane: rendr restart backoff active until %s", next.UTC().Format(time.RFC3339Nano))
	}
	p.lastRendrRestart = now
	p.lifecycleMu.Unlock()

	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, rendrRevocationTimeout)
	defer cancelRecovery()
	replacement, err := p.callPreparedRendrRuntime(recoveryCtx)
	if err != nil {
		return fmt.Errorf("dataplane: restart rendr runtime: %w", err)
	}

	p.lifecycleMu.Lock()
	if p.closing {
		p.lifecycleMu.Unlock()
		p.retireRendrRuntime(replacement)
		return net.ErrClosed
	}
	if p.rendr != current {
		p.lifecycleMu.Unlock()
		p.retireRendrRuntime(replacement)
		return nil
	}
	retirement := &rendrRetirement{runtime: current, done: make(chan struct{})}
	p.collectCompletedRetirementsLocked()
	p.rendr = replacement
	p.retirements = append(p.retirements, retirement)
	p.lifecycleMu.Unlock()
	current.BeginClose()
	p.revokeRuntimeCarriers(current)
	go func() {
		retirement.err = closeRendrRuntime(current)
		close(retirement.done)
	}()
	if err := closeRendrRuntimeForRevocation(recoveryCtx, current); err != nil {
		status := current.Status()
		return errors.Join(
			err,
			fmt.Errorf("dataplane: failed-runtime revocation barrier retained client=%d accepted=%d", status.ActiveClient, status.ActiveAccepted),
		)
	}
	return nil
}

type rendrFactoryResult struct {
	runtime rendrRuntime
	err     error
}

func (p *Plane) callPreparedRendrRuntime(waitCtx context.Context) (rendrRuntime, error) {
	if waitCtx == nil {
		return nil, errors.New("dataplane: nil rendr factory wait context")
	}
	p.lifecycleMu.Lock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		p.lifecycleMu.Unlock()
		return nil, net.ErrClosed
	}
	factory := p.rendrFactory
	factoryCtx := p.ctx
	if factory == nil {
		p.lifecycleMu.Unlock()
		return nil, errors.New("dataplane: rendr runtime factory unavailable")
	}
	p.factoryWG.Add(1)
	p.lifecycleMu.Unlock()

	result := make(chan rendrFactoryResult)
	abandoned := make(chan struct{})
	go func() {
		defer p.factoryWG.Done()
		runtime, err := factory(factoryCtx)
		if err == nil && runtime == nil {
			err = errors.New("dataplane: rendr runtime factory returned nil")
		}
		if err == nil {
			if bindErr := p.bindRendrDialers(runtime); bindErr != nil {
				err = fmt.Errorf("dataplane: bind prepared rendr runtime: %w", bindErr)
			}
		}
		if err == nil {
			if status := runtime.Status(); status.State != "running" {
				err = fmt.Errorf("dataplane: prepared rendr runtime is %s", status.State)
			}
		}
		if err != nil && runtime != nil {
			p.retireRendrRuntime(runtime)
			runtime = nil
		}
		select {
		case result <- rendrFactoryResult{runtime: runtime, err: err}:
		case <-abandoned:
			if runtime != nil {
				p.retireRendrRuntime(runtime)
			}
		}
	}()

	select {
	case outcome := <-result:
		return outcome.runtime, outcome.err
	case <-waitCtx.Done():
		close(abandoned)
		return nil, waitCtx.Err()
	case <-factoryCtx.Done():
		close(abandoned)
		return nil, net.ErrClosed
	}
}

func (p *Plane) beginOperation() bool {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		return false
	}
	p.operationWG.Add(1)
	return true
}

func (p *Plane) retireRendrRuntime(runtime rendrRuntime) {
	if runtime == nil {
		return
	}
	retirement := &rendrRetirement{runtime: runtime, done: make(chan struct{})}
	p.lifecycleMu.Lock()
	p.collectCompletedRetirementsLocked()
	p.retirements = append(p.retirements, retirement)
	p.lifecycleMu.Unlock()
	runtime.BeginClose()
	go func() {
		retirement.err = closeRendrRuntime(runtime)
		close(retirement.done)
	}()
}

// Apply reconciles a complete configuration. Managed listeners are quiesced
// before the outbound generation and route table move together, so a request
// can observe either the previous pair or the candidate pair, never a mix.
func (p *Plane) Apply(ctx context.Context, cfg configstore.Config) error {
	if p == nil {
		return errors.New("dataplane: nil plane")
	}
	if ctx == nil {
		return errors.New("dataplane: nil apply context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.beginOperation() {
		return net.ErrClosed
	}
	defer p.operationWG.Done()
	if err := p.lockApplyGate(ctx); err != nil {
		return err
	}
	defer p.unlockApplyGate()
	return p.applyGated(ctx, cfg, nil)
}

// applyGated reconciles cfg. candidateRealms is the realm input of an
// ApplyRealms call; nil (Apply) keeps the realm input last applied. A
// candidate of another realm generation requires a new compile even when
// the configuration revision is unchanged (12 §12.2).
func (p *Plane) applyGated(ctx context.Context, cfg configstore.Config, candidateRealms *realmInputs) error {
	p.reconcileMu.Lock()
	defer p.reconcileMu.Unlock()
	if p.ctx == nil || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: digest configuration: %w", err))
	}
	if err := p.setAttemptIfOpen(ctx, cfg.Revision, digest); err != nil {
		return err
	}
	p.stateMu.RLock()
	appliedRevision := p.status.AppliedRevision
	appliedDigest := p.status.AppliedDigest
	p.stateMu.RUnlock()
	if cfg.Revision < appliedRevision {
		return p.setFailed(cfg.Revision, publicerr.Errorf(
			"dataplane.revision_regression",
			"configured revision %d is older than applied revision %d",
			cfg.Revision,
			appliedRevision,
		))
	}
	wasFailStopped := p.failStopped
	configRequired := cfg.Revision != appliedRevision || wasFailStopped
	if !configRequired && digest != appliedDigest {
		return p.setFailed(cfg.Revision, publicerr.Errorf(
			"dataplane.revision_content_mismatch",
			"configured revision %d differs from the applied content",
			cfg.Revision,
		))
	}
	realms := p.realms
	if candidateRealms != nil {
		realms = candidateRealms
	}
	// The onward legs this node hands off along (handoff.go) go into every
	// compile; new demand compiles again like a new realm generation.
	legs, handoffGeneration := p.handoffs.snapshot()
	realms = realms.withHandoffs(legs, handoffGeneration)
	candidateRequired := configRequired || p.realms.generationDiffers(candidateRealms) || p.realms.handoffsBehind(handoffGeneration)
	previousAuthorizationRevision := int64(-1)
	if previousRoutes := p.routes.Load(); previousRoutes != nil {
		previousAuthorizationRevision = previousRoutes.authorizationRevision
	}
	var compiled xrayconfig.Compiled
	defer func() {
		if compiled.Policy != nil {
			current := p.routes.Load()
			if (current == nil || current.policy != compiled.Policy) && (p.current == nil || p.current.Policy != compiled.Policy) {
				_ = compiled.Policy.Close(context.Background())
			}
		}
	}()
	authorizationRevocation := false
	if candidateRequired {
		compiled, err = xrayconfig.CompileWith(cfg, realms.compileOptions(p.certificates))
		if err != nil {
			return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: compile: %w", err))
		}
		candidateRoutes, err := routesFrom(compiled, cfg.Revision, realms.routeRealms())
		if err != nil {
			return p.setFailed(cfg.Revision, err)
		}
		authorizationRevocation = principalRevocationRequired(p.routes.Load(), candidateRoutes)
	}
	if err := p.ensureRendrRunning(ctx); err != nil {
		if errors.Is(err, ErrRendrRevocationIncomplete) || authorizationRevocation {
			recoveryCtx, cancelRecovery := context.WithTimeout(context.Background(), applyRecoveryTimeout)
			routeErr := p.failStopRoutes(recoveryCtx)
			cancelRecovery()
			return p.failStopRevocationApply(cfg.Revision, errors.Join(
				ErrRendrAuthorizationUpdateFailStopped,
				publicerr.Wrap("runtime.rendr_recovery_failed", err),
				routeErr,
			))
		}
		return p.setFailed(cfg.Revision, publicerr.Wrap("runtime.rendr_recovery_failed", err))
	}
	if !candidateRequired {
		if err := p.waitNativeRetirements(ctx); err != nil {
			return p.failStopRevocationApply(cfg.Revision, err)
		}
		if err := p.xray.RetryCleanup(); err != nil {
			return p.setFailed(cfg.Revision, publicerr.Wrap("runtime.xray_cleanup_failed", err))
		}
		return p.commitAppliedCurrent(cfg.Revision, digest)
	}

	previous := p.current
	if previous == nil {
		return p.setFailed(cfg.Revision, errors.New("dataplane: previous applied configuration unavailable"))
	}
	inboundsUnchanged, err := xrayrt.EquivalentInbounds(previous.Inbounds, compiled.Inbounds)
	if err != nil {
		return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: compare Xray inbounds: %w", err))
	}
	if inboundsUnchanged && sameNativeInstanceModes(previous, &compiled) && !wasFailStopped {
		if err := p.publishOutboundAndRoutes(ctx, &compiled, realms, cfg.Revision); err != nil {
			if errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) || errors.Is(err, ErrNativeRevocationIncomplete) || errors.Is(err, ErrRouteRevocationIncomplete) {
				return p.failStopRevocationApply(cfg.Revision, err)
			}
			return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: apply Xray generation: %w", err))
		}
		return p.commitApplied(&compiled, realms, cfg.Revision, digest)
	}

	// Quiesce only listeners whose definition changes. Existing unchanged
	// handlers (including their UDP sessions and interface state) stay installed.
	retained := xrayrt.RetainedInbounds(previous.Inbounds, compiled.Inbounds)
	retained = retainNativeInstanceModes(previous, &compiled, retained)
	if wasFailStopped {
		retained = nil
	}
	if err := p.replaceVPNInbounds(ctx, retained, previous); err != nil {
		return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: quiesce Xray inbounds: %w", err))
	}
	if err := p.publishOutboundAndRoutes(ctx, &compiled, realms, cfg.Revision); err != nil {
		if errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) || errors.Is(err, ErrNativeRevocationIncomplete) || errors.Is(err, ErrRouteRevocationIncomplete) {
			return p.failStopRevocationApply(cfg.Revision, err)
		}
		recoveryCtx, cancel := context.WithTimeout(context.Background(), applyRecoveryTimeout)
		defer cancel()
		if wasFailStopped {
			routeStopErr := p.failStopRoutes(recoveryCtx)
			failStopErr := p.xray.ReplaceInbounds(recoveryCtx, nil)
			if failStopErr != nil {
				failStopErr = fmt.Errorf("dataplane: preserve fail-stopped Xray inbounds: %w", failStopErr)
			}
			return p.setFailed(cfg.Revision, errors.Join(
				fmt.Errorf("dataplane: apply Xray generation: %w", err),
				routeStopErr,
				failStopErr,
			))
		}
		restoreErr := p.replaceVPNInbounds(recoveryCtx, previous.Inbounds, previous)
		if restoreErr != nil {
			failStopErr := errors.Join(
				fmt.Errorf("dataplane: restore previous Xray inbounds: %w", restoreErr),
				p.failStopRoutes(recoveryCtx),
			)
			return p.failStopRevocationApply(cfg.Revision, errors.Join(
				fmt.Errorf("dataplane: apply Xray generation: %w", err),
				failStopErr,
			))
		}
		return p.setFailed(cfg.Revision, fmt.Errorf("dataplane: apply Xray generation: %w", err))
	}
	// Authorization removal is intentionally irreversible at the session
	// layer. A later inbound-install rollback restores configuration and new
	// admission, but it never resurrects sessions owned by the revoked runtime.
	if err := p.replaceVPNInbounds(ctx, compiled.Inbounds, &compiled); err != nil {
		inboundErr := fmt.Errorf("dataplane: replace Xray inbounds: %w", err)
		recoveryCtx, cancel := context.WithTimeout(context.Background(), applyRecoveryTimeout)
		defer cancel()
		if wasFailStopped {
			routeStopErr := p.failStopRoutes(recoveryCtx)
			failStopErr := p.xray.ReplaceInbounds(recoveryCtx, nil)
			if failStopErr != nil {
				failStopErr = fmt.Errorf("dataplane: preserve fail-stopped Xray inbounds: %w", failStopErr)
			}
			return p.setFailed(cfg.Revision, errors.Join(inboundErr, routeStopErr, failStopErr))
		}
		rollbackErr := p.publishOutboundAndRoutes(recoveryCtx, previous, p.realms, previousAuthorizationRevision)
		if rollbackErr != nil {
			routeStopErr := p.failStopRoutes(recoveryCtx)
			failStopErr := p.xray.ReplaceInbounds(recoveryCtx, nil)
			if failStopErr != nil {
				failStopErr = fmt.Errorf("dataplane: fail-stop managed inbounds: %w", failStopErr)
			}
			return p.failStopRevocationApply(cfg.Revision, errors.Join(
				inboundErr,
				rollbackErr,
				routeStopErr,
				failStopErr,
			))
		}
		restoreErr := p.replaceVPNInbounds(recoveryCtx, previous.Inbounds, previous)
		if restoreErr != nil {
			return p.failStopRevocationApply(cfg.Revision, errors.Join(
				inboundErr,
				fmt.Errorf("dataplane: restore previous Xray inbounds: %w", restoreErr),
				p.failStopRoutes(recoveryCtx),
			))
		}
		return p.setFailed(cfg.Revision, inboundErr)
	}
	return p.commitApplied(&compiled, realms, cfg.Revision, digest)
}

func (p *Plane) Dial(ctx context.Context, request xraybridge.UserRequest) (net.Conn, error) {
	if p.isManagedRequest(request.InboundTag) {
		return p.dialManagedUser(ctx, request)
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
	p.applyMu.RLock()
	routes := p.routes.Load()
	peerTag := ""
	if routes != nil {
		peerTag = routes.users[request.InboundTag]
	}
	if peerTag == "" {
		p.applyMu.RUnlock()
		return nil, fmt.Errorf("dataplane: inbound %q has no applied exit peer", request.InboundTag)
	}
	runtime := p.currentRendr()
	var binding *rendradapter.CarrierBinding
	_, explicitIntent := routes.intents[request.InboundTag]
	if fromManaged && !explicitIntent {
		p.applyMu.RUnlock()
		return nil, net.ErrClosed
	}
	if _, pinned := runtime.(pinnedStreamRuntime); explicitIntent && (!pinned || p.xray == nil) {
		p.applyMu.RUnlock()
		return nil, errors.New("dataplane: route intent requires an immutable outbound pin")
	}
	if _, ok := runtime.(pinnedStreamRuntime); ok {
		lease, err := p.xray.PinStream(peerTag)
		if err != nil {
			p.applyMu.RUnlock()
			return nil, err
		}
		_, explicitIntent = routes.intents[request.InboundTag]
		ctx, binding, err = p.pinIntentLocked(ctx, routes, request.InboundTag, "tcp", lease)
		if err != nil {
			p.applyMu.RUnlock()
			return nil, err
		}
	}
	// A route handed off at a last-layer member names the nodes after it
	// in its sessions' OPEN (13 §8.2).
	exit := slices.Clone(routes.intents[request.InboundTag].Exit)
	p.applyMu.RUnlock()
	target := rendradapter.Destination{
		Host: request.Target.Address.String(),
		Port: uint16(request.Target.Port),
		Exit: exit,
	}
	if runtime == nil {
		return nil, errors.New("dataplane: rendr runtime unavailable")
	}
	if pinned, ok := runtime.(pinnedStreamRuntime); ok {
		attachInboundRelease(binding, finishInbound)
		transferred = true
		conn, err := pinned.DialWithCarrier(ctx, peerTag, target, binding)
		if err != nil || !explicitIntent {
			return conn, err
		}
		return watchIntentConn(ctx, conn)
	}
	return runtime.Dial(ctx, peerTag, target)
}

func (p *Plane) Status() Status {
	if p == nil {
		return Status{State: "unavailable", AppliedRevision: -1, AttemptedRevision: -1, ObservedAt: time.Now().UTC()}
	}
	fresh := p.reconcileMu.TryLock()
	if fresh {
		p.observeRuntime()
		p.reconcileMu.Unlock()
	}
	refusals := p.NodeRejections()
	counts := p.PrincipalCounts()
	p.stateMu.RLock()
	status := p.status
	status.EgressAuthorizationDenials = p.egressDenials.Load()
	status.NodeRefusals = refusals
	status.PrincipalCounts = counts
	status.ObservationFresh = fresh
	status.Listeners = append([]ListenerStatus(nil), p.status.Listeners...)
	p.stateMu.RUnlock()
	return status
}

func (p *Plane) Close() error {
	if p == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), planeShutdownTimeout)
	defer cancel()
	return p.CloseContext(ctx)
}

func (p *Plane) CloseContext(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(xrayrt.ErrShutdownIncomplete, errors.New("dataplane: nil shutdown context"))
	}
	p.closeMu.Lock()
	if p.closed {
		err := p.closeErr
		p.closeMu.Unlock()
		return err
	}
	p.beginClose()
	p.closeMu.Unlock()

	xrayError := p.xray.CloseContext(ctx)
	rendrError := p.waitRendrShutdown(ctx)
	userError := p.userManager.Close(ctx)
	if routes := p.routes.Load(); routes != nil && routes.policy != nil {
		userError = errors.Join(userError, routes.policy.Close(ctx))
	}
	result := errors.Join(rendrError, xrayError, userError)
	if errors.Is(userError, userruntime.ErrIncomplete) || errors.Is(userError, routingpolicy.ErrShutdownIncomplete) {
		return errors.Join(result, xrayrt.ErrShutdownIncomplete)
	}
	if errors.Is(result, xrayrt.ErrShutdownIncomplete) {
		return result
	}
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closeErr = result
	p.closed = true
	p.setState("stopped")
	return p.closeErr
}

func (p *Plane) ForceClose() error {
	if p == nil {
		return nil
	}
	p.closeMu.Lock()
	if p.closed {
		err := p.closeErr
		p.closeMu.Unlock()
		return err
	}
	p.beginClose()
	p.closeMu.Unlock()

	runtime := p.currentRendr()
	retirements, historicalRetirementError := p.rendrRetirementSnapshot()
	rendrError := normalizeRendrCloseError(historicalRetirementError)
	if runtime != nil {
		forceErr, completed := forceRendrRuntime(runtime, rendrForceCloseAttemptTimeout)
		if !completed {
			forceErr = errors.Join(forceErr, xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete)
		}
		rendrError = errors.Join(rendrError, normalizeRendrCloseError(forceErr))
	}
	select {
	case <-p.rendrDone:
		rendrError = errors.Join(rendrError, normalizeRendrCloseError(p.rendrError))
	default:
		rendrError = errors.Join(rendrError, xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete)
	}
	select {
	case <-p.operationDone:
		retirements, historicalRetirementError = p.rendrRetirementSnapshot()
		rendrError = errors.Join(rendrError, normalizeRendrCloseError(historicalRetirementError))
	default:
		rendrError = errors.Join(rendrError, xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete)
	}
	select {
	case <-p.factoryDone:
		retirements, historicalRetirementError = p.rendrRetirementSnapshot()
		rendrError = errors.Join(rendrError, normalizeRendrCloseError(historicalRetirementError))
	default:
		rendrError = errors.Join(rendrError, xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete)
	}
	for _, retirement := range retirements {
		select {
		case <-retirement.done:
			rendrError = errors.Join(rendrError, normalizeRendrCloseError(retirement.err))
		default:
			forceErr, completed := forceRendrRuntime(retirement.runtime, rendrForceCloseAttemptTimeout)
			if !completed {
				forceErr = errors.Join(forceErr, context.DeadlineExceeded)
			}
			rendrError = errors.Join(
				rendrError,
				normalizeRendrCloseError(forceErr),
				xrayrt.ErrShutdownIncomplete,
				rendradapter.ErrShutdownIncomplete,
			)
		}
	}
	xrayError := p.xray.ForceClose()
	userCtx, userCancel := context.WithTimeout(context.Background(), rendrForceCloseAttemptTimeout)
	userError := p.userManager.Close(userCtx)
	if routes := p.routes.Load(); routes != nil && routes.policy != nil {
		userError = errors.Join(userError, routes.policy.Close(userCtx))
	}
	userCancel()
	if errors.Is(userError, userruntime.ErrIncomplete) || errors.Is(userError, routingpolicy.ErrShutdownIncomplete) {
		userError = errors.Join(userError, xrayrt.ErrShutdownIncomplete)
	}
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closeErr = errors.Join(rendrError, xrayError, userError)
	if errors.Is(p.closeErr, xrayrt.ErrShutdownIncomplete) {
		p.setState("failed")
		return p.closeErr
	}
	p.closed = true
	p.setState("stopped")
	return p.closeErr
}

func (p *Plane) beginClose() {
	p.lifecycleMu.Lock()
	p.closing = true
	runtime := p.rendr
	p.lifecycleMu.Unlock()
	if p.rendrDone == nil {
		p.rendrDone = make(chan struct{})
	}
	if p.factoryDone == nil {
		p.factoryDone = make(chan struct{})
	}
	if p.operationDone == nil {
		p.operationDone = make(chan struct{})
	}
	p.rendrOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		p.revokeAllCarriers()
		p.revokeAllServices()
		p.revokeAllNests()
		p.setState("stopping")
		go func() {
			p.operationWG.Wait()
			close(p.operationDone)
		}()
		go func() {
			p.factoryWG.Wait()
			close(p.factoryDone)
		}()
		go func() {
			if runtime != nil {
				p.rendrError = runtime.CloseContext(context.Background())
			}
			close(p.rendrDone)
		}()
	})
}

func (p *Plane) waitRendrShutdown(ctx context.Context) error {
	select {
	case <-p.operationDone:
	case <-ctx.Done():
		return errors.Join(xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete, ctx.Err())
	}
	select {
	case <-p.rendrDone:
	case <-ctx.Done():
		return errors.Join(xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete, ctx.Err())
	}
	select {
	case <-p.factoryDone:
	case <-ctx.Done():
		return errors.Join(xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete, ctx.Err())
	}
	retirements, historicalRetirementError := p.rendrRetirementSnapshot()
	result := errors.Join(normalizeRendrCloseError(historicalRetirementError), normalizeRendrCloseError(p.rendrError))
	for _, retirement := range retirements {
		select {
		case <-retirement.done:
			result = errors.Join(result, normalizeRendrCloseError(retirement.err))
		case <-ctx.Done():
			return errors.Join(result, xrayrt.ErrShutdownIncomplete, rendradapter.ErrShutdownIncomplete, ctx.Err())
		}
	}
	return result
}

func (p *Plane) rendrRetirementSnapshot() ([]*rendrRetirement, error) {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	p.collectCompletedRetirementsLocked()
	retirementError := p.retirementCloseError
	for _, retirement := range p.retirements {
		select {
		case <-retirement.done:
			retirementError = errors.Join(retirementError, retirement.err)
		default:
		}
	}
	return append([]*rendrRetirement(nil), p.retirements...), retirementError
}

func (p *Plane) rendrRetirementHealthError() error {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	p.collectCompletedRetirementsLocked()
	var healthError error
	for _, retirement := range p.retirements {
		select {
		case <-retirement.done:
			healthError = errors.Join(healthError, retirement.err)
		default:
		}
	}
	return healthError
}

func (p *Plane) collectCompletedRetirementsLocked() {
	active := p.retirements[:0]
	for _, retirement := range p.retirements {
		select {
		case <-retirement.done:
			if retirement.err == nil {
				continue
			}
			if retirement.runtime == nil {
				p.retirementCloseError = errors.Join(p.retirementCloseError, retirement.err)
				continue
			}
			if retirement.runtime.Status().State == "stopped" {
				p.retirementCloseError = errors.Join(
					p.retirementCloseError,
					resolvedRendrRetirementError(retirement.err),
				)
				continue
			}
			active = append(active, retirement)
		default:
			active = append(active, retirement)
		}
	}
	p.retirements = active
}

func resolvedRendrRetirementError(err error) error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var result error
		for _, child := range joined.Unwrap() {
			result = errors.Join(result, resolvedRendrRetirementError(child))
		}
		return result
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return resolvedRendrRetirementError(wrapped.Unwrap())
	}
	if errors.Is(err, rendradapter.ErrShutdownIncomplete) ||
		errors.Is(err, xrayrt.ErrShutdownIncomplete) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func forceRendrRuntime(runtime rendrRuntime, timeout time.Duration) (error, bool) {
	if runtime == nil {
		return nil, true
	}
	result := make(chan error, 1)
	go func() { result <- runtime.ForceClose() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err, true
	case <-timer.C:
		return context.DeadlineExceeded, false
	}
}

func normalizeRendrCloseError(err error) error {
	if errors.Is(err, rendradapter.ErrShutdownIncomplete) {
		return errors.Join(xrayrt.ErrShutdownIncomplete, err)
	}
	return err
}

func (p *Plane) dialCarrier(ctx context.Context, peerTag, innerTarget string) (net.Conn, error) {
	return p.xray.Dial(ctx, peerTag, innerTarget)
}

// bindRendrDialers installs the carrier dialer and the terminal egress
// dialers. Egress re-reads the current principal table on every dial, so a
// runtime outlives principal changes and is never rotated for them.
func (p *Plane) bindRendrDialers(runtime rendrRuntime) error {
	if runtime == nil {
		return errors.New("dataplane: rendr runtime unavailable")
	}
	if err := runtime.SetDialers(p.dialCarrier, p.dialEgress); err != nil {
		return err
	}
	if packets, ok := runtime.(packetRuntime); ok {
		return packets.SetPacketEgressDialer(p.dialPacketEgress)
	}
	return nil
}

// dialEgress opens the final TCP connection of a flow a node principal
// carried here. Forwarding rights mean this node's normal egress (10 §4.3):
// the claim must still resolve to the current realm or grant principal, and
// egresspolicy's SSRF and private-space checks apply as for every caller.
// The claim is re-checked before and after each candidate dial.
func (p *Plane) dialEgress(ctx context.Context, request rendradapter.EgressRequest) (net.Conn, error) {
	if p == nil || p.xray == nil || request.Validate() != nil {
		return nil, errors.New("dataplane: egress flow claim is not authorized")
	}
	if request.Destination.Handoff() {
		return p.dialHandoff(ctx, request)
	}
	policy, authorized := p.forwardPolicy(request.Claim.Origin)
	if !authorized {
		p.egressDenials.Add(1)
		return nil, errors.New("dataplane: egress flow claim is not authorized")
	}
	if p.fencedHost(request.Claim.Origin, request.Destination.Host) {
		p.egressDenials.Add(1)
		return nil, errEgressOtherTree
	}
	candidates, err := egresspolicy.Resolve(
		ctx,
		p.egressLookup,
		policy,
		request.Destination.Host,
		request.Destination.Port,
	)
	if err != nil {
		if errors.Is(err, egresspolicy.ErrAddressDenied) {
			p.egressDenials.Add(1)
		}
		return nil, err
	}
	if p.fencedCandidates(request.Claim.Origin, candidates) {
		p.egressDenials.Add(1)
		return nil, errEgressOtherTree
	}
	var dialErr error
	for _, candidate := range candidates {
		if !p.egressTargetAuthorized(request.Claim.Origin, candidate) {
			p.egressDenials.Add(1)
			return nil, errors.New("dataplane: egress flow claim was revoked")
		}
		address := net.JoinHostPort(candidate.String(), fmt.Sprint(request.Destination.Port))
		conn, err := p.xray.DialFixed(ctx, xrayconfig.EgressOutboundTag, address)
		if err != nil {
			dialErr = errors.Join(dialErr, err)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if err := xrayegress.ConfirmReady(ctx, conn); err != nil {
			dialErr = errors.Join(dialErr, err)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if !p.egressTargetAuthorized(request.Claim.Origin, candidate) {
			_ = conn.Close()
			p.egressDenials.Add(1)
			return nil, errors.New("dataplane: egress flow claim was revoked")
		}
		return conn, nil
	}
	if dialErr == nil {
		dialErr = errors.New("dataplane: no permitted egress candidate")
	}
	return nil, dialErr
}

// forwardPolicy returns the egress policy for a flow admitted under claim,
// TCP and UDP alike: the normal egress while the claim's principal is
// current and may carry, nothing otherwise.
func (p *Plane) forwardPolicy(claim rendradapter.OriginClaim) (egresspolicy.Policy, bool) {
	if p == nil || !p.routes.Load().carrierClaimAllowed(claim) {
		return egresspolicy.Policy{}, false
	}
	if p.forwardEgressOverride != nil {
		return *p.forwardEgressOverride, true
	}
	return forwardEgressPolicy, true
}

func (p *Plane) egressClaimAuthorized(claim rendradapter.OriginClaim) bool {
	_, authorized := p.forwardPolicy(claim)
	return authorized
}

// publishOutboundAndRoutes installs the outbound generation and the route
// table together. When the new principal table takes authority from an
// account, everything admitted under it ends before this returns:
// carriers and realm-channel connections are closed, and the rendr
// sessions they admitted are reset with their egress closed (11 §10.7,
// 12 §12.2). Other sessions, client sessions included, are untouched. If
// that barrier does not complete in time the plane fail-stops.
//
// realms is the realm input compiled was built with; its directory views
// fence the egress of carried flows by tree.
func (p *Plane) publishOutboundAndRoutes(
	ctx context.Context,
	compiled *xrayconfig.Compiled,
	realms *realmInputs,
	authorizationRevision int64,
) (result error) {
	// Publication cancels obsolete native route lifetimes under applyMu; join
	// outside that lock because an in-flight authorization check needs it too.
	defer func() { result = errors.Join(result, p.waitNativeRetirements(ctx)) }()
	if compiled == nil {
		return errors.New("dataplane: no compiled configuration to publish")
	}
	if authorizationRevision < 0 {
		return errors.New("dataplane: invalid authorization revision")
	}
	routes, err := routesFrom(*compiled, authorizationRevision, realms.routeRealms())
	if err != nil {
		return err
	}
	revoke := principalRevocationRequired(p.routes.Load(), routes)
	p.applyMu.Lock()
	if _, err := p.xray.Apply(ctx, compiled.Outbound); err != nil {
		p.applyMu.Unlock()
		return err
	}
	if p.userManager != nil {
		if err := p.userManager.Apply(ctx, compiled.Users); err != nil {
			p.applyMu.Unlock()
			return errors.Join(ErrRendrAuthorizationUpdateFailStopped, err)
		}
	}
	p.storeRoutesLocked(routes)
	p.revokeUnauthorizedCarriers(routes)
	p.revokeUnauthorizedServices(routes)
	p.revokeUnauthorizedNests(routes)
	runtime := p.currentRendr()
	p.applyMu.Unlock()
	if !revoke || runtime == nil {
		return nil
	}
	revokeCtx, cancel := context.WithTimeout(ctx, rendrRevocationTimeout)
	err = runtime.RevokeOrigins(revokeCtx, func(claim rendradapter.OriginClaim) bool {
		return !routes.carrierClaimAllowed(claim)
	})
	cancel()
	if err == nil {
		return nil
	}
	recoveryCtx, cancelRecovery := context.WithTimeout(context.Background(), applyRecoveryTimeout)
	defer cancelRecovery()
	return errors.Join(
		ErrRendrAuthorizationUpdateFailStopped,
		fmt.Errorf("dataplane: revoke principal sessions: %w", err),
		p.failStopRoutes(recoveryCtx),
	)
}

func (p *Plane) failStopRoutes(ctx context.Context) error {
	p.applyMu.Lock()
	routes := newEmptyRouteTable()
	p.storeRoutesLocked(routes)
	p.revokeUnauthorizedCarriers(routes)
	p.revokeUnauthorizedServices(routes)
	p.revokeUnauthorizedNests(routes)
	current := p.currentRendr()
	p.revokeRuntimeCarriers(current)
	if current != nil {
		current.BeginClose()
	}
	p.applyMu.Unlock()
	return errors.Join(closeRendrRuntimeForRevocation(ctx, current), p.waitNativeRetirements(ctx))
}

func (p *Plane) failStopRevocationApply(revision int64, cause error) error {
	p.failStopped = true
	recoveryCtx, cancel := context.WithTimeout(context.Background(), applyRecoveryTimeout)
	defer cancel()
	if errors.Is(cause, ErrNativeRevocationIncomplete) || errors.Is(cause, ErrRouteRevocationIncomplete) {
		// A failed join must not leave the newly published admission live or
		// restore the revoked lifetime through an inbound rollback.
		cause = errors.Join(cause, p.failStopRoutes(recoveryCtx))
	}
	inboundErr := p.xray.ReplaceInbounds(recoveryCtx, nil)
	if inboundErr != nil {
		inboundErr = fmt.Errorf("dataplane: fail-stop managed Xray inbounds: %w", inboundErr)
	}
	errorCode := "runtime.authorization_update_fail_stopped"
	if errors.Is(cause, ErrRendrRevocationIncomplete) || errors.Is(cause, ErrNativeRevocationIncomplete) || errors.Is(cause, ErrRouteRevocationIncomplete) || inboundErr != nil {
		errorCode = "runtime.fail_stop_incomplete"
	}
	failure := publicerr.Wrap(errorCode, cause)
	markErr := p.markFailStopped(errorCode)
	return errors.Join(failure, inboundErr, markErr)
}

// FailStop revokes all managed admissions when the authoritative configuration
// can no longer be read. A later successful Apply restores the same revision.
func (p *Plane) FailStop(ctx context.Context, errorCode string) error {
	if p == nil {
		return errors.New("dataplane: nil plane")
	}
	if ctx == nil {
		return errors.New("dataplane: nil fail-stop context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if errorCode == "" {
		errorCode = "runtime.fail_stopped"
	}
	if !p.beginOperation() {
		return net.ErrClosed
	}
	defer p.operationWG.Done()
	p.reconcileMu.Lock()
	defer p.reconcileMu.Unlock()
	p.lifecycleMu.RLock()
	closing := p.closing || p.ctx == nil || p.ctx.Err() != nil
	p.lifecycleMu.RUnlock()
	if closing {
		return net.ErrClosed
	}
	routeErr := p.failStopRoutes(ctx)
	p.failStopped = true
	inboundErr := p.xray.ReplaceInbounds(ctx, nil)
	statusCode := errorCode
	if routeErr != nil || inboundErr != nil {
		statusCode = "runtime.fail_stop_incomplete"
	}
	markErr := p.markFailStopped(statusCode)
	if routeErr != nil || inboundErr != nil {
		var wrappedInbound error
		if inboundErr != nil {
			wrappedInbound = fmt.Errorf("dataplane: remove managed Xray inbounds: %w", inboundErr)
		}
		return errors.Join(routeErr, wrappedInbound, markErr)
	}
	return markErr
}

func (p *Plane) observeRuntime() {
	retirementErr := p.rendrRetirementHealthError()
	runtime := p.currentRendr()
	rendrStatus := rendradapter.RuntimeStatus{State: "unavailable", ObservedAt: time.Now().UTC()}
	if runtime != nil {
		rendrStatus = runtime.Status()
	}
	xrayStatus := p.xray.Status()
	managedTags := p.xray.ManagedInboundTags()
	routes := p.routes.Load()
	if routes == nil {
		routes = newEmptyRouteTable()
	}
	p.stateMu.Lock()
	p.status.Rendr = rendrStatus
	p.status.Xray = xrayStatus
	p.status.Listeners = listenerStatuses(p.listeners, p.requiredListeners, managedTags, routes)
	p.status.EgressAuthorizationRevision = routes.authorizationRevision
	p.status.EgressAuthorizationDigest = routes.authorizationDigest
	p.status.EgressAuthorizationSources = routes.forwardSources
	if retirementErr != nil && p.status.State == "running" {
		p.status.State = "degraded"
		p.status.LastErrorCode = "runtime.rendr_retirement_failed"
		p.status.LastError = publicerr.MessageCode(p.status.LastErrorCode)
	} else if retirementErr == nil &&
		p.status.State == "degraded" &&
		!p.status.FailStopped &&
		p.status.LastErrorCode == "runtime.rendr_retirement_failed" {
		p.status.State = "running"
		p.status.LastErrorCode = ""
		p.status.LastError = ""
	}
	p.stateMu.Unlock()
}

func (p *Plane) setAttemptIfOpen(ctx context.Context, revision int64, digest [32]byte) error {
	p.lifecycleMu.RLock()
	defer p.lifecycleMu.RUnlock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.stateMu.Lock()
	p.status.State = "applying"
	p.status.AttemptedRevision = revision
	p.status.AttemptedDigest = digest
	p.status.LastError = ""
	p.status.LastErrorCode = ""
	p.status.ObservedAt = time.Now().UTC()
	p.stateMu.Unlock()
	return nil
}

func (p *Plane) setApplied(
	revision int64,
	digest [32]byte,
	listeners map[string]string,
	requiredListeners map[string]bool,
) {
	p.stateMu.Lock()
	p.status.State = "running"
	p.status.AppliedRevision = revision
	p.status.AttemptedRevision = revision
	p.status.AppliedDigest = digest
	p.status.AttemptedDigest = digest
	p.status.LastError = ""
	p.status.LastErrorCode = ""
	p.status.FailStopped = false
	p.status.ObservedAt = time.Now().UTC()
	p.listeners = cloneListeners(listeners)
	p.requiredListeners = cloneRequiredListeners(requiredListeners)
	p.stateMu.Unlock()
}

// commitApplied runs after the candidate routes and listeners are published.
// Caller cancellation can no longer roll that mutation back, so lifecycle
// closure is the only condition that may reject the bookkeeping commit.
//
// realms is the realm input compiled was built with; it becomes current
// together with compiled.
func (p *Plane) commitApplied(compiled *xrayconfig.Compiled, realms *realmInputs, revision int64, digest [32]byte) error {
	if compiled == nil {
		return errors.New("dataplane: no compiled configuration to commit")
	}
	p.lifecycleMu.RLock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		p.lifecycleMu.RUnlock()
		return net.ErrClosed
	}
	previous := p.current
	p.current = compiled
	p.realms = realms
	p.failStopped = false
	p.setApplied(revision, digest, compiled.Listeners, compiled.RequiredListeners)
	p.lifecycleMu.RUnlock()
	if previous != nil && previous.Policy != nil && previous.Policy != compiled.Policy {
		_ = previous.Policy.Close(context.Background())
	}
	for _, generation := range p.xray.Status().Draining {
		if generation.CleanupError != "" {
			return p.setFailed(revision, publicerr.Errorf(
				"runtime.xray_cleanup_failed",
				"generation %d retirement remains pending",
				generation.Generation,
			))
		}
	}
	return nil
}

func (p *Plane) commitAppliedCurrent(revision int64, digest [32]byte) error {
	p.lifecycleMu.RLock()
	defer p.lifecycleMu.RUnlock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	p.stateMu.Lock()
	p.status.State = "running"
	p.status.AppliedRevision = revision
	p.status.AttemptedRevision = revision
	p.status.AppliedDigest = digest
	p.status.AttemptedDigest = digest
	p.status.LastError = ""
	p.status.LastErrorCode = ""
	p.status.FailStopped = false
	p.status.ObservedAt = time.Now().UTC()
	p.stateMu.Unlock()
	return nil
}

func (p *Plane) setFailed(revision int64, err error) error {
	p.lifecycleMu.RLock()
	defer p.lifecycleMu.RUnlock()
	if p.closing {
		return err
	}
	p.stateMu.Lock()
	p.status.State = "degraded"
	p.status.AttemptedRevision = revision
	p.status.LastError = sanitizeRuntimeError(err)
	p.status.LastErrorCode = publicerr.Code(err, "runtime.apply_failed")
	p.status.ObservedAt = time.Now().UTC()
	p.stateMu.Unlock()
	return err
}

func (p *Plane) markFailStopped(errorCode string) error {
	p.lifecycleMu.RLock()
	defer p.lifecycleMu.RUnlock()
	if p.closing || p.ctx == nil || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	p.stateMu.Lock()
	p.status.State = "degraded"
	p.status.LastError = publicerr.MessageCode(errorCode)
	p.status.LastErrorCode = publicerr.NormalizeCode(errorCode, "runtime.apply_failed")
	p.status.FailStopped = true
	p.status.ObservedAt = time.Now().UTC()
	p.stateMu.Unlock()
	return nil
}

func sanitizeRuntimeError(err error) string {
	return publicerr.Message(err, "runtime.apply_failed")
}

func (p *Plane) setState(state string) {
	p.stateMu.Lock()
	p.status.State = state
	p.status.ObservedAt = time.Now().UTC()
	p.stateMu.Unlock()
}

// routesFrom builds the route table for compiled. The principal table is
// validated here: a table the data plane must not act on fails the
// publication instead of being applied in part. realms are the directory
// views compiled was built with; they fence carried flows by tree.
func routesFrom(compiled xrayconfig.Compiled, authorizationRevision int64, realms *xrayconfig.RouteRealms) (*routeTable, error) {
	principals := compiledNodePrincipals(&compiled)
	routes := &routeTable{
		userPolicies:          compiled.Users,
		managed:               make(map[string]managedUserInbound),
		choices:               make(map[string]xrayconfig.DirectRouteBinding),
		policy:                compiled.Policy,
		intents:               make(map[string]xrayconfig.DirectRouteBinding),
		intentInbounds:        make(map[string]*core.InboundHandlerConfig),
		nativeInbounds:        make(map[string]*core.InboundHandlerConfig),
		users:                 make(map[string]string),
		nodePrincipals:        maps.Clone(principals),
		nodeFingerprints:      maps.Clone(compiledNodeFingerprints(&compiled)),
		waitingForRealm:       maps.Clone(compiled.WaitingForRealm),
		kinds:                 make(map[string]xrayconfig.RouteKind, len(compiled.Routes)),
		authorizationRevision: authorizationRevision,
	}
	if routes.nodePrincipals == nil {
		routes.nodePrincipals = map[string]realm.Principal{}
	}
	for _, inbound := range compiled.Inbounds {
		if inbound != nil && compiled.Routes[inbound.Tag].RouteIntentID != "" {
			routes.intentInbounds[inbound.Tag] = proto.Clone(inbound).(*core.InboundHandlerConfig)
		}
		if inbound != nil && compiled.Routes[inbound.Tag].Kind == xrayconfig.RouteNativeDirect {
			routes.nativeInbounds[inbound.Tag] = proto.Clone(inbound).(*core.InboundHandlerConfig)
		}
	}
	for tag, route := range compiled.Routes {
		// A both inbound carries managed user accounts next to the node
		// accounts; its user principals take the managed user path.
		if route.Kind == xrayconfig.RouteManagedUser || (route.Kind == xrayconfig.RouteNode && route.ManagedUsers) {
			routes.managed[tag] = managedUserInbound{ID: compiled.InboundIDs[tag], Required: route.ManagedUsers, Principals: maps.Clone(compiled.ManagedPrincipals[tag]), DefaultRoute: route.RouteIntentID, DefaultPeer: route.PeerTag, UserPolicies: compiled.Users}
		}
		if binding, ok := compiled.RouteIntents[route.RouteIntentID]; ok {
			binding.Networks = append([]string(nil), binding.Networks...)
			routes.intents[tag] = binding
		}
		routes.kinds[tag] = route.Kind
		if route.Kind == xrayconfig.RouteUser || route.Kind == xrayconfig.RouteNativePeer {
			routes.users[tag] = route.PeerTag
		}
	}
	for id, binding := range compiled.RouteIntents {
		binding.Networks = append([]string(nil), binding.Networks...)
		routes.choices[id] = binding
	}
	routes.handoffs = make(map[string]xrayconfig.DirectRouteBinding, len(compiled.Handoffs))
	for key, binding := range compiled.Handoffs {
		binding.Networks = append([]string(nil), binding.Networks...)
		routes.handoffs[key] = binding
	}
	routes.handoffViews = handoffViewsFrom(realms)
	if err := validatePrincipalTable(routes.nodePrincipals, routes.nodeFingerprints, routes.kinds); err != nil {
		return nil, err
	}
	routes.authorizationDigest, routes.forwardSources = principalTableSummary(routes.nodePrincipals, routes.nodeFingerprints)
	routes.fence = newTreeFence(realms, servedTrees(routes.nodePrincipals))
	// The configuration content digest that pins a VPN device to the policy
	// generation it was attached under.
	routes.sourceDigest = compiled.SourceDigest
	return routes, nil
}

// newEmptyRouteTable is the fail-stopped table: no route, no principal.
func newEmptyRouteTable() *routeTable {
	return &routeTable{
		users:                 map[string]string{},
		nodePrincipals:        map[string]realm.Principal{},
		kinds:                 map[string]xrayconfig.RouteKind{},
		authorizationRevision: -1,
		authorizationDigest:   failStopAuthorizationDigest,
	}
}

func cloneListeners(listeners map[string]string) map[string]string {
	cloned := make(map[string]string, len(listeners))
	for tag, address := range listeners {
		cloned[tag] = address
	}
	return cloned
}

func cloneRequiredListeners(required map[string]bool) map[string]bool {
	cloned := make(map[string]bool, len(required))
	for tag, value := range required {
		cloned[tag] = value
	}
	return cloned
}

func listenerStatuses(
	configured map[string]string,
	required map[string]bool,
	activeTags []string,
	routes *routeTable,
) []ListenerStatus {
	active := make(map[string]bool, len(activeTags))
	for _, tag := range activeTags {
		active[tag] = true
	}
	tags := make([]string, 0, len(configured)+len(active))
	for tag := range configured {
		tags = append(tags, tag)
	}
	for tag := range active {
		if _, ok := configured[tag]; !ok {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	result := make([]ListenerStatus, 0, len(tags))
	for _, tag := range tags {
		address, configuredHere := configured[tag]
		requiredHere := required[tag]
		state := "missing"
		switch {
		case configuredHere && routes != nil && routes.waitingForRealm[tag] && !active[tag]:
			state = ListenerWaitingForRealm
		case !configuredHere:
			state = "unexpected"
		case !requiredHere && active[tag]:
			state = "unexpected"
		case !requiredHere:
			state = "unavailable"
		case routes != nil && (routes.kinds[tag] == xrayconfig.RouteUser || routes.kinds[tag] == xrayconfig.RouteNativePeer) && routes.users[tag] == "":
			state = "unavailable"
		case isNodeRoute(routes, tag) && !hasPrincipalForTag(routes, tag):
			state = "unavailable"
		case active[tag]:
			state = "bound"
		}
		result = append(result, ListenerStatus{Tag: tag, Listen: address, State: state, Required: requiredHere})
	}
	return result
}

// Handoff implements xraybridge.Carrier. The account must resolve to a
// current realm or grant principal on a node route; the carrier is then
// counted against the global, per-principal and per-source limits and
// injected with an origin claim naming that principal, never a node.
func (p *Plane) Handoff(ctx context.Context, request xraybridge.CarrierRequest, conn net.Conn) error {
	if p == nil || conn == nil || request.AuthenticatedUser == "" {
		return errCarrierPrincipal
	}
	p.applyMu.RLock()
	tag := p.logicalInboundTag(request.InboundTag)
	principal, fingerprint, ok := p.routes.Load().nodeAccount(tag, request.AuthenticatedUser)
	if !ok || !serviceAllowed(xraybridge.ServiceCarrier, principal.Class) {
		p.applyMu.RUnlock()
		if ok {
			p.principalCounts.refusal(tag, principal)
			return fmt.Errorf("dataplane: carrier service is not allowed: %w", xraybridge.ErrServiceRefused)
		}
		return errCarrierPrincipal
	}
	claim := rendradapter.OriginClaim{
		Assurance:       rendradapter.OriginAssuranceXrayBearer,
		Principal:       principal,
		InboundTag:      tag,
		PrincipalHandle: request.AuthenticatedUser,
		KeyFingerprint:  fingerprint,
	}
	if claim.Validate() != nil {
		p.applyMu.RUnlock()
		return errCarrierPrincipal
	}
	tracked := newCloseObservedConn(conn)
	p.lifecycleMu.RLock()
	runtime := p.rendr
	closing := p.closing
	if closing || runtime == nil {
		p.lifecycleMu.RUnlock()
		p.applyMu.RUnlock()
		return errors.New("dataplane: rendr runtime unavailable")
	}
	p.carrierMu.Lock()
	admitted := p.carriers.admit(tracked, principalAdmission{
		inboundTag: tag, handle: request.AuthenticatedUser, principal: principal, fingerprint: fingerprint,
		service: xraybridge.ServiceCarrier, source: sourcePrefix(request.Source), runtime: runtime,
	}, rendradapter.MaxAcceptedSessions, maxActiveCarriersPerPrincipal, maxActiveCarriersPerSource)
	p.carrierMu.Unlock()
	p.lifecycleMu.RUnlock()
	p.applyMu.RUnlock()
	if !admitted {
		p.principalCounts.refusal(tag, principal)
		return ErrCarrierAdmissionLimit
	}
	p.principalCounts.carrier(tag, principal)
	defer func() {
		p.carrierMu.Lock()
		p.carriers.release(tracked)
		p.carrierMu.Unlock()
	}()
	if err := runtime.InjectCarrier(ctx, claim, tracked); err != nil {
		_ = tracked.Close()
		return err
	}
	select {
	case <-tracked.done:
		return nil
	case <-ctx.Done():
		_ = tracked.Close()
		return ctx.Err()
	}
}

func (p *Plane) revokeRuntimeCarriers(runtime rendrRuntime) {
	if runtime == nil {
		return
	}
	p.revokeCarriers(func(admission principalAdmission) bool {
		return admission.runtime == runtime
	})
}

func (p *Plane) revokeAllCarriers() {
	p.revokeCarriers(func(principalAdmission) bool { return true })
}

func (p *Plane) revokeCarriers(shouldRevoke func(principalAdmission) bool) {
	p.carrierMu.Lock()
	revoke := p.carriers.matching(shouldRevoke)
	p.carrierMu.Unlock()
	for _, conn := range revoke {
		conn.Interrupt()
	}
}

// revokeUnauthorizedCarriers closes every carrier whose account no longer
// resolves to the principal it was admitted under: removed, or changed in
// any field, including a demotion to stale that keeps the handle, or whose
// epoch key was replaced.
func (p *Plane) revokeUnauthorizedCarriers(routes *routeTable) {
	p.revokeCarriers(func(admission principalAdmission) bool {
		return !routes.principalAllows(admission.inboundTag, admission.handle, admission.principal, admission.fingerprint, xraybridge.ServiceCarrier)
	})
}

type closeObservedConn struct {
	net.Conn
	done      chan struct{}
	startOnce sync.Once
	errMu     sync.Mutex
	closeErr  error
}

func newCloseObservedConn(conn net.Conn) *closeObservedConn {
	return &closeObservedConn{Conn: conn, done: make(chan struct{})}
}

func (c *closeObservedConn) Close() error {
	c.startClose()
	<-c.done
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.closeErr
}

// Interrupt starts transport retirement without allowing a broken Close
// implementation to delay authorization revocation. Handoff still waits on
// done, preserving its connection-ownership contract.
func (c *closeObservedConn) Interrupt() {
	c.startClose()
}

func (c *closeObservedConn) startClose() {
	c.startOnce.Do(func() { go c.closeUnderlying() })
}

func (c *closeObservedConn) closeUnderlying() {
	err := c.Conn.Close()
	c.errMu.Lock()
	c.closeErr = err
	c.errMu.Unlock()
	close(c.done)
}

func (c *closeObservedConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return rendradapter.ErrHalfCloseUnsupported
}
