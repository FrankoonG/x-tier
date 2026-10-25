package daemon

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// The daemon's realm service (14 WP2.6): the realm state machine over the
// RealmKeyring and RealmDirectory objects, the per-tree directories and the
// realm channel, served through the data plane's realm handler and dialled
// through a private Xray instance. A change of the keyring is a committed
// realm generation; the reconcile loop applies it on the same path as a
// config revision (12 §12.2). Directory changes never recompile anything
// (12 §6.1).

// realmAwarePlane is a runtime plane that derives node accounts and routes
// from realm state. ApplyRealms compiles cfg with the realm inputs and must
// recompile when generation differs from the one it last applied, even if
// the config revision did not change.
type realmAwarePlane interface {
	ApplyRealms(ctx context.Context, cfg configstore.Config, node *xrayconfig.NodeRealms, routes *xrayconfig.RouteRealms, generation uint64) error
}

// The data plane the daemon starts must take realm inputs; without them
// every node inbound would wait for a realm forever.
var (
	_ realmAwarePlane   = (*dataplane.Plane)(nil)
	_ realmChannelPlane = (*dataplane.Plane)(nil)
	_ handoffPlane      = (*dataplane.Plane)(nil)
)

// handoffPlane hands via-forward sessions off along onward legs it compiles
// on demand (dataplane.Plane, 13 §8.2): the hook wakes the reconcile loop,
// and the generation, part of the realm inputs, makes it compile them.
type handoffPlane interface {
	SetHandoffHook(func())
	HandoffGeneration() uint64
}

// handoffGeneration is the plane's hand-off demand generation, 0 for a
// plane that does not hand off.
func (d *Daemon) handoffGeneration() uint64 {
	if plane, ok := d.plane.(handoffPlane); ok {
		return plane.HandoffGeneration()
	}
	return 0
}

// errRealmPlane reports a runtime plane that cannot apply realm state while
// the realm service runs. It is an error, never a silent skip: the node's
// inbounds would otherwise stay waiting for a realm that exists.
var errRealmPlane = errors.New("daemon: runtime plane cannot apply realm state")

// realmChannelPlane installs the realm-channel handler (dataplane.Plane).
type realmChannelPlane interface {
	SetRealmHandler(dataplane.RealmHandler)
}

// realmStartRetry spaces attempts to start the realm service while the node
// has no identity yet.
const realmStartRetry = 5 * time.Second

type realmRuntime struct {
	service *realmsync.Service
	dialer  *realmsync.XrayDialer
	node    identity.NodeID
	cancel  context.CancelFunc
	done    chan struct{}
	// targets is the transit target verifier protocol nesting and port
	// mapping share (13 §5.4); nil when it could not be built.
	targets *transit.Verifier
	// planner decides how routes reach their terminals (13 §4); nil when
	// its trial instance could not start. plannerDone closes when it
	// stopped.
	planner     *transit.Planner
	trial       *transit.XrayTrial
	plannerDone chan struct{}
}

// errRealmIdentity reports a configured node identity that is not the one
// the identity seed derives; realm keys are bound to the seed's NodeID.
var errRealmIdentity = errors.New("daemon: configured node identity differs from the identity seed")

// realmHooks connect the realm service to the daemon's reconcile loop.
type realmHooks struct {
	// changed is called when the keys or the route inputs moved; it must
	// not block.
	changed func()
	// awaitKeys blocks until the plane applied a key generation.
	awaitKeys func(ctx context.Context, generation uint64) error
}

// startRealmRuntime opens the realm service. It returns nil and no error
// while the node has no identity seed: realms need one, and the operator
// creates it.
func startRealmRuntime(ctx context.Context, store *statestore.Store, configuredNode string, hooks realmHooks) (*realmRuntime, error) {
	seed, err := identity.LoadStoreSeed(store)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		return nil, err
	}
	if configuredNode != "" && configuredNode != string(node.NodeID()) {
		return nil, errRealmIdentity
	}
	recipient, err := realmkey.DeriveRecipientKey(seed)
	if err != nil {
		return nil, err
	}
	states, err := realmstate.Open(realmstate.Config{State: store, Identity: node, Recipient: recipient})
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	dialer, err := realmsync.NewXrayDialer(runCtx)
	if err != nil {
		cancel()
		return nil, err
	}
	service, err := realmsync.Open(realmsync.Config{Store: states, Identity: node, Recipient: recipient.Public(), Dialer: dialer,
		OnKeysChanged: hooks.changed, OnRoutesChanged: hooks.changed, AwaitKeys: hooks.awaitKeys})
	if err != nil {
		cancel()
		_ = dialer.Close()
		return nil, err
	}
	runtime := &realmRuntime{service: service, dialer: dialer, node: node.NodeID(), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(runtime.done)
		service.Run(runCtx)
	}()
	runtime.planner, runtime.trial, runtime.plannerDone = startTransitPlanner(runCtx, service, hooks.changed)
	return runtime, nil
}

func (r *realmRuntime) close() error {
	if r == nil {
		return nil
	}
	r.cancel()
	err := r.service.Close()
	<-r.done
	if r.plannerDone != nil {
		<-r.plannerDone
	}
	return errors.Join(err, r.dialer.Close(), r.trial.Close())
}

// realmState is the daemon's view of the realm service.
type realmState struct {
	mu          sync.Mutex
	runtime     *realmRuntime
	lastAttempt time.Time
	// lastNode is the configured NodeID at the last attempt. A new one
	// (identity init) is retried at once rather than after realmStartRetry.
	lastNode  string
	lastError error
	// inputs numbers the realm inputs handed to the plane: it moves
	// whenever the key generation or the route generation of the realm
	// service moves (realmInputs). applied is the inputs the plane last
	// applied; appliedOK is false until it applied any.
	inputs    uint64
	lastSeen  realmInputs
	applied   realmInputs
	appliedOK bool
	// appliedCh is closed, and replaced, whenever the plane applied realm
	// inputs (awaitRealmKeys).
	appliedCh chan struct{}
}

// realmInputs are the realm service generations a compile depends on: the
// keys (12 §12.2), what routes are compiled from (13 §4.1) and the transit
// planner's choices (13 §4.1: a new realisation, a new outbound
// generation).
type realmInputs struct {
	keys, routes, transit uint64
	// handoff is the data plane's demand for onward legs of via-forward
	// hand-offs (13 §8.2): a new leg compiles like a new realisation.
	handoff uint64
	// links digests the hand-off hop members the link samples did not
	// reach (unreachableHops), which an automatic hand-off passes over.
	links uint64
}

func realmInputsOf(service *realmsync.Service) realmInputs {
	return realmInputs{keys: service.KeyGeneration(), routes: service.RouteGeneration()}
}

// Realms returns the realm service, or nil while it is unavailable (no
// identity seed yet, or it failed to start). The control API (14 WP2.7)
// runs realm operations through it.
func (d *Daemon) Realms() *realmsync.Service {
	if d == nil {
		return nil
	}
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	if d.realm.runtime == nil {
		return nil
	}
	return d.realm.runtime.service
}

// RealmServiceError reports why the realm service is not running; nil when
// it runs or when the node simply has no identity yet.
func (d *Daemon) RealmServiceError() error {
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	return d.realm.lastError
}

// ensureRealmRuntime starts the realm service if it is not running, at most
// once per realmStartRetry unless the configured identity changed, and
// installs its handler on the data plane. Identity init commits the new
// NodeID, so the realm service is up as soon as that revision applies
// instead of up to realmStartRetry later.
func (d *Daemon) ensureRealmRuntime(cfg configstore.Config) {
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	if d.realm.runtime != nil || d.stateStore == nil {
		return
	}
	now := time.Now()
	if !d.realm.lastAttempt.IsZero() && now.Sub(d.realm.lastAttempt) < realmStartRetry && cfg.Node.NodeID == d.realm.lastNode {
		return
	}
	d.realm.lastAttempt, d.realm.lastNode = now, cfg.Node.NodeID
	runtime, err := startRealmRuntime(d.ctx, d.stateStore, cfg.Node.NodeID, realmHooks{changed: d.wakeReconcile, awaitKeys: d.awaitRealmKeys})
	d.realm.lastError = err
	if err != nil || runtime == nil {
		return
	}
	d.realm.runtime = runtime
	runtime.service.SetLocal(d.localInfo(cfg))
	if plane, ok := d.plane.(realmChannelPlane); ok {
		service := runtime.service
		plane.SetRealmHandler(func(ctx context.Context, conn *dataplane.RealmConn) error {
			switch conn.Service() {
			case xraybridge.ServiceControl:
				return service.ServeControl(ctx, conn, d.serveRemoteControl)
			case xraybridge.ServiceTransit:
				return d.serveTransit(ctx, conn)
			}
			return service.ServeConn(ctx, conn)
		})
	}
	if plane, ok := d.plane.(handoffPlane); ok {
		plane.SetHandoffHook(d.wakeReconcile)
	}
	runtime.targets = d.newRuntimeTargets(runtime)
	d.installTransitTargets(runtime)
	d.attachTransit(runtime)
}

// stopRealmRuntime removes the handler and closes the realm service.
func (d *Daemon) stopRealmRuntime() error {
	d.realm.mu.Lock()
	runtime := d.realm.runtime
	d.realm.runtime = nil
	d.realm.mu.Unlock()
	if runtime == nil {
		return nil
	}
	if plane, ok := d.plane.(realmChannelPlane); ok {
		plane.SetRealmHandler(nil)
	}
	d.removeTransitTargets()
	d.attachTransit(nil)
	return runtime.close()
}

// awaitRealmKeys blocks until the plane applied realm inputs of key
// generation generation or a later one, or ctx ends: from then on this
// node's listeners accept that generation's node accounts. The realm
// service announces a new epoch only after it (realmsync.Config.AwaitKeys).
func (d *Daemon) awaitRealmKeys(ctx context.Context, generation uint64) error {
	for {
		d.realm.mu.Lock()
		if d.realm.appliedOK && d.realm.applied.keys >= generation {
			d.realm.mu.Unlock()
			return nil
		}
		if d.realm.appliedCh == nil {
			d.realm.appliedCh = make(chan struct{})
		}
		applied := d.realm.appliedCh
		d.realm.mu.Unlock()
		select {
		case <-applied:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// realmPending reports whether the plane has not yet applied the current
// realm generation. While the realm service runs, a plane without realm
// support always is, so the reconcile loop keeps reporting errRealmPlane.
func (d *Daemon) realmPending() bool {
	service := d.Realms()
	if service == nil {
		return false
	}
	if _, ok := d.plane.(realmAwarePlane); !ok {
		return true
	}
	current := realmInputsOf(service)
	current.transit = d.transitPlanGeneration()
	current.handoff = d.handoffGeneration()
	_, current.links = d.unreachableHops(service)
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	return !d.realm.appliedOK || d.realm.applied != current
}

// applyPlane applies cfg, with the current realm inputs while the realm
// service runs (a plane that cannot take them fails with errRealmPlane),
// and then republishes this node's directory records from the
// applied configuration.
func (d *Daemon) applyPlane(ctx context.Context, cfg configstore.Config) error {
	d.ensureRealmRuntime(cfg)
	service := d.Realms()
	if service != nil {
		plane, ok := d.plane.(realmAwarePlane)
		if !ok {
			return errRealmPlane
		}
		// Read the generations before the inputs, so a change in between
		// is seen as pending and applied again.
		current := realmInputsOf(service)
		current.transit = d.transitPlanGeneration()
		current.handoff = d.handoffGeneration()
		_, current.links = d.unreachableHops(service)
		d.realm.mu.Lock()
		if current != d.realm.lastSeen || d.realm.inputs == 0 {
			d.realm.inputs++
			d.realm.lastSeen = current
		}
		generation := d.realm.inputs
		d.realm.mu.Unlock()
		if err := plane.ApplyRealms(ctx, cfg, service.NodeRealms(), d.routeRealms(service), generation); err != nil {
			return err
		}
		d.realm.mu.Lock()
		d.realm.applied, d.realm.appliedOK = current, true
		if d.realm.appliedCh != nil {
			close(d.realm.appliedCh)
			d.realm.appliedCh = nil
		}
		d.realm.mu.Unlock()
	} else if err := d.plane.Apply(ctx, cfg); err != nil {
		return err
	}
	if service != nil {
		service.SetLocal(d.localInfo(cfg))
	}
	return nil
}
