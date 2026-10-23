package daemon

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// realmPlane is a healthy plane that takes realm inputs and records them.
type realmPlane struct {
	mu          sync.Mutex
	status      dataplane.Status
	generations []uint64
	realms      [][]realm.RealmID
	plainApply  int
	handler     dataplane.RealmHandler
	applied     chan struct{}
	// held, when set, holds ApplyRealms until it is closed.
	held chan struct{}
}

func (p *realmPlane) Close() error { return nil }
func (p *realmPlane) Status() dataplane.Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status
}
func (p *realmPlane) Apply(context.Context, configstore.Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.plainApply++
	return nil
}
func (p *realmPlane) ApplyRealms(ctx context.Context, _ configstore.Config, node *xrayconfig.NodeRealms, routes *xrayconfig.RouteRealms, generation uint64) error {
	p.mu.Lock()
	held := p.held
	p.mu.Unlock()
	if held != nil {
		select {
		case <-held:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.mu.Lock()
	p.generations = append(p.generations, generation)
	p.realms = append(p.realms, slices.Clone(node.Realms))
	p.mu.Unlock()
	if node.Keys == nil || routes.Keys != node.Keys || node.Node != routes.Self {
		panic("realm inputs do not share the live keyring and node")
	}
	select {
	case p.applied <- struct{}{}:
	default:
	}
	return nil
}
func (p *realmPlane) SetRealmHandler(handler dataplane.RealmHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handler = handler
}

func (p *realmPlane) last() (uint64, []realm.RealmID, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.generations) == 0 {
		return 0, nil, 0
	}
	return p.generations[len(p.generations)-1], p.realms[len(p.realms)-1], len(p.generations)
}

func realmTestDaemon(t *testing.T, withSeed bool) (*Daemon, *realmPlane, identity.NodeID) {
	t.Helper()
	store, configPath := testDaemonStore(t)
	cfg := configstore.DefaultConfig()
	var node identity.NodeID
	if withSeed {
		ident, err := identity.CreateStore(store)
		if err != nil {
			t.Fatal(err)
		}
		node = ident.NodeID()
		public := ident.Public()
		cfg.Node = configstore.NodeConfig{NodeID: string(public.NodeID), PublicKey: public.PublicKey, DisplayName: "n1"}
	}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	cfg, err := configstore.LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plane := &realmPlane{applied: make(chan struct{}, 8), status: dataplane.Status{
		State: "running", AppliedRevision: cfg.Revision, AttemptedRevision: cfg.Revision,
		AppliedDigest: digest, AttemptedDigest: digest, ObservedAt: time.Now().UTC(),
		Rendr: rendradapter.RuntimeStatus{State: "running"},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		ctx: ctx, cancel: cancel, runtimeConfigPath: configPath, stateStore: store, plane: plane,
		reconcileDone: make(chan struct{}), state: controlapi.DaemonStateRunning,
		configuration: controlapi.ConfigurationStatus{SchemaVersion: configstore.CurrentSchemaVersion, LastKnownGoodRevision: cfg.Revision},
	}
	d.ensureRealmRuntime(cfg)
	go d.reconcileLoop(cfg.Revision)
	t.Cleanup(func() {
		cancel()
		<-d.reconcileDone
		if err := d.stopRealmRuntime(); err != nil {
			t.Error(err)
		}
	})
	return d, plane, node
}

func waitApplied(t *testing.T, plane *realmPlane, want func(uint64, []realm.RealmID) bool) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if generation, realms, n := plane.last(); n > 0 && want(generation, realms) {
			return
		}
		select {
		case <-plane.applied:
		case <-deadline:
			generation, realms, n := plane.last()
			t.Fatalf("plane applied %d times, last generation %d realms %v", n, generation, realms)
		}
	}
}

// A keyring change is a committed realm generation: the reconcile loop
// applies it with the config revision unchanged (12 §12.2), and the realm
// handler is installed on the plane.
func TestRealmGenerationIsAppliedLikeARevision(t *testing.T) {
	d, plane, node := realmTestDaemon(t, true)
	service := d.Realms()
	if service == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	if service.Self() != node {
		t.Fatal("realm service runs as another node")
	}
	plane.mu.Lock()
	installed := plane.handler != nil
	plane.mu.Unlock()
	if !installed {
		t.Fatal("realm handler not installed on the plane")
	}
	// The plane is handed a generation that moves whenever the keys (or
	// the route inputs) of the realm service move.
	var start uint64
	waitApplied(t, plane, func(generation uint64, realms []realm.RealmID) bool { start = generation; return len(realms) == 0 })
	created, err := service.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	waitApplied(t, plane, func(generation uint64, realms []realm.RealmID) bool {
		return generation != start && slices.Equal(realms, []realm.RealmID{created.ID})
	})
	if _, _, n := plane.last(); n > 3 {
		t.Fatalf("an unchanged generation was applied again: %d applies", n)
	}
	plane.mu.Lock()
	plain := plane.plainApply
	plane.mu.Unlock()
	if plain != 0 {
		t.Fatalf("a realm-aware plane got %d plain applies", plain)
	}
}

// The realm service announces a new epoch only once this node's listeners
// run its accounts (realmsync.Config.AwaitKeys): awaitRealmKeys returns
// when the plane applied the key generation, not when it was committed.
func TestAwaitRealmKeysWaitsForThePlane(t *testing.T) {
	d, plane, _ := realmTestDaemon(t, true)
	service := d.Realms()
	if service == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	waitApplied(t, plane, func(uint64, []realm.RealmID) bool { return true })
	before := service.KeyGeneration()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.awaitRealmKeys(ctx, before); err != nil {
		t.Fatalf("an applied generation is awaited: %v", err)
	}
	release := make(chan struct{})
	plane.mu.Lock()
	plane.held = release
	plane.mu.Unlock()
	created, err := service.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	generation := service.KeyGeneration()
	if generation == before {
		t.Fatal("creating a realm did not move the key generation")
	}
	short, cancelShort := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelShort()
	if err := d.awaitRealmKeys(short, generation); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("awaitRealmKeys before the plane applied the keys = %v", err)
	}
	plane.mu.Lock()
	plane.held = nil
	plane.mu.Unlock()
	close(release)
	if err := d.awaitRealmKeys(ctx, generation); err != nil {
		t.Fatalf("awaitRealmKeys after the plane applied the keys = %v", err)
	}
	if _, realms, _ := plane.last(); !slices.Contains(realms, created.ID) {
		t.Fatalf("the plane runs realms %v without the new one", realms)
	}
}

func TestRealmServiceWaitsForAnIdentity(t *testing.T) {
	d, plane, _ := realmTestDaemon(t, false)
	if d.Realms() != nil || d.RealmServiceError() != nil {
		t.Fatalf("realm service without an identity: %v", d.RealmServiceError())
	}
	time.Sleep(300 * time.Millisecond)
	if _, _, n := plane.last(); n != 0 {
		t.Fatal("realm inputs applied without a realm service")
	}
}

// Identity init commits the new NodeID; the realm service starts as soon as
// that configuration is seen, not up to realmStartRetry later, so a realm
// command right after identity init does not answer realm.unavailable.
func TestRealmServiceStartsAtOnceAfterIdentityInit(t *testing.T) {
	d, _, _ := realmTestDaemon(t, false)
	if d.Realms() != nil {
		t.Fatal("realm service without an identity")
	}
	ident, err := identity.CreateStore(d.stateStore)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	public := ident.Public()
	cfg.Node = configstore.NodeConfig{NodeID: string(public.NodeID), PublicKey: public.PublicKey, DisplayName: "n1"}
	d.ensureRealmRuntime(cfg)
	if d.Realms() == nil {
		t.Fatalf("realm service did not start right after identity init: %v", d.RealmServiceError())
	}
}

// plainPlane is a healthy plane that cannot take realm inputs.
type plainPlane struct{ status dataplane.Status }

func (p *plainPlane) Close() error                                    { return nil }
func (p *plainPlane) Status() dataplane.Status                        { return p.status }
func (p *plainPlane) Apply(context.Context, configstore.Config) error { return nil }

// While the realm service runs, a plane that cannot apply realm state is an
// error, never a silent skip that leaves node inbounds waiting forever.
func TestRealmStateOnAPlaneWithoutRealmSupportIsAnError(t *testing.T) {
	store, configPath := testDaemonStore(t)
	ident, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	public := ident.Public()
	cfg := configstore.DefaultConfig()
	cfg.Node = configstore.NodeConfig{NodeID: string(public.NodeID), PublicKey: public.PublicKey, DisplayName: "n1"}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{ctx: ctx, cancel: cancel, runtimeConfigPath: configPath, stateStore: store, plane: &plainPlane{}}
	t.Cleanup(func() {
		if err := d.stopRealmRuntime(); err != nil {
			t.Error(err)
		}
	})
	d.ensureRealmRuntime(cfg)
	if d.Realms() == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	if !d.realmPending() {
		t.Fatal("a plane without realm support reports the realm generation applied")
	}
	if err := d.applyPlane(ctx, cfg); !errors.Is(err, errRealmPlane) {
		t.Fatalf("applyPlane = %v, want %v", err, errRealmPlane)
	}
}

// The reported failure end to end: with the real data plane, creating a
// realm makes the reconcile loop apply it and the node inbound leaves
// waiting_for_realm and binds.
func TestCreatingARealmBindsTheNodeInboundOfTheDataPlane(t *testing.T) {
	store, configPath := testDaemonStore(t)
	ident, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	public := ident.Public()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	cfg := configstore.DefaultConfig()
	cfg.Node = configstore.NodeConfig{NodeID: string(public.NodeID), PublicKey: public.PublicKey, DisplayName: "n1"}
	cfg.Inbounds = []configstore.InboundConfig{{ID: "node-in", Name: "node-in", Purpose: "node", Protocol: "vless", Listen: address, Enabled: true}}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg, err = configstore.LoadStore(store); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	plane, err := dataplane.StartWithCertificates(ctx, cfg, store)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	d := &Daemon{
		ctx: ctx, cancel: cancel, runtimeConfigPath: configPath, stateStore: store, plane: plane,
		reconcileDone: make(chan struct{}), state: controlapi.DaemonStateRunning,
		configuration: controlapi.ConfigurationStatus{SchemaVersion: configstore.CurrentSchemaVersion, LastKnownGoodRevision: cfg.Revision},
	}
	d.ensureRealmRuntime(cfg)
	go d.reconcileLoop(cfg.Revision)
	t.Cleanup(func() {
		cancel()
		<-d.reconcileDone
		if err := d.stopRealmRuntime(); err != nil {
			t.Error(err)
		}
		if err := plane.Close(); err != nil {
			t.Error(err)
		}
	})
	tag := configstore.InboundRuntimeTag(cfg.Inbounds[0])
	state := func() string {
		for _, listener := range plane.Status().Listeners {
			if listener.Tag == tag {
				return listener.State
			}
		}
		return ""
	}
	if got := state(); got != dataplane.ListenerWaitingForRealm {
		t.Fatalf("node listener before any realm = %q", got)
	}
	service := d.Realms()
	if service == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	if _, err := service.Create("R"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for state() != "bound" {
		if time.Now().After(deadline) {
			t.Fatalf("node listener after a realm was created = %q, want bound", state())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if d.realmPending() {
		t.Fatal("the realm generation is still pending after the listener bound")
	}
}
