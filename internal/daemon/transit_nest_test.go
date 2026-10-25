package daemon

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/transit"
)

// installedTargets records what the realm runtime installed on each test
// plane; realmPlane is shared with the other realm tests.
var installedTargets sync.Map // *realmPlane -> []dataplane.TransitTargets

func (p *realmPlane) SetTransitTargets(targets dataplane.TransitTargets) {
	previous, _ := installedTargets.Load(p)
	list, _ := previous.([]dataplane.TransitTargets)
	installedTargets.Store(p, append(list, targets))
}

func transitTargetsOf(p *realmPlane) []dataplane.TransitTargets {
	value, _ := installedTargets.Load(p)
	list, _ := value.([]dataplane.TransitTargets)
	return list
}

// The realm runtime gives the plane a nesting target checker over its own
// directories, and takes it back when it stops: without a realm runtime
// every nesting request is refused.
func TestRealmRuntimeInstallsTheNestingTargetChecker(t *testing.T) {
	d, plane, _ := realmTestDaemon(t, true)
	installed := transitTargetsOf(plane)
	if len(installed) != 1 || installed[0] == nil {
		t.Fatalf("installed checkers = %v", installed)
	}
	verifier, ok := installed[0].(*transit.Verifier)
	if !ok {
		t.Fatalf("checker is %T, want the transit verifier", installed[0])
	}
	// A node in no realm yet has no tree any principal could nest in.
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	principal := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	if _, err := verifier.VerifyAddress(context.Background(), principal, "10.1.0.5", 443, transit.NetworkTCP); !errors.Is(err, transit.ErrTargetUnknown) {
		t.Fatalf("verify without a realm = %v", err)
	}
	if err := d.stopRealmRuntime(); err != nil {
		t.Fatal(err)
	}
	installed = transitTargetsOf(plane)
	if len(installed) != 2 || installed[1] != nil {
		t.Fatalf("after stop, installed checkers = %v", installed)
	}
}

// The verifier answers nothing while this node does not serve transit
// (13 §5.9): with transit.serve off, nesting and mapping are refused here,
// not only left out of the planners' choices elsewhere.
func TestTransitTargetsFollowTheServeSetting(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	runtime := d.currentRealmRuntime()
	if runtime == nil {
		t.Fatal("no realm runtime")
	}
	if d.transitServes() {
		t.Fatal("transit is served before any setting was applied")
	}
	ctx := context.Background()
	cfg := configstore.DefaultConfig()
	if err := d.startTransit(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.stopTransit(context.Background()) })
	if !d.transitServes() {
		t.Fatal("the default setting does not serve transit")
	}
	cfg.Transit = &configstore.TransitConfig{Serve: false, PortMapping: configstore.TransitPortMapping{Enabled: true}}
	if err := d.startTransit(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if d.transitServes() {
		t.Fatal("an operator who opted out still serves transit")
	}
	// The runtime's own verifier has no snapshot now: every target is
	// unknown, so no inner dial is relayed.
	principal := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(mustRealmID(t)), Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	principal.Realm = realm.RealmID(principal.Tree)
	if _, err := runtime.targets.VerifyAddress(ctx, principal, "198.51.100.7", 443, transit.NetworkTCP); !errors.Is(err, transit.ErrTargetUnknown) {
		t.Fatalf("verify while not serving = %v", err)
	}
	if _, err := (mappingTargets{verifier: runtime.targets}).VerifyTarget(ctx, forwarding.TargetRef{Principal: principal,
		Node: "n", InboundID: "i", Address: "198.51.100.7:443", Protocol: forwarding.TCP}); !errors.Is(err, forwarding.ErrTargetUnknown) {
		t.Fatalf("mapping verify while not serving = %v", err)
	}
}

// The mapping side maps the verifier's refusals to the forwarding errors
// the transit service answers with, and refuses a principal that may not
// use transit.
func TestMappingTargetsRefusals(t *testing.T) {
	verifier, err := transit.NewVerifier(transit.Config{Snapshot: func() *transit.Snapshot { return nil },
		Probe: transit.ProberFunc(func(context.Context, transit.Probe) error { return nil })})
	if err != nil {
		t.Fatal(err)
	}
	targets := mappingTargets{verifier: verifier}
	ctx := context.Background()
	user := realm.Principal{Class: realm.ClassUser}
	if _, err := targets.VerifyTarget(ctx, forwarding.TargetRef{Principal: user, Protocol: forwarding.TCP}); !errors.Is(err, forwarding.ErrDenied) {
		t.Fatalf("user principal = %v", err)
	}
	if _, err := targets.VerifyTarget(ctx, forwarding.TargetRef{Principal: user, Protocol: "sctp"}); !errors.Is(err, forwarding.ErrTargetUnverified) {
		t.Fatalf("unknown protocol = %v", err)
	}
	if targets.StillVerified(user, forwarding.VerifiedTarget{Protocol: forwarding.TCP}) {
		t.Fatal("a proof holds for a user principal")
	}
	if !errors.Is(mappingError(transit.ErrTargetRefused), forwarding.ErrTargetUnverified) ||
		!errors.Is(mappingError(transit.ErrTargetUnverified), forwarding.ErrTargetUnverified) ||
		!errors.Is(mappingError(transit.ErrTargetTier), forwarding.ErrTargetUnverified) ||
		!errors.Is(mappingError(transit.ErrTargetUnknown), forwarding.ErrTargetUnknown) {
		t.Fatal("refusal mapping")
	}
}

// The verifier refuses the ports this node's mapping leases listen on, as
// the lease table has them: none without a service or a lease.
func TestTransitReservedFollowsTheLeaseTable(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	address := netip.MustParseAddrPort("198.51.100.7:41234")
	if d.transitReserved(address) {
		t.Fatal("an address is reserved without a transit service")
	}
	if err := d.startTransit(context.Background(), configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.stopTransit(context.Background()) })
	if d.transitReserved(address) {
		t.Fatal("an address is reserved without a lease")
	}
}

func mustRealmID(t *testing.T) realm.RealmID {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
