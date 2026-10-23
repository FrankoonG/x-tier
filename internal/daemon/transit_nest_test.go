package daemon

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/dataplane"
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
