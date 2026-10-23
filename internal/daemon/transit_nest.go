package daemon

import (
	"context"
	"net"
	"sync"

	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/transit"
)

// Protocol nesting on the relay side (13 §6.2): the data plane dials a node
// principal's inner target only once the transit target rule (13 §5.4)
// holds for it. The rule reads the realm service's directories and keyring
// and proves a target with the realm service's own dialer, so the checker
// lives as long as the realm runtime.

// transitTargetPlane installs the nesting target checker (dataplane.Plane).
type transitTargetPlane interface {
	SetTransitTargets(dataplane.TransitTargets)
}

var _ transitTargetPlane = (*dataplane.Plane)(nil)

// newTransitVerifier builds the target checker of a realm runtime. Its
// snapshot is rebuilt only when the realm service's key or route generation
// moved, which is when the directories or the keyring changed; the
// generations are read first, so a change in between is picked up by the
// next call.
func newTransitVerifier(runtime *realmRuntime) (*transit.Verifier, error) {
	service, dialer := runtime.service, runtime.dialer
	var (
		mu       sync.Mutex
		seen     realmInputs
		snapshot *transit.Snapshot
	)
	current := func() *transit.Snapshot {
		inputs := realmInputsOf(service)
		mu.Lock()
		defer mu.Unlock()
		if snapshot == nil || inputs != seen {
			routes := service.RouteRealms()
			snapshot = &transit.Snapshot{Self: routes.Self, Trees: routes.Trees, Keys: routes.Keys}
			seen = inputs
		}
		return snapshot
	}
	probe := transit.ChannelProber(func(ctx context.Context, probe transit.Probe, name string) (net.Conn, error) {
		return dialer.DialService(ctx, realmsync.Target{Node: probe.Node, Locator: probe.Locator, Address: probe.Address,
			Credential: probe.Credential}, name)
	})
	return transit.NewVerifier(transit.Config{Snapshot: current, Probe: probe})
}

// installTransitTargets gives the plane the runtime's target checker. A
// plane without nesting, or a checker that cannot be built, leaves nesting
// refused.
func (d *Daemon) installTransitTargets(runtime *realmRuntime) {
	plane, ok := d.plane.(transitTargetPlane)
	if !ok || runtime == nil {
		return
	}
	verifier, err := newTransitVerifier(runtime)
	if err != nil {
		plane.SetTransitTargets(nil)
		return
	}
	plane.SetTransitTargets(verifier)
}

// removeTransitTargets refuses nesting from now on.
func (d *Daemon) removeTransitTargets() {
	if plane, ok := d.plane.(transitTargetPlane); ok {
		plane.SetTransitTargets(nil)
	}
}
