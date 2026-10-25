package daemon

import (
	"context"
	"errors"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// This node as a user of transit (13 §4, 14 WP4.3). The transit planner
// runs with the realm runtime: it reads the realm directories, tries
// realisations through a private Xray instance of its own, and asks
// transit nodes for port mappings over the realm channel. Routes compile
// against its current choices; a change moves the realm inputs, so the
// reconcile loop compiles a new outbound generation for new sessions.

// startTransitPlanner builds and runs the planner until ctx ends. It
// returns nils when the trial instance cannot start: routes then compile
// without transit (automatic paths direct, hand-written ones nested).
func startTransitPlanner(ctx context.Context, service *realmsync.Service, changed func()) (*transit.Planner, *transit.XrayTrial, chan struct{}) {
	trial, err := transit.NewXrayTrial(ctx)
	if err != nil {
		return nil, nil, nil
	}
	planner, err := transit.NewPlanner(transit.PlannerConfig{
		Realms:     service.RouteRealms,
		Trial:      trial,
		Mapper:     transit.MapperFunc(mapThrough(service)),
		OnChange:   changed,
		Generation: service.KeyGeneration,
		OnTrouble:  service.Expedite,
	})
	if err != nil {
		_ = trial.Close()
		return nil, nil, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		planner.Run(ctx)
	}()
	return planner, trial, done
}

// mapThrough asks a transit node for a mapping through the realm service
// (13 §5.2); a refusal keeps only its public code.
func mapThrough(service *realmsync.Service) func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target transit.MapTarget) (string, error) {
	return func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target transit.MapTarget) (string, error) {
		protocol := forwarding.TCP
		if target.UDP {
			protocol = forwarding.UDP
		}
		response, err := service.RequestMapping(ctx, tree, relay, realmsync.MapRequest{TargetNode: target.Node,
			TargetInboundID: target.Inbound, TargetLocator: target.Address, Protocol: protocol})
		if err != nil {
			var refusal *realmsync.TransitError
			if errors.As(err, &refusal) {
				return "", &transit.MapRefusal{Code: refusal.Code}
			}
			return "", err
		}
		return response.Listen, nil
	}
}

// transitPlanner returns the running planner, nil without one.
func (d *Daemon) transitPlanner() *transit.Planner {
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	if d.realm.runtime == nil {
		return nil
	}
	return d.realm.runtime.planner
}

// transitPlanGeneration is the planner's generation, part of the realm
// inputs a compile depends on.
func (d *Daemon) transitPlanGeneration() uint64 {
	if planner := d.transitPlanner(); planner != nil {
		return planner.Generation()
	}
	return 0
}

// routeRealms are the realm inputs of a route compile with the planner
// attached.
func (d *Daemon) routeRealms(service *realmsync.Service) *xrayconfig.RouteRealms {
	routes := service.RouteRealms()
	routes.Unreachable, _ = d.unreachableHops(service)
	if planner := d.transitPlanner(); planner != nil {
		routes.Transit = planner
	}
	return routes
}

// TransitPlanStatus reports the realisations and mappings this node uses
// (13 §12.3); false while no planner runs.
func (d *Daemon) TransitPlanStatus() (transit.Status, bool) {
	planner := d.transitPlanner()
	if planner == nil {
		return transit.Status{}, false
	}
	return planner.Status(), true
}
