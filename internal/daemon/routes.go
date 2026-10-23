package daemon

import (
	"context"
	"errors"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// CheckRouteIntent is cli.RouteChecker: route intent id of cfg against this
// node's realm trees, before it is saved.
func (d *Daemon) CheckRouteIntent(cfg configstore.Config, id string) error {
	service := d.Realms()
	if service == nil {
		return nil
	}
	return xrayconfig.CheckRouteIntent(cfg, id, service.RouteRealms())
}

// PlanRouteIntent is cli.RouteChecker: route intent id of cfg planned
// against this node's realm trees, for route explain.
func (d *Daemon) PlanRouteIntent(cfg configstore.Config, id string) error {
	service := d.Realms()
	if service == nil {
		return nil
	}
	return xrayconfig.PlanRouteIntent(cfg, id, service.RouteRealms())
}

func (d *Daemon) DirectRouteStatus(ctx context.Context, id string) (any, error) {
	if d == nil || ctx == nil {
		return nil, errors.New("daemon: route runtime is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	provider, ok := d.plane.(interface {
		DirectRouteStatus(string) dataplane.DirectRouteStatus
	})
	if !ok {
		return nil, errors.New("daemon: route status is unavailable")
	}
	return d.routeView(provider.DirectRouteStatus(id)), nil
}
