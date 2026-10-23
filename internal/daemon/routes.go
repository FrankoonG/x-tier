package daemon

import (
	"context"
	"errors"
	"github.com/FrankoonG/x-tier/internal/dataplane"
)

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
