package daemon

import (
	"context"
	"errors"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

type userPlane interface {
	UserUsage(string) []userruntime.UsageView
	UserSessions(string) []userruntime.SessionView
	KickUserSessions(context.Context, string, string) error
}

func (d *Daemon) UserUsage(ctx context.Context, id string) (any, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("daemon: user runtime unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	p, ok := d.plane.(userPlane)
	if !ok {
		return nil, errors.New("daemon: user runtime unavailable")
	}
	return p.UserUsage(id), nil
}
func (d *Daemon) UserSessions(ctx context.Context, id string) (any, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("daemon: user runtime unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	p, ok := d.plane.(userPlane)
	if !ok {
		return nil, errors.New("daemon: user runtime unavailable")
	}
	return p.UserSessions(id), nil
}
func (d *Daemon) KickUserSessions(ctx context.Context, id, session string) error {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("daemon: user runtime unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	p, ok := d.plane.(userPlane)
	if !ok {
		return errors.New("daemon: user runtime unavailable")
	}
	var vpnErr error
	if session == "" {
		d.vpnMu.Lock()
		for _, service := range d.vpnServices {
			vpnErr = errors.Join(vpnErr, service.RevokeUser(ctx, id))
		}
		d.vpnMu.Unlock()
	}
	return errors.Join(vpnErr, p.KickUserSessions(ctx, id, session))
}
