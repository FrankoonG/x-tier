package daemon

import (
	"context"
	"errors"

	"github.com/FrankoonG/x-tier/internal/directsession"
)

type nodeSecurityPlane interface {
	NodeSecurityStatus() (int64, []directsession.BindingStatus)
}

func (d *Daemon) NodeSecurityStatus(ctx context.Context, id string) (any, error) {
	if d == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("daemon: node security status unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	plane, ok := d.plane.(nodeSecurityPlane)
	if !ok {
		return nil, errors.New("daemon: node security status unavailable")
	}
	revision, views := plane.NodeSecurityStatus()
	if id != "" {
		found := false
		for _, view := range views {
			if view.ID == id {
				views = []directsession.BindingStatus{view}
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("daemon: node security binding is not applied")
		}
	}
	return struct {
		Revision int64                         `json:"applied_revision"`
		Bindings []directsession.BindingStatus `json:"bindings"`
	}{revision, views}, nil
}
