package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/rendradapter"
)

func (d *Daemon) FlowStatus(ctx context.Context, cursor, limit int) (any, error) {
	if d == nil || ctx == nil || ctx.Err() != nil || cursor < 0 || limit < 1 || limit > 64 {
		return nil, errors.New("daemon: flow page unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	provider, ok := d.plane.(interface {
		FlowStatus() []rendradapter.ObservedFlow
	})
	if !ok {
		return nil, errors.New("daemon: flow observations unsupported")
	}
	flows := provider.FlowStatus()
	if cursor > len(flows) {
		return nil, errors.New("daemon: flow cursor unavailable")
	}
	end := min(cursor+limit, len(flows))
	next := -1
	if end < len(flows) {
		next = end
	}
	return struct {
		ObservedAt time.Time                   `json:"observed_at"`
		Total      int                         `json:"total"`
		Next       int                         `json:"next_cursor"`
		Items      []rendradapter.ObservedFlow `json:"items"`
	}{time.Now().UTC(), len(flows), next, flows[cursor:end]}, nil
}
