package daemon

import (
	"context"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/forwardstate"
	"github.com/FrankoonG/x-tier/internal/publicerr"
)

type forwardController struct {
	mu       sync.Mutex
	owner    *forwarding.Owner
	ctx      context.Context
	cancel   context.CancelFunc
	failures map[string]string
}

func (d *Daemon) forwardStatusList(ctx context.Context) []controlapi.ServiceStatus {
	d.forward.mu.Lock()
	defer d.forward.mu.Unlock()
	out := []controlapi.ServiceStatus{}
	if d.forward.owner != nil {
		if views, err := d.forward.owner.Status(ctx); err == nil {
			for _, v := range views {
				out = append(out, controlapi.ServiceStatus{ID: v.Handle.ID, Protocol: string(v.Spec.Protocol), State: v.State, Sessions: v.ActiveFlows})
			}
		} else {
			out = append(out, controlapi.ServiceStatus{ID: "owner", State: "failed", Failure: "status_unavailable"})
		}
	}
	for id, reason := range d.forward.failures {
		out = append(out, controlapi.ServiceStatus{ID: id, State: "failed", Failure: reason})
	}
	return out
}

// errForwardAuthorizationUnavailable refuses every signed forwarding intent.
// Their authority was a relay circuit manifest checked against book
// membership; both are removed, and port mapping is re-implemented with
// automatic transit (M4). Leases already in the journal are still reclaimed.
var errForwardAuthorizationUnavailable = publicerr.Wrap("forwarding.authorization_unavailable", forwarding.ErrDenied)

// forwardUnavailableDetail is what forwarding status reports instead.
const forwardUnavailableDetail = "forwarding intents are not authorized: port mapping is re-implemented in M4"

func (d *Daemon) authorizeForward(context.Context, forwarding.Spec, forwarding.Phase) (forwarding.Evidence, error) {
	return forwarding.Evidence{}, errForwardAuthorizationUnavailable
}
func (d *Daemon) startForward(ctx context.Context, cfg configstore.Config) error {
	d.forward.mu.Lock()
	defer d.forward.mu.Unlock()
	if d.forward.owner != nil {
		return nil
	}
	owned, cancel := context.WithCancel(d.ctx)
	d.forward.ctx = owned
	d.forward.cancel = cancel
	d.forward.failures = map[string]string{}
	kernel, _ := forwarding.NewNFTDriver(forwarding.NFTOptions{})
	owner, err := forwarding.New(owned, forwarding.Options{Store: forwardstate.Store{State: d.stateStore}, Authorize: d.authorizeForward, Kernel: kernel})
	if err != nil {
		cancel()
		return err
	}
	d.forward.owner = owner
	views, err := owner.Status(ctx)
	if err != nil {
		return err
	}
	for _, view := range views {
		if err := owner.Recover(ctx, view.Handle); err != nil {
			d.forward.failures[view.Handle.ID] = "recovery_required"
			return err
		}
	}
	// No intent can be authorized; each enabled one is reported, not
	// created, so it cannot hold back the rest of a configuration apply.
	for id, intent := range cfg.Forwarding {
		if !intent.Enabled {
			continue
		}
		if !intent.Spec.ExpiresAt.After(time.Now()) {
			d.forward.failures[id] = "expired"
			continue
		}
		d.forward.failures[id] = "authorization_unavailable"
	}
	return nil
}
func (d *Daemon) stopForward(ctx context.Context) error {
	d.forward.mu.Lock()
	defer d.forward.mu.Unlock()
	if d.forward.cancel != nil {
		d.forward.cancel()
	}
	if d.forward.owner == nil {
		return nil
	}
	err := d.forward.owner.Close(ctx)
	if err == nil {
		d.forward.owner = nil
	}
	return err
}
func (d *Daemon) ForwardStatus(ctx context.Context) (any, error) {
	d.forward.mu.Lock()
	defer d.forward.mu.Unlock()
	if d.forward.owner == nil {
		return map[string]any{"state": "unavailable", "failures": d.forward.failures, "detail": forwardUnavailableDetail}, nil
	}
	views, err := d.forward.owner.Status(ctx)
	if err != nil {
		return nil, err
	}
	failures := map[string]string{}
	for k, v := range d.forward.failures {
		failures[k] = v
	}
	return map[string]any{"leases": views, "failures": failures, "detail": forwardUnavailableDetail}, nil
}
