package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/forwardstate"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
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

func (d *Daemon) authorizeForward(ctx context.Context, spec forwarding.Spec, _ forwarding.Phase) (forwarding.Evidence, error) {
	deny := func() (forwarding.Evidence, error) { return forwarding.Evidence{}, forwarding.ErrDenied }
	cfg, err := d.loadConfig()
	if err != nil {
		return deny()
	}
	intent, ok := cfg.Forwarding[spec.ID]
	if !ok || !intent.Enabled {
		return deny()
	}
	a, _ := json.Marshal(intent.Spec)
	b, _ := json.Marshal(spec)
	if !bytes.Equal(a, b) {
		return deny()
	}
	var envelope circuit.Envelope
	if json.Unmarshal(intent.Manifest, &envelope) != nil {
		return deny()
	}
	root, err := identity.LoadStore(d.stateStore)
	if err != nil {
		return deny()
	}
	books, err := bookstore.NewManager(d.stateStore, root)
	if err != nil {
		return deny()
	}
	authority, err := books.NodeSessionAuthority(ctx, spec.BookID)
	if err != nil {
		return deny()
	}
	i := envelope.Index
	if i < 0 || i+1 >= len(envelope.Manifest.Path.Hops) {
		return deny()
	}
	previous := envelope.Manifest.Origin
	if i > 0 {
		previous = identity.NodeID(envelope.Manifest.Path.Hops[i-1].NodeID)
	}
	m, digest, err := envelope.Verify(authority, root.NodeID(), previous, envelope.Manifest.Path.Hops[i].InboundID, time.Now().UTC())
	if err != nil || digest != spec.ManifestDigest || string(m.Checkpoint) != spec.CheckpointDigest || m.Origin != spec.Origin || spec.Forward != root.NodeID() {
		return deny()
	}
	next := m.Path.Hops[i+1]
	target, err := netip.ParseAddrPort(next.Locator)
	if err != nil || target != spec.Target || next.NodeID != spec.TargetNode.String() || next.InboundID != spec.TargetInboundID || !spec.ExpiresAt.After(time.Now()) || spec.ExpiresAt.Unix() > int64(m.Deadline) {
		return deny()
	}
	if len(spec.OrderedHops) != len(m.Path.Hops) {
		return deny()
	}
	for i, h := range spec.OrderedHops {
		if h.String() != m.Path.Hops[i].NodeID {
			return deny()
		}
	}
	decision, err := authority.AuthorizeOperation(ctx, membership.Request{Subject: m.Origin, Action: membership.Forward, Target: root.NodeID(), Resource: spec.ID, PrincipalClass: "node"}, time.Now().UTC())
	if err != nil {
		return deny()
	}
	// Local CLI consent is a prefix filter, never a fabricated exact-socket
	// preflight proof. Exact-tuple kernel UDP requests require the authenticated
	// rendezvous/control path and are therefore refused at this boundary.
	if spec.RequireExactIngress || spec.Ingress.SourcePort != 0 {
		return deny()
	}
	digestCfg, err := configstore.ContentDigest(cfg)
	if err != nil {
		return deny()
	}
	generation := sha256.Sum256([]byte(d.bootID + hex.EncodeToString(digestCfg[:]) + string(decision.CheckpointDigest)))
	until := spec.ExpiresAt
	if decision.ValidUntil.Before(until) {
		until = decision.ValidUntil
	}
	return forwarding.Evidence{ScopeDigest: forwarding.ScopeDigest(spec), Generation: hex.EncodeToString(generation[:]), Binding: forwarding.SourcePrefix, ValidUntil: until, Revocation: d.forward.ctx}, nil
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
	var result error
	for id, intent := range cfg.Forwarding {
		if !intent.Enabled {
			continue
		}
		if !intent.Spec.ExpiresAt.After(time.Now()) {
			d.forward.failures[id] = "expired"
			continue
		}
		if _, err := d.authorizeForward(ctx, intent.Spec, forwarding.CreatePhase); err != nil {
			d.forward.failures[id] = "authorization_failed"
			result = errors.Join(result, err)
			continue
		}
		var envelope circuit.Envelope
		_ = json.Unmarshal(intent.Manifest, &envelope)
		if err := circuit.NewReplay(d.stateStore).Consume(ctx, envelope.Manifest, envelope.Index); err != nil {
			d.forward.failures[id] = "replay_rejected"
			result = errors.Join(result, err)
			continue
		}
		if _, err := owner.Create(ctx, intent.Spec); err != nil {
			d.forward.failures[id] = "create_failed"
			result = errors.Join(result, err)
		}
	}
	return result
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
		return map[string]any{"state": "unavailable", "failures": d.forward.failures}, nil
	}
	views, err := d.forward.owner.Status(ctx)
	if err != nil {
		return nil, err
	}
	failures := map[string]string{}
	for k, v := range d.forward.failures {
		failures[k] = v
	}
	return map[string]any{"leases": views, "failures": failures}, nil
}
