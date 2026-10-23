package daemon

import (
	"context"
	"errors"
	"sync"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/forwardstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// This node as a transit node (13 §5, 14 WP4.1). The daemon only wires the
// transit service of internal/realmsync: it owns the lease journal from
// start to shutdown, applies the node's transit setting on every reload
// without touching existing leases, serves the transit service on the realm
// channel, and publishes the offer and the remaining mapping capacity in
// this node's directory records. Version 1 forwarding leases, authorised by
// signed intents and relay circuits, are not resumed: their journal is
// retired at start and the kernel tables it names are swept first.

type transitController struct {
	mu      sync.Mutex
	service *realmsync.Transit
	// failure is why the service could not start, reported in status.
	failure string
	// cfg is the configuration the setting and the local description were
	// last built from; the capacity hook republishes from it.
	cfg *configstore.Config
	// swept lists the version 1 kernel tables removed at start.
	swept []forwarding.LegacyKernelTable
}

// errTransitUnavailable reports a transit service that is not running.
var errTransitUnavailable = errors.New("daemon: transit service is unavailable")

// sweepLegacyForwarding removes the kernel tables a retired version 1
// journal names (13 §5.7), with the nftables driver when this host has one.
// An error means some table may remain; the daemon must not start as if it
// did not, or the table would forward with no owner.
func sweepLegacyForwarding(ctx context.Context, store *statestore.Store, remover forwarding.LegacyKernelRemover) ([]forwarding.LegacyKernelTable, error) {
	if remover == nil {
		if driver, err := forwarding.NewNFTDriver(forwarding.NFTOptions{}); err == nil {
			remover, _ = driver.(forwarding.LegacyKernelRemover)
		}
	}
	return forwardstate.SweepLegacy(ctx, store, remover)
}

// transitSettings is the transit service's view of the node's setting.
func transitSettings(cfg configstore.Config) realmsync.TransitSettings {
	transit := configstore.EffectiveTransit(cfg)
	return realmsync.TransitSettings{Serve: transit.Serve, PortMapping: transit.PortMapping.Enabled,
		PortRange: transit.PortMapping.PortRange, Kernel: transit.Kernel}
}

// startTransit opens the transit service once and applies cfg's setting. A
// service that is already running keeps its leases: a reload only changes
// the setting, which revokes leases only when mapping is turned off.
func (d *Daemon) startTransit(_ context.Context, cfg configstore.Config) error {
	runtime := d.currentRealmRuntime()
	d.transit.mu.Lock()
	// The setting is known before the service opens: protocol nesting
	// follows transit.serve even while the lease journal is unavailable.
	copied := cfg
	d.transit.cfg = &copied
	if d.transit.service == nil {
		kernel, _ := forwarding.NewNFTDriver(forwarding.NFTOptions{})
		service, err := realmsync.NewTransit(d.ctx, realmsync.TransitOptions{Store: forwardstate.Store{State: d.stateStore},
			Kernel: kernel, OnCapacity: d.republishLocal})
		if err != nil {
			d.transit.failure = "journal_unavailable"
			d.transit.mu.Unlock()
			return err
		}
		d.transit.service, d.transit.failure = service, ""
	}
	service := d.transit.service
	d.transit.mu.Unlock()
	service.SetSettings(transitSettings(cfg))
	d.attachTransit(runtime)
	return nil
}

// stopTransit closes the transit service at shutdown; every lease is
// revoked.
func (d *Daemon) stopTransit(ctx context.Context) error {
	d.transit.mu.Lock()
	service := d.transit.service
	d.transit.mu.Unlock()
	if service == nil {
		return nil
	}
	if err := service.Close(ctx); err != nil {
		return err
	}
	d.transit.mu.Lock()
	if d.transit.service == service {
		d.transit.service = nil
	}
	d.transit.mu.Unlock()
	return nil
}

// transitService returns the running transit service, or nil.
func (d *Daemon) transitService() *realmsync.Transit {
	d.transit.mu.Lock()
	defer d.transit.mu.Unlock()
	return d.transit.service
}

// currentRealmRuntime returns the running realm runtime, or nil.
func (d *Daemon) currentRealmRuntime() *realmRuntime {
	d.realm.mu.Lock()
	defer d.realm.mu.Unlock()
	return d.realm.runtime
}

// transitVerifier is the target verifier mapping uses: the realm runtime's
// verifier of the transit target rule (13 §5.4), the one protocol nesting
// checks inner dials with (internal/transit, 14 WP4.2), built over the
// realm runtime's directories and dialer, with the transit service's lease
// ports reserved. Without one the service grants no mapping and advertises
// no capacity, and requesters fall back to nesting. Tests replace it.
var transitVerifier = func(runtime *realmRuntime, _ *realmsync.Transit) forwarding.TargetVerifier {
	if runtime == nil || runtime.targets == nil {
		return nil
	}
	return mappingTargets{verifier: runtime.targets}
}

// attachTransit connects the transit service to runtime, or detaches it
// when runtime is nil, which revokes every lease at the next check. The
// caller must not hold d.transit.mu.
func (d *Daemon) attachTransit(runtime *realmRuntime) {
	service := d.transitService()
	if service == nil {
		return
	}
	if runtime == nil {
		service.Attach(nil, nil)
		return
	}
	service.Attach(runtime.service, transitVerifier(runtime, service))
}

// serveTransit serves one transit-channel connection.
func (d *Daemon) serveTransit(ctx context.Context, conn realmsync.Conn) error {
	service := d.transitService()
	if service == nil {
		_ = conn.Close()
		return errTransitUnavailable
	}
	return service.ServeConn(ctx, conn)
}

// localInfo is what this node publishes about itself (12 §2.2): its node
// inbounds and card from cfg, the transit offer of its setting, and the
// mappings it still accepts.
func (d *Daemon) localInfo(cfg configstore.Config) realmsync.LocalInfo {
	local := realmsync.LocalFromConfig(cfg, d.stateStore, realmsync.InterfaceAddresses, localSoftware())
	transit := configstore.EffectiveTransit(cfg)
	local.Transit = realmdir.TransitOffer{Serve: transit.Serve, PortMapping: transit.Serve && transit.PortMapping.Enabled}
	if service := d.transitService(); service != nil {
		local.MappingCapacity = service.Capacity()
	}
	return local
}

// republishLocal republishes this node's records after the mapping
// capacity changed (realmsync.TransitOptions.OnCapacity).
func (d *Daemon) republishLocal() {
	d.transit.mu.Lock()
	cfg := d.transit.cfg
	d.transit.mu.Unlock()
	if cfg == nil {
		return
	}
	if service := d.Realms(); service != nil {
		service.SetLocal(d.localInfo(*cfg))
	}
}

// transitStatusList reports the transit service in daemon status: one entry
// per lease this node grants, and the service itself when it failed.
func (d *Daemon) transitStatusList(ctx context.Context) []controlapi.ServiceStatus {
	d.transit.mu.Lock()
	service, failure := d.transit.service, d.transit.failure
	d.transit.mu.Unlock()
	out := []controlapi.ServiceStatus{}
	if service == nil {
		if failure != "" {
			out = append(out, controlapi.ServiceStatus{ID: "transit", State: "failed", Failure: failure})
		}
		return out
	}
	status, err := service.Status(ctx)
	if err != nil {
		return append(out, controlapi.ServiceStatus{ID: "transit", State: "failed", Failure: "status_unavailable"})
	}
	for _, lease := range status.Leases {
		out = append(out, controlapi.ServiceStatus{ID: lease.ID, Protocol: string(lease.Protocol), State: lease.State, Sessions: lease.ActiveFlows})
	}
	for id, reason := range status.Failures {
		out = append(out, controlapi.ServiceStatus{ID: id, State: "failed", Failure: reason})
	}
	return out
}

// transitLeaseFaulted reports a lease or service state that degrades the
// daemon: a failure, an uncertain kernel mutation, a lease left from a
// previous run that could not be reclaimed, or an unavailable journal.
func transitLeaseFaulted(state string) bool {
	switch state {
	case "active", "preparing", "renewing", "revoking":
		return false
	}
	return true
}

// TransitView is this node's side of the transit view (13 §12.3): the
// mappings it grants as a transit node, and the version 1 kernel tables it
// removed when it started.
type TransitView struct {
	realmsync.TransitStatus
	LegacySwept []forwarding.LegacyKernelTable `json:"legacy_swept,omitempty"`
}

// TransitStatus returns the transit view (GET /v1/domain/transit, 14 WP4.4).
func (d *Daemon) TransitStatus(ctx context.Context) (TransitView, error) {
	d.transit.mu.Lock()
	service, swept := d.transit.service, d.transit.swept
	d.transit.mu.Unlock()
	if service == nil {
		return TransitView{}, errTransitUnavailable
	}
	status, err := service.Status(ctx)
	if err != nil {
		return TransitView{}, err
	}
	return TransitView{TransitStatus: status, LegacySwept: swept}, nil
}
