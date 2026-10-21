package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/connectivitystate"
)

func (d *Daemon) withMappingConfig(ctx context.Context, action func() (connectivity.Lease, error)) (result connectivity.Lease, resultErr error) {
	if d == nil || d.stateStore == nil || ctx == nil || ctx.Err() != nil {
		return result, connectivity.ErrClosed
	}
	if err := d.beginOperation(); err != nil {
		return result, err
	}
	defer d.endOperation()
	d.applyPersistMu.Lock()
	defer d.applyPersistMu.Unlock()
	resultErr = configstore.WithStoreLock(d.stateStore, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		result, resultErr = action()
		return resultErr
	})
	return result, resultErr
}

func (d *Daemon) AddMapping(ctx context.Context, revision int64, id, profileID string) (connectivity.Lease, error) {
	return d.withMappingConfig(ctx, func() (connectivity.Lease, error) { return d.addMappingLocked(ctx, revision, id, profileID) })
}

type connectivityStore = connectivitystate.Store

type inboundGenerationProvider interface {
	NodeInboundGeneration(context.Context, string) (string, error)
}

func (d *Daemon) mappingGeneration(ctx context.Context, profile connectivity.Profile) (string, error) {
	cfg, err := d.loadConfig()
	if err != nil {
		return "", err
	}
	in, _, ok := configstore.FindInbound(cfg.NodeInbound, profile.InboundID)
	if !ok || !in.Enabled || in.Purpose != "node" || in.CertificateID == "" || profile.Transport != connectivity.TCP {
		return "", connectivity.ErrInvalid
	}
	listen, err := netip.ParseAddrPort(in.Listen)
	if err != nil || listen.Port() != profile.Internal.Port() || listen.Addr().Is4() != profile.Internal.Addr().Is4() || !listen.Addr().IsUnspecified() && listen.Addr() != profile.Internal.Addr() {
		return "", connectivity.ErrMismatch
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		return "", err
	}
	status := d.plane.Status()
	if !appliedRuntimeHealthy(status, cfg.Revision, digest) || !status.ObservationFresh {
		return "", connectivity.ErrStale
	}
	provider, ok := d.plane.(inboundGenerationProvider)
	if !ok {
		return "", connectivity.ErrUnsupported
	}
	actual, err := provider.NodeInboundGeneration(ctx, configstore.InboundRuntimeTag(in))
	if err != nil {
		return "", err
	}
	// Join the handler observation back to the same configuration snapshot.
	// This also rejects out-of-band same-revision replacement during observation.
	after, err := d.loadConfig()
	if err != nil {
		return "", err
	}
	afterDigest, err := configstore.ContentDigest(after)
	if err != nil || after.Revision != cfg.Revision || afterDigest != digest || !appliedRuntimeHealthy(d.plane.Status(), cfg.Revision, digest) {
		return "", connectivity.ErrStale
	}
	sum := sha256.Sum256([]byte("xtier/mapping-inbound/v1\x00" + d.bootID + "\x00" + actual + "\x00" + profile.Internal.String()))
	return hex.EncodeToString(sum[:]), nil
}
func (d *Daemon) validateMappingEndpoint(ctx context.Context, profile connectivity.Profile, generation string) error {
	cfg, err := d.loadConfig()
	if err != nil {
		return err
	}
	found := false
	for _, current := range cfg.Connectivity {
		if current == profile && current.Enabled && current.TrustedNetwork {
			found = true
		}
	}
	if !found {
		return connectivity.ErrStale
	}
	now, err := d.mappingGeneration(ctx, profile)
	if err != nil {
		return err
	}
	if now != generation {
		return connectivity.ErrStale
	}
	return nil
}

func (d *Daemon) validateMappingCleanup(ctx context.Context, lease connectivity.Lease) error {
	if err := connectivity.ValidateSelection(ctx, lease.Profile.Source); err != nil {
		return err
	}
	if lease.Profile.Protocol == connectivity.NATPMP {
		// NAT-PMP has no remote ownership nonce. Only the same still-live inbound
		// owner may delete its tuple; after restart retain the finite lease record
		// until expiry instead of risking a replacement owner's mapping.
		provider, ok := d.plane.(inboundGenerationProvider)
		if !ok {
			return connectivity.ErrUnsupported
		}
		tags := []string{configstore.InboundRuntimeTag(configstore.InboundConfig{ID: lease.Profile.InboundID, Purpose: "node"})}
		if lease.Profile.InboundID == "node-vless" {
			tags = append(tags, "xtier-node-vless")
		}
		owned := false
		for _, tag := range tags {
			actual, err := provider.NodeInboundGeneration(ctx, tag)
			if err != nil {
				continue
			}
			sum := sha256.Sum256([]byte("xtier/mapping-inbound/v1\x00" + d.bootID + "\x00" + actual + "\x00" + lease.Profile.Internal.String()))
			owned = owned || hex.EncodeToString(sum[:]) == lease.InboundGeneration
		}
		if !owned {
			return connectivity.ErrUnsupported
		}
	}
	return nil
}
func openMappingControl(ctx context.Context, profile connectivity.Profile) (net.PacketConn, error) {
	if profile.Protocol == connectivity.UPnP {
		return nil, nil
	}
	if err := connectivity.ValidateSelection(ctx, profile.Source); err != nil {
		return nil, err
	}
	network := "udp4"
	if profile.Source.Address.Is6() {
		network = "udp6"
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, network, netip.AddrPortFrom(profile.Source.Address, 0).String())
}
func (d *Daemon) ConnectivityStatus(ctx context.Context) ([]connectivity.Lease, error) {
	if d == nil || d.connectivity == nil {
		return nil, connectivity.ErrClosed
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	return d.connectivity.Status(ctx)
}
func (d *Daemon) addMappingLocked(ctx context.Context, revision int64, id, profileID string) (connectivity.Lease, error) {
	if d == nil || d.connectivity == nil {
		return connectivity.Lease{}, connectivity.ErrClosed
	}
	if err := d.beginOperation(); err != nil {
		return connectivity.Lease{}, err
	}
	defer d.endOperation()
	cfg, err := d.loadConfig()
	if err != nil {
		return connectivity.Lease{}, err
	}
	if cfg.Revision != revision {
		return connectivity.Lease{}, connectivity.ErrStale
	}
	profile, ok := cfg.Connectivity[profileID]
	if !ok {
		return connectivity.Lease{}, connectivity.ErrInvalid
	}
	generation, err := d.mappingGeneration(ctx, profile)
	if err != nil {
		return connectivity.Lease{}, err
	}
	control, err := openMappingControl(ctx, profile)
	if err != nil {
		return connectivity.Lease{}, err
	}
	if control != nil {
		defer control.Close()
	}
	return d.connectivity.Add(ctx, id, profile, generation, control)
}
func (d *Daemon) changeMappingLocked(ctx context.Context, revision int64, handle connectivity.Handle, remove bool) (connectivity.Lease, error) {
	if d == nil || d.connectivity == nil {
		return connectivity.Lease{}, connectivity.ErrClosed
	}
	if err := d.beginOperation(); err != nil {
		return connectivity.Lease{}, err
	}
	defer d.endOperation()
	cfg, err := d.loadConfig()
	if err != nil {
		return connectivity.Lease{}, err
	}
	if cfg.Revision != revision {
		return connectivity.Lease{}, connectivity.ErrStale
	}
	leases, err := d.connectivity.Status(ctx)
	if err != nil {
		return connectivity.Lease{}, err
	}
	for _, lease := range leases {
		if lease.Handle == handle {
			if !remove {
				found := false
				for _, profile := range cfg.Connectivity {
					if profile == lease.Profile && profile.Enabled && profile.TrustedNetwork {
						found = true
					}
				}
				if !found {
					return lease, connectivity.ErrStale
				}
			}
			control, err := openMappingControl(ctx, lease.Profile)
			if err != nil {
				return lease, err
			}
			if control != nil {
				defer control.Close()
			}
			if remove {
				return d.connectivity.Remove(ctx, handle, control)
			}
			return d.connectivity.Renew(ctx, handle, control)
		}
	}
	return connectivity.Lease{}, connectivity.ErrStale
}
func (d *Daemon) RenewMapping(ctx context.Context, revision int64, handle connectivity.Handle) (connectivity.Lease, error) {
	return d.withMappingConfig(ctx, func() (connectivity.Lease, error) { return d.changeMappingLocked(ctx, revision, handle, false) })
}
func (d *Daemon) RemoveMapping(ctx context.Context, revision int64, handle connectivity.Handle) (connectivity.Lease, error) {
	return d.withMappingConfig(ctx, func() (connectivity.Lease, error) { return d.changeMappingLocked(ctx, revision, handle, true) })
}

// Each lease gets a separate bounded operation. Withdrawal happens before
// network cleanup; a failed gateway cannot leave a stale lease advertised active.
func (d *Daemon) maintainMappings() {
	defer close(d.connectivityDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
		}
		leases, err := d.connectivity.Status(d.ctx)
		if err != nil {
			continue
		}
		for _, lease := range leases {
			if d.ctx.Err() != nil {
				return
			}
			operation, cancel := context.WithTimeout(d.ctx, connectivity.MaxOperationTime)
			_, _ = d.withMappingConfig(operation, func() (connectivity.Lease, error) {
				if lease.State == connectivity.LeaseActive {
					if err := d.validateMappingEndpoint(operation, lease.Profile, lease.InboundGeneration); err != nil {
						lease, err = d.connectivity.Invalidate(operation, lease.Handle)
						if err != nil {
							return lease, err
						}
					} else if time.Now().Before(lease.RenewAfter) {
						return lease, nil
					}
				}
				cfg, err := d.loadConfig()
				if err != nil {
					return lease, err
				}
				return d.changeMappingLocked(operation, cfg.Revision, lease.Handle, lease.State != connectivity.LeaseActive)
			})
			cancel()
		}
		expiry, cancel := context.WithTimeout(d.ctx, connectivity.MaxOperationTime)
		_ = d.connectivity.Expire(expiry)
		cancel()
	}
}
