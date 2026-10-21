package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/connectivitystate"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var ErrMappingTupleReserved = errors.New("daemon: unresolved gateway mapping prevents listener reuse")

// ValidateMappingStartup must run before any candidate startup/rollback plane
// binds listeners. A removed listener is safe, but its journal tuple remains a
// reservation against later reuse until acknowledged deletion or known expiry.
func ValidateMappingStartup(ctx context.Context, store *statestore.Store, cfg configstore.Config) error {
	leases, err := unresolvedMappingLeases(ctx, store)
	if err != nil {
		return err
	}
	return validateMappingTuples(cfg, leases)
}

// ValidateMappingListeners covers non-config listeners such as ControlAddr and
// WebAddr. Call before binding them; wildcard :0 is rejected when it could
// allocate an unresolved mapped tuple. A caller that binds first must run the
// same check against the actual address before accepting any requests.
func ValidateMappingListeners(ctx context.Context, store *statestore.Store, addresses ...string) error {
	leases, err := unresolvedMappingLeases(ctx, store)
	if err != nil {
		return err
	}
	for _, lease := range leases {
		for _, address := range addresses {
			if address != "" && mappingListenOverlaps(address, lease.Profile.Internal) {
				return ErrMappingTupleReserved
			}
		}
	}
	return nil
}

func unresolvedMappingLeases(ctx context.Context, store *statestore.Store) ([]connectivity.Lease, error) {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return nil, connectivity.ErrStore
	}
	raw, err := (connectivitystate.Store{State: store}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return connectivity.RecoveryLeases(raw, time.Now().UTC())
}

func validateMappingTuples(cfg configstore.Config, leases []connectivity.Lease) error {
	for _, lease := range leases {
		for _, inbound := range cfg.NodeInbound {
			if !inbound.Enabled || inbound.Listen == "" || !mappingListenOverlaps(inbound.Listen, lease.Profile.Internal) {
				continue
			}
			if !sameProtectedMappingInbound(inbound, lease.Profile) {
				return ErrMappingTupleReserved
			}
		}
	}
	return nil
}

func sameProtectedMappingInbound(inbound configstore.InboundConfig, profile connectivity.Profile) bool {
	return profile.Transport == connectivity.TCP && configstore.EffectiveInboundID(inbound) == profile.InboundID && inbound.Enabled && inbound.Purpose == "node" && configstore.EffectiveInboundProtocol(inbound) == "vless" && configstore.ValidCertificateID(inbound.CertificateID) && inbound.Native == nil && inbound.XrayProfileID == ""
}

func mappingListenOverlaps(listen string, internal netip.AddrPort) bool {
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return true
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return true
	}
	if port != 0 && uint16(port) != internal.Port() {
		return false
	}
	if host == "" {
		return true
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return true
	} // Do not resolve untrusted listener names.
	address = address.Unmap()
	target := internal.Addr().Unmap()
	if address.IsUnspecified() {
		return address.Is6() || target.Is4()
	} // :: can be dual-stack.
	return address == target
}

func mappingProfileStillEnabled(cfg configstore.Config, profile connectivity.Profile) bool {
	for _, current := range cfg.Connectivity {
		if current == profile && current.Enabled && current.TrustedNetwork {
			return true
		}
	}
	return false
}

func mappingInboundSemanticsEqual(a, b configstore.InboundConfig) bool {
	return configstore.EffectiveInboundID(a) == configstore.EffectiveInboundID(b) && configstore.EffectiveInboundProtocol(a) == configstore.EffectiveInboundProtocol(b) && a.Purpose == b.Purpose && a.Enabled == b.Enabled && a.Listen == b.Listen && a.CertificateID == b.CertificateID && a.XrayProfileID == b.XrayProfileID && a.Native == nil && b.Native == nil
}

// prepareMappingApply is called with applyPersistMu already held and before
// Plane.Apply. It takes ConfigLock but never reacquires applyPersistMu. Cleanup
// callbacks read observations only and must not enter either mutation lock.
func (d *Daemon) prepareMappingApply(ctx context.Context, next configstore.Config) error {
	if d == nil || d.stateStore == nil || ctx == nil {
		return connectivity.ErrInvalid
	}
	return configstore.WithStoreLock(d.stateStore, func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.connectivity == nil {
			return ValidateMappingStartup(ctx, d.stateStore, next)
		}
		leases, err := d.connectivity.Status(ctx)
		if err != nil {
			return err
		}
		old, oldErr := d.loadLastKnownGood()
		oldKnown := false
		if oldErr == nil && d.plane != nil {
			digest, err := configstore.ContentDigest(old)
			oldKnown = err == nil && publishedConfigurationMatches(d.plane.Status(), old.Revision, digest)
		}
		for _, lease := range leases {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			inbound, _, present := configstore.FindInbound(next.NodeInbound, lease.Profile.InboundID)
			oldInbound, _, oldPresent := configstore.FindInbound(old.NodeInbound, lease.Profile.InboundID)
			unchanged := mappingProfileStillEnabled(next, lease.Profile) && present && sameProtectedMappingInbound(inbound, lease.Profile) && oldKnown && oldPresent && mappingInboundSemanticsEqual(oldInbound, inbound)
			if lease.State == connectivity.LeaseActive && unchanged {
				continue
			}
			if lease.State == connectivity.LeaseActive {
				lease, err = d.connectivity.Invalidate(ctx, lease.Handle)
				if err != nil {
					return err
				}
			}
			cleanup, cancel := context.WithTimeout(ctx, connectivity.MaxOperationTime)
			// Obtain cleanup authority before opening even a control socket. This
			// is independent of create/renew policy and cannot revive a candidate.
			cleanupErr := d.validateMappingCleanup(cleanup, lease)
			if cleanupErr == nil {
				control, openErr := openMappingControl(cleanup, lease.Profile)
				if openErr == nil {
					_, _ = d.connectivity.Remove(cleanup, lease.Handle, control)
					if control != nil {
						_ = control.Close()
					}
				}
			}
			cancel()
		}
		if err := d.connectivity.Expire(ctx); err != nil {
			return err
		}
		// Re-read durable ownership, not the stale pre-cleanup status snapshot.
		// Failed cleanup is allowed only when the next listeners remain safe.
		return ValidateMappingStartup(ctx, d.stateStore, next)
	})
}
