package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/transit"
)

// The transit target rule (13 §5.4) on this node: one verifier per realm
// runtime decides every protocol-nesting inner dial (13 §6.2) and every
// port-mapping target (13 §5.2), so both share one rule and one cache. The
// rule reads the realm service's directories and keyring and proves a
// target with the realm service's own dialer, so the verifier lives as long
// as the realm runtime. It answers nothing while this node does not serve
// transit (transit.serve off, 13 §5.9), and refuses the ports its own
// mapping leases listen on besides its own addresses.

// transitTargetPlane installs the nesting target checker (dataplane.Plane).
type transitTargetPlane interface {
	SetTransitTargets(dataplane.TransitTargets)
}

var _ transitTargetPlane = (*dataplane.Plane)(nil)

// newTransitVerifier builds the target verifier of a realm runtime (13
// §5.4). Its snapshot is rebuilt only when the realm service's key or route
// generation moved, which is when the directories or the keyring changed;
// the generations are read first, so a change in between is picked up by
// the next call. While serving reports false the verifier has no snapshot,
// so every target is unknown and every earlier proof stops holding.
// reserved names the addresses this node forwards itself.
func newTransitVerifier(runtime *realmRuntime, serving func() bool, reserved func(netip.AddrPort) bool) (*transit.Verifier, error) {
	service, dialer := runtime.service, runtime.dialer
	var (
		mu       sync.Mutex
		seen     realmInputs
		snapshot *transit.Snapshot
	)
	current := func() *transit.Snapshot {
		if serving == nil || !serving() {
			return nil
		}
		inputs := realmInputsOf(service)
		mu.Lock()
		defer mu.Unlock()
		if snapshot == nil || inputs != seen {
			routes := service.RouteRealms()
			snapshot = &transit.Snapshot{Self: routes.Self, Trees: routes.Trees, Keys: routes.Keys}
			seen = inputs
		}
		return snapshot
	}
	probe := transit.ChannelProber(func(ctx context.Context, probe transit.Probe, name string) (net.Conn, error) {
		return dialer.DialService(ctx, realmsync.Target{Node: probe.Node, Locator: probe.Locator, Address: probe.Address,
			Credential: probe.Credential}, name)
	})
	return transit.NewVerifier(transit.Config{Snapshot: current, Probe: probe, Reserved: reserved})
}

// transitServes reports whether this node's transit setting offers transit
// at all (13 §5.9). Before any setting was applied it does not.
func (d *Daemon) transitServes() bool {
	d.transit.mu.Lock()
	cfg := d.transit.cfg
	d.transit.mu.Unlock()
	return cfg != nil && configstore.EffectiveTransit(*cfg).Serve
}

// transitReserved reports an address a mapping lease of this node listens
// on: never a transit target (13 §5.4 rule 2). A lease table that cannot be
// read reserves everything.
func (d *Daemon) transitReserved(address netip.AddrPort) bool {
	service := d.transitService()
	return service != nil && service.Listening(address)
}

// newRuntimeTargets builds runtime's target verifier; nil when it cannot be
// built, which leaves nesting and mapping refused.
func (d *Daemon) newRuntimeTargets(runtime *realmRuntime) *transit.Verifier {
	if runtime == nil {
		return nil
	}
	verifier, err := newTransitVerifier(runtime, d.transitServes, d.transitReserved)
	if err != nil {
		return nil
	}
	return verifier
}

// installTransitTargets gives the plane the runtime's target checker. A
// plane without nesting, or a runtime without a verifier, leaves nesting
// refused.
func (d *Daemon) installTransitTargets(runtime *realmRuntime) {
	plane, ok := d.plane.(transitTargetPlane)
	if !ok || runtime == nil {
		return
	}
	if runtime.targets == nil {
		plane.SetTransitTargets(nil)
		return
	}
	plane.SetTransitTargets(runtime.targets)
}

// removeTransitTargets refuses nesting from now on.
func (d *Daemon) removeTransitTargets() {
	if plane, ok := d.plane.(transitTargetPlane); ok {
		plane.SetTransitTargets(nil)
	}
}

// mappingTargets is the realm runtime's verifier as the mapping service
// asks it (forwarding.TargetVerifier): the same rule, cache and probe as
// protocol nesting (14 WP4.1).
type mappingTargets struct {
	verifier *transit.Verifier
}

var _ forwarding.TargetVerifier = mappingTargets{}

// transitNetwork is what a lease of protocol carries.
func transitNetwork(protocol forwarding.Protocol) (transit.Network, bool) {
	switch protocol {
	case forwarding.TCP:
		return transit.NetworkTCP, true
	case forwarding.UDP:
		return transit.NetworkUDP, true
	}
	return "", false
}

// VerifyTarget proves a mapping target: the named inbound of the named node
// at the named published address, in the requester's tree.
func (m mappingTargets) VerifyTarget(ctx context.Context, ref forwarding.TargetRef) (forwarding.VerifiedTarget, error) {
	network, ok := transitNetwork(ref.Protocol)
	if !ok || m.verifier == nil {
		return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
	}
	verified, err := m.verifier.VerifyLocator(ctx, ref.Principal, transit.Target{Node: ref.Node, InboundID: ref.InboundID, Address: ref.Address}, network)
	if err != nil {
		return forwarding.VerifiedTarget{}, mappingError(err)
	}
	return forwarding.VerifiedTarget{Node: verified.Node, InboundID: verified.InboundID, Locator: verified.Address,
		Address: verified.Dial, Protocol: ref.Protocol, Version: verified.Digest}, nil
}

// StillVerified reports whether a proof still holds, without dialling.
func (m mappingTargets) StillVerified(principal realm.Principal, target forwarding.VerifiedTarget) bool {
	network, ok := transitNetwork(target.Protocol)
	if !ok || m.verifier == nil {
		return false
	}
	return m.verifier.Still(principal, transit.Verified{Tree: principal.Tree, Node: target.Node, InboundID: target.InboundID,
		Address: target.Locator, Dial: target.Address, Network: network, Digest: target.Version})
}

// mappingError maps a refusal of the verifier to the forwarding error the
// mapping service answers with. It carries no address.
func mappingError(err error) error {
	if errors.Is(err, transit.ErrPrincipal) {
		return forwarding.ErrDenied
	}
	var target *transit.TargetError
	if errors.As(err, &target) && target.PublicErrorCode() == transit.CodeTargetUnknown {
		return forwarding.ErrTargetUnknown
	}
	return forwarding.ErrTargetUnverified
}
