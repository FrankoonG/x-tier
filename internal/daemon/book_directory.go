package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookruntime"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
)

var errPresenceRuntimeUnavailable = errors.New("daemon: current runtime presence is unavailable")

func presenceLocator(value string) (string, bool) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || address.Addr().Unmap().IsUnspecified() || address.Addr().Unmap().IsMulticast() {
		return "", false
	}
	return address.String(), true
}

func presenceRuntimeID(status dataplane.Status, now time.Time) (string, error) {
	value := status.Rendr.InstanceID
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 16 || strings.ToLower(value) != value || status.Rendr.InstanceIDSource != "rendr_runtime" {
		return "", errPresenceRuntimeUnavailable
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	if nonzero == 0 || !status.ObservationFresh || status.Rendr.State != "running" || status.Xray.Closed || status.State != "running" || status.FailStopped ||
		status.Rendr.ObservedAt.IsZero() || status.Rendr.ObservedAt.After(now.Add(time.Second)) || now.Sub(status.Rendr.ObservedAt) > 2*time.Second {
		return "", errPresenceRuntimeUnavailable
	}
	return value, nil
}

func buildRuntimePresence(cfg configstore.Config, status dataplane.Status, node bookruntime.NodeStatus, bookID string, now time.Time) (bookstore.Presence, error) {
	nodeID, err := identity.ParseNodeID(cfg.Node.NodeID)
	if err != nil || cfg.Node.Disabled {
		return bookstore.Presence{}, errPresenceRuntimeUnavailable
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil || !appliedRuntimeHealthy(status, cfg.Revision, digest) {
		return bookstore.Presence{}, errPresenceRuntimeUnavailable
	}
	instance, err := presenceRuntimeID(status, now)
	if err != nil {
		return bookstore.Presence{}, err
	}
	value := bookstore.Presence{Version: 1, NodeID: nodeID, RuntimeInstanceID: instance, Inbounds: []bookstore.PresenceInbound{}}
	bound := make(map[string]dataplane.ListenerStatus, len(status.Listeners))
	for _, listener := range status.Listeners {
		if listener.State == "bound" && listener.Required {
			bound[listener.Tag] = listener
		}
	}
	seen := map[string]bool{}
	for _, inbound := range cfg.NodeInbound {
		if !inbound.Enabled || inbound.Purpose != "node" || configstore.EffectiveInboundProtocol(inbound) != "vless" || inbound.Native != nil || inbound.DisabledCause != "" {
			continue
		}
		listener, active := bound[configstore.InboundRuntimeTag(inbound)]
		locator, public := presenceLocator(listener.Listen)
		configured, valid := presenceLocator(inbound.Listen)
		if !active || !public || !valid || locator != configured {
			continue
		}
		id := configstore.EffectiveInboundID(inbound)
		if !configstore.ValidInboundID(id) || seen[id] {
			return bookstore.Presence{}, errPresenceRuntimeUnavailable
		}
		seen[id] = true
		// Node VLESS listeners carry Rendr sessions. Their stream transport
		// does not imply any generic relay/admin/credential service. Packet
		// support is taken from the currently running Rendr implementation.
		services := []string{"rendr"}
		for _, binding := range cfg.NodeSecurity {
			if binding.Enabled && binding.AllowRelay && binding.BookID == bookID && binding.LocalInboundID == id {
				services = append([]string{"relay"}, services...)
				break
			}
		}
		value.Inbounds = append(value.Inbounds, bookstore.PresenceInbound{ID: id, Protocol: "vless", Locator: locator, Services: services, Stream: true, Packet: status.Rendr.PacketSupported})
	}
	if node.BookID == bookID && !node.Paused && !node.Closed && node.Addr != "" && node.LastError != "listener_failed" {
		if locator, ok := presenceLocator(node.Addr); ok {
			if !configstore.ValidInboundID(node.InboundID) || seen[node.InboundID] {
				return bookstore.Presence{}, errPresenceRuntimeUnavailable
			}
			value.Inbounds = append(value.Inbounds, bookstore.PresenceInbound{ID: node.InboundID, Protocol: "tls", Locator: locator, Services: []string{"address-sync"}, Stream: true})
		}
	}
	if len(value.Inbounds) > bookstore.MaxPresenceInbounds {
		return bookstore.Presence{}, bookstore.ErrLimit
	}
	slices.SortFunc(value.Inbounds, func(a, b bookstore.PresenceInbound) int { return strings.Compare(a.ID, b.ID) })
	return value, nil
}

// PublishBookPresence obtains only daemon-owned observations. The input cannot
// choose a runtime ID, listener, packet capability, certificate or service.
// Publication records the current observation; it is not proof that a listener
// remains live after publication, or permission for a recipient to dial it.
func (d *Daemon) PublishBookPresence(ctx context.Context, revision int64, bookID string, lifetimeSeconds int64, dryRun bool) (result bookstore.DirectoryResult, resultErr error) {
	if d == nil || ctx == nil || d.ctx == nil || d.stateStore == nil || d.plane == nil {
		return result, errPresenceRuntimeUnavailable
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if revision < 0 || lifetimeSeconds < 1 || lifetimeSeconds > bookstore.MaxPresenceLifetimeSeconds {
		return result, bookstore.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return result, err
	}
	defer d.endOperation()
	owned, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	// Configuration application and daemon reconciliation use the same gate.
	// The publication cannot borrow facts from a half-applied configuration.
	d.applyPersistMu.Lock()
	defer d.applyPersistMu.Unlock()
	if err := owned.Err(); err != nil {
		return result, err
	}
	cfg, err := d.loadConfig()
	if err != nil {
		return result, errPresenceRuntimeUnavailable
	}
	root, err := identity.LoadStore(d.stateStore)
	if err != nil || cfg.Node.NodeID != root.NodeID().String() || cfg.Node.PublicKey != root.Public().PublicKey {
		return result, errPresenceRuntimeUnavailable
	}
	manager, err := bookstore.NewManager(d.stateStore, root)
	if err != nil {
		return result, err
	}
	// Capture the sync service before the intentional mutation pause.
	node := bookruntime.NodeStatus{Paused: true, Closed: true}
	if d.nodeService != nil {
		node = d.nodeService.Status()
	}
	if !dryRun {
		if err := d.PauseBookSecurity(owned); err != nil {
			return result, err
		}
		defer func() {
			recovery, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			resultErr = errors.Join(resultErr, d.ResumeBookSecurity(recovery))
		}()
	}
	status := d.plane.Status()
	now := time.Now().UTC()
	presence, err := buildRuntimePresence(cfg, status, node, bookID, now)
	if err != nil {
		return result, err
	}
	return manager.PublishPresence(owned, revision, bookID, presence, lifetimeSeconds, now, dryRun)
}
