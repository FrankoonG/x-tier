package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookruntime"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
)

func presenceObservationFixture(t *testing.T) (configstore.Config, dataplane.Status, bookruntime.NodeStatus, time.Time) {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Revision = 4
	cfg.Node.NodeID = root.NodeID().String()
	cfg.Node.PublicKey = root.Public().PublicKey
	cfg.Node.RendrInstanceID = "configured-not-runtime"
	cfg.NodeInbound = []configstore.InboundConfig{
		{ID: "node-main", Purpose: "node", Protocol: "vless", Listen: "127.0.0.1:12001", Enabled: true},
		{ID: "disabled", Purpose: "node", Protocol: "vless", Listen: "127.0.0.1:12002", Enabled: false},
		{ID: "wildcard", Purpose: "node", Protocol: "vless", Listen: "0.0.0.0:12003", Enabled: true},
		{ID: "user-http", Purpose: "user", Protocol: "http", Listen: "127.0.0.1:12004", Enabled: true},
		{ID: "unavailable", Purpose: "node", Protocol: "vless", Listen: "127.0.0.1:12005", Enabled: true},
	}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	status := dataplane.Status{State: "running", AppliedRevision: cfg.Revision, AppliedDigest: digest, ObservationFresh: true, ObservedAt: now, Rendr: rendradapter.RuntimeStatus{State: "running", ObservedAt: now, InstanceID: strings.Repeat("a", 32), InstanceIDSource: "rendr_runtime", PacketSupported: true}}
	for _, in := range cfg.NodeInbound {
		state := "bound"
		if !in.Enabled || in.ID == "unavailable" {
			state = "unavailable"
		}
		status.Listeners = append(status.Listeners, dataplane.ListenerStatus{Tag: configstore.InboundRuntimeTag(in), Listen: in.Listen, State: state, Required: in.Enabled})
	}
	node := bookruntime.NodeStatus{BookID: strings.Repeat("b", 64), InboundID: "sync-main", Addr: "127.0.0.1:24443"}
	return cfg, status, node, now
}

func TestPresenceUsesOnlyActualRuntimeAndBoundNodeCapabilities(t *testing.T) {
	cfg, status, node, now := presenceObservationFixture(t)
	value, err := buildRuntimePresence(cfg, status, node, node.BookID, now)
	if err != nil {
		t.Fatal(err)
	}
	if value.RuntimeInstanceID != status.Rendr.InstanceID || value.RuntimeInstanceID == cfg.Node.RendrInstanceID || len(value.Inbounds) != 2 {
		t.Fatal("invented runtime ID or listener", value)
	}
	for _, in := range value.Inbounds {
		switch in.ID {
		case "node-main":
			if in.Protocol != "vless" || !in.Stream || !in.Packet || len(in.Services) != 1 || in.Services[0] != "rendr" {
				t.Fatal("node carrier capabilities not truthful", in)
			}
		case "sync-main":
			if in.Protocol != "tls" || !in.Stream || in.Packet || len(in.Services) != 1 || in.Services[0] != "address-sync" {
				t.Fatal("sync advertised unsupported capabilities", in)
			}
		default:
			t.Fatal("non-node/unbound/wildcard listener advertised", in)
		}
		if in.TLSName != "" || in.PublicTLSFingerprint != "" {
			t.Fatal("certificate claims invented")
		}
	}
	status.Rendr.PacketSupported = false
	value, err = buildRuntimePresence(cfg, status, node, node.BookID, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range value.Inbounds {
		if in.Packet {
			t.Fatal("disabled packet runtime still advertised")
		}
	}
	node.Paused = true
	value, err = buildRuntimePresence(cfg, status, node, node.BookID, now)
	if err != nil || len(value.Inbounds) != 1 {
		t.Fatal("paused sync listener advertised", err)
	}
}

func TestPresenceRejectsStaleUnappliedAndFabricatedObservations(t *testing.T) {
	for name, mutate := range map[string]func(*configstore.Config, *dataplane.Status){
		"configured-id-source": func(_ *configstore.Config, s *dataplane.Status) { s.Rendr.InstanceIDSource = "configured" },
		"zero-id":              func(_ *configstore.Config, s *dataplane.Status) { s.Rendr.InstanceID = strings.Repeat("0", 32) },
		"uppercase-id":         func(_ *configstore.Config, s *dataplane.Status) { s.Rendr.InstanceID = strings.Repeat("A", 32) },
		"stale-status":         func(_ *configstore.Config, s *dataplane.Status) { s.ObservationFresh = false },
		"old-clock": func(_ *configstore.Config, s *dataplane.Status) {
			s.Rendr.ObservedAt = s.Rendr.ObservedAt.Add(-3 * time.Second)
		},
		"revision-mismatch": func(_ *configstore.Config, s *dataplane.Status) { s.AppliedRevision-- },
		"digest-mismatch":   func(_ *configstore.Config, s *dataplane.Status) { s.AppliedDigest[0] ^= 1 },
		"fail-stopped":      func(_ *configstore.Config, s *dataplane.Status) { s.FailStopped = true },
		"closed-xray":       func(_ *configstore.Config, s *dataplane.Status) { s.Xray.Closed = true },
		"stopped-runtime":   func(_ *configstore.Config, s *dataplane.Status) { s.Rendr.State = "closed" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg, status, node, now := presenceObservationFixture(t)
			mutate(&cfg, &status)
			if _, err := buildRuntimePresence(cfg, status, node, node.BookID, now); !errors.Is(err, errPresenceRuntimeUnavailable) {
				t.Fatal("untrusted observation published", err)
			}
		})
	}
}

func TestPresenceScopesSyncBookAndRejectsInboundIDCollision(t *testing.T) {
	cfg, status, node, now := presenceObservationFixture(t)
	value, err := buildRuntimePresence(cfg, status, node, strings.Repeat("c", 64), now)
	if err != nil || len(value.Inbounds) != 1 {
		t.Fatal("different book borrowed sync endpoint", err)
	}
	node.InboundID = "node-main"
	if _, err := buildRuntimePresence(cfg, status, node, node.BookID, now); !errors.Is(err, errPresenceRuntimeUnavailable) {
		t.Fatal("ambiguous inbound ID advertised", err)
	}
	for _, addr := range []string{"localhost:443", "0.0.0.0:443", "[::]:443", "[fe80::1%1]:443", "224.0.0.1:443", "127.0.0.1:0"} {
		if _, ok := presenceLocator(addr); ok {
			t.Fatal("unusable public locator accepted", addr)
		}
	}
}

func TestPublishPresenceRequiresDaemonOwnedRuntime(t *testing.T) {
	var d *Daemon
	if _, err := d.PublishBookPresence(context.Background(), 0, strings.Repeat("a", 64), 60, false); !errors.Is(err, errPresenceRuntimeUnavailable) {
		t.Fatal("nil daemon invented presence", err)
	}
	d = &Daemon{}
	if _, err := d.PublishBookPresence(context.Background(), 0, strings.Repeat("a", 64), 60, true); !errors.Is(err, errPresenceRuntimeUnavailable) {
		t.Fatal("offline preview invented runtime", err)
	}
}
