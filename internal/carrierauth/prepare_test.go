package carrierauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func pairwiseConfig(t *testing.T) (configstore.Config, *statestore.Store) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := identity.GenerateNodeSeed()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := identity.NewIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	cfg.XrayProfiles = map[string]configstore.XrayProfile{"transport": {ID: "transport", Kind: "vless", VLESS: &configstore.VLESSProfile{CredentialMode: "pairwise", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}}
	cfg.Peers = []configstore.PeerConfig{{Name: "remote", NodeID: peer.NodeID().String(), Direction: route.DirectionBidirectional, GatewayAddr: "127.0.0.1:25442", XrayProfileID: "transport", Enabled: true, RendrCapable: true}}
	cfg.NodeInbound = []configstore.InboundConfig{{ID: "node-in", Protocol: "vless", Purpose: "node", Listen: "127.0.0.1:25441", Enabled: true}}
	cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"pair": {Version: 1, Mode: configstore.NodeSecurityDirectV1, CredentialMode: "pairwise", BookID: strings.Repeat("a", 64), PeerName: "remote", LocalInboundID: "node-in", RemoteInboundID: "remote-in", ExpectedRuntimeInstanceID: strings.Repeat("a", 32), Enabled: true}}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, store
}

// Pairwise leaves came from an address book. With books removed, every
// pairwise binding is reported unavailable in both directions and neither
// direction yields a profile.
func TestPairwiseBindingsAreUnavailableWithoutBooks(t *testing.T) {
	cfg, store := pairwiseConfig(t)
	prepared, err := carrierauth.Prepare(context.Background(), cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if !prepared.Matches(cfg) || prepared.Digest() == "" || !prepared.Deadline().IsZero() {
		t.Fatal("prepared generation does not describe its source")
	}
	statuses := prepared.Status()
	if len(statuses) != 2 {
		t.Fatalf("statuses = %+v", statuses)
	}
	for _, status := range statuses {
		if status.State != "unavailable" || status.Reason != "book_unavailable" {
			t.Fatalf("pairwise %s binding is %s/%s", status.Direction, status.State, status.Reason)
		}
	}
	peer := cfg.Peers[0].NodeID
	base := cfg.XrayProfiles["transport"]
	called := false
	consume := func(configstore.XrayProfile) error { called = true; return nil }
	if err := prepared.WithOutboundProfile(peer, base, consume); !errors.Is(err, carrierauth.ErrUnavailable) {
		t.Fatal("outbound pairwise profile was produced", err)
	}
	if err := prepared.WithInboundProfile(configstore.InboundRuntimeTag(cfg.NodeInbound[0]), peer, base, consume); !errors.Is(err, carrierauth.ErrUnavailable) {
		t.Fatal("inbound pairwise profile was produced", err)
	}
	if called {
		t.Fatal("a consumer received a pairwise profile")
	}
	if _, err := json.Marshal(prepared); !errors.Is(err, carrierauth.ErrPrivate) {
		t.Fatal("prepared credentials escaped ordinary JSON", err)
	}
}

func TestDisabledPairwiseBindingKeepsItsReason(t *testing.T) {
	cfg, store := pairwiseConfig(t)
	binding := cfg.NodeSecurity["pair"]
	binding.Enabled = false
	cfg.NodeSecurity["pair"] = binding
	prepared, err := carrierauth.Prepare(context.Background(), cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	for _, status := range prepared.Status() {
		if status.State != "unavailable" || status.Reason != "disabled" {
			t.Fatalf("disabled binding reported %s/%s", status.State, status.Reason)
		}
	}
}
