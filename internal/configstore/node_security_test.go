package configstore

import (
	"bytes"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/route"
)

func nodeSecurityFixture(t *testing.T, direction route.Direction) (Config, NodeSecurityBinding) {
	t.Helper()
	local, peer := routeTestIdentity(t, 0x23), routeTestIdentity(t, 0x24)
	cfg := DefaultConfig()
	cfg.Node = NodeConfig{NodeID: local.NodeID.String(), PublicKey: local.PublicKey, RendrCapable: true}
	cfg.Peers = []PeerConfig{{Name: "peer-b", NodeID: peer.NodeID.String(), Direction: direction, GatewayAddr: "127.0.0.1:29443", XrayProfileID: "carrier", Enabled: true}}
	cfg.XrayProfiles["carrier"] = XrayProfile{ID: "carrier", Kind: "vless", VLESS: &VLESSProfile{UUID: "8c79c17d-3b2c-4ae4-852a-b00f2a26cd43", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}
	binding := NodeSecurityBinding{Version: NodeSecurityVersion, Mode: NodeSecurityDirectV1, BookID: strings.Repeat("a", 64), PeerName: "peer-b", Enabled: true}
	if direction.CanAcceptInbound() {
		cfg.NodeInbound = []InboundConfig{{ID: "node-entry", Name: "Node entry", Protocol: "vless", Purpose: "node", Listen: "127.0.0.1:29444", Enabled: true}}
		binding.LocalInboundID = "node-entry"
	}
	if direction.CanDialOutbound() {
		binding.RemoteInboundID = "remote-node"
		binding.ExpectedRuntimeInstanceID = strings.Repeat("b", 32)
	}
	cfg.NodeSecurity = map[string]NodeSecurityBinding{"primary": binding}
	return cfg, binding
}

func TestNodeSecurityDirectionSpecificRequirements(t *testing.T) {
	for _, direction := range []route.Direction{route.DirectionInbound, route.DirectionOutbound, route.DirectionBidirectional} {
		t.Run(string(direction), func(t *testing.T) {
			cfg, _ := nodeSecurityFixture(t, direction)
			if err := ValidateNodeSecurity(cfg); err != nil {
				t.Fatal(err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatal(err)
			}
			if direction == route.DirectionOutbound && len(cfg.NodeInbound) != 0 {
				t.Fatal("outbound-only fixture accidentally hosts a carrier")
			}
			binding := cfg.NodeSecurity["primary"]
			if direction == route.DirectionInbound {
				binding.RemoteInboundID = "unused"
				binding.ExpectedRuntimeInstanceID = strings.Repeat("b", 32)
			} else if direction == route.DirectionOutbound {
				binding.LocalInboundID = "unused"
			} else {
				binding.RemoteInboundID = ""
			}
			cfg.NodeSecurity["primary"] = binding
			if ValidateNodeSecurity(cfg) == nil {
				t.Fatal("contradictory or incomplete direction was accepted")
			}
		})
	}
}

func TestNodeSecurityRejectsInvalidIdentityModeRuntimeAndCarrier(t *testing.T) {
	for _, variant := range []string{"id", "version", "mode", "book-zero", "book-uppercase", "book-short", "peer-alias", "peer-legacy", "peer-child", "local-user", "local-missing", "local-runtime-tag", "remote-runtime-tag", "runtime-zero", "runtime-uppercase", "runtime-short", "duplicate-peer"} {
		t.Run(variant, func(t *testing.T) {
			cfg, binding := nodeSecurityFixture(t, route.DirectionBidirectional)
			switch variant {
			case "id":
				delete(cfg.NodeSecurity, "primary")
				cfg.NodeSecurity["bad/id"] = binding
			case "version":
				binding.Version = 2
			case "mode":
				binding.Mode = "auto"
			case "book-zero":
				binding.BookID = strings.Repeat("0", 64)
			case "book-uppercase":
				binding.BookID = strings.Repeat("A", 64)
			case "book-short":
				binding.BookID = "abc"
			case "peer-alias":
				binding.PeerName = cfg.Peers[0].NodeID
			case "peer-legacy":
				cfg.Peers[0].NodeID = "node-0123456789abcdef0123456789abcdef"
			case "peer-child":
				cfg.Peers = []PeerConfig{{Name: "parent", NodeID: routeTestIdentity(t, 0x25).NodeID.String(), Children: cfg.Peers}}
			case "local-user":
				cfg.NodeInbound[0].Purpose = "user"
			case "local-missing":
				cfg.NodeInbound = nil
			case "local-runtime-tag":
				binding.LocalInboundID = InboundRuntimeTag(cfg.NodeInbound[0])
			case "remote-runtime-tag":
				binding.RemoteInboundID = "xtier-inbound/node/remote-node"
			case "runtime-zero":
				binding.ExpectedRuntimeInstanceID = strings.Repeat("0", 32)
			case "runtime-uppercase":
				binding.ExpectedRuntimeInstanceID = strings.Repeat("B", 32)
			case "runtime-short":
				binding.ExpectedRuntimeInstanceID = "12"
			case "duplicate-peer":
				cfg.NodeSecurity["other"] = binding
			}
			if variant != "id" {
				cfg.NodeSecurity["primary"] = binding
			}
			if ValidateNodeSecurity(cfg) == nil {
				t.Fatal("invalid binding was accepted")
			}
		})
	}
}

func TestNodeSecurityKeepsDisabledReferencesAndLegacyCarrierShape(t *testing.T) {
	cfg, binding := nodeSecurityFixture(t, route.DirectionInbound)
	cfg.Peers[0].Enabled = false
	cfg.NodeInbound = []InboundConfig{{Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:29444", Enabled: false}}
	binding.LocalInboundID = "node-vless"
	cfg.NodeSecurity["primary"] = binding
	if err := ValidateNodeSecurity(cfg); err != nil {
		t.Fatal("administrative disable should not remove security policy", err)
	}
	inbound, err := ResolveNodeSecurityLocalInbound(cfg, "node-vless")
	if err != nil || InboundRuntimeTag(inbound) != "xtier-node-vless" {
		t.Fatal("legacy carrier did not resolve to its actual runtime tag", err)
	}
	// An inactive malformed legacy kind must not pass merely because the
	// generic historical inbound validator skips inactive listeners.
	cfg.NodeInbound[0].Kind = "other"
	if ValidateNodeSecurity(cfg) == nil {
		t.Fatal("disabled non-carrier became a node security ingress")
	}
}

func TestNodeSecurityCRUDIsDetachedAndRejectsAmbiguousPeerSelection(t *testing.T) {
	cfg, binding := nodeSecurityFixture(t, route.DirectionOutbound)
	before := routeConfigBytes(t, cfg)
	binding.Enabled = false
	next, err := PutNodeSecurity(cfg, "primary", binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, routeConfigBytes(t, cfg)) || next.NodeSecurity["primary"].Enabled {
		t.Fatal("put mutated source or lost requested policy")
	}
	if _, err := PutNodeSecurity(cfg, "duplicate", binding); err == nil {
		t.Fatal("same peer gained an ambiguous second direct-v1 binding")
	}
	removed, err := RemoveNodeSecurity(next, "primary")
	if err != nil || len(removed.NodeSecurity) != 0 || len(next.NodeSecurity) != 1 {
		t.Fatal("remove was not detached", err)
	}
	if _, err := RemoveNodeSecurity(removed, "primary"); err == nil {
		t.Fatal("unknown removal was accepted")
	}
	view := PublicNodeSecurityBindings(cfg)
	view[0].Binding.BookID = "changed"
	if cfg.NodeSecurity["primary"].BookID == "changed" {
		t.Fatal("public view exposed mutable configuration state")
	}
}
