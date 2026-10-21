package xrayconfig

import (
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestNodeSecurityChangesBothRouteDescriptorAndSecurityLifetime(t *testing.T) {
	cfg := directRouteConfig(t)
	peer := cfg.Peers[0]
	// The fixture's route only needs the outbound side. The compiler helper
	// below does not invent a peer's runtime readiness from this expectation.
	cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"secure": {Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: strings.Repeat("a", 64), PeerName: peer.Name, RemoteInboundID: "node-main", ExpectedRuntimeInstanceID: strings.Repeat("b", 32), Enabled: true}}
	_, first, err := compileDirectRoute(cfg, "lane-one", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Assurance != "node_session_required" || first.NodeSecurityDigest == "" || first.NodeSecurityID != "secure" {
		t.Fatal("route did not expose required security policy", first)
	}
	for _, change := range []string{"disabled", "book", "runtime"} {
		copy := cfg
		copy.NodeSecurity = map[string]configstore.NodeSecurityBinding{"secure": cfg.NodeSecurity["secure"]}
		binding := copy.NodeSecurity["secure"]
		switch change {
		case "disabled":
			binding.Enabled = false
		case "book":
			binding.BookID = strings.Repeat("c", 64)
		case "runtime":
			binding.ExpectedRuntimeInstanceID = strings.Repeat("d", 32)
		}
		copy.NodeSecurity["secure"] = binding
		_, next, err := compileDirectRoute(copy, "lane-one", nil)
		if err != nil {
			t.Fatal(err)
		}
		if next.SecurityDigest == first.SecurityDigest || next.DescriptorDigest == first.DescriptorDigest {
			t.Fatal("security change reused old descriptor or user session lifetime", change)
		}
	}
}

func TestNodeCarrierPrincipalMatchesCompiledInboundOpaqueAccount(t *testing.T) {
	cfg := directRouteConfig(t)
	peer := cfg.Peers[0]
	profile := cfg.XrayProfiles[peer.XrayProfileID]
	principal, err := NodeCarrierPrincipal(peer.NodeID, profile)
	if err != nil {
		t.Fatal(err)
	}
	in := configstore.InboundConfig{ID: "node-main", Protocol: "vless", Purpose: "node", Listen: "127.0.0.1:22449", Enabled: true}
	_, accounts, err := compileVLESSInbound(in, []inboundPeerCredential{{NodeID: peer.NodeID, Profile: profile}})
	if err != nil {
		t.Fatal(err)
	}
	if accounts[principal] != peer.NodeID {
		t.Fatal("client Hop principal does not match actual server account handle")
	}
	if strings.Contains(principal, profile.VLESS.UUID) {
		t.Fatal("principal helper exposed bearer credential")
	}
}
