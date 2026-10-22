package xrayconfig

import (
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

// Xray's authentication is the only gate a node carrier passes. A peer with a
// node-security binding must therefore have no account on a node inbound
// other than the binding's local one, and none at all while the binding is
// disabled: nothing after Xray refuses its carriers any more.
func TestNodeSecurityBindingScopesThePeerInboundAccount(t *testing.T) {
	cfg := testConfig()
	main := cfg.NodeInbound[1]
	second := configstore.InboundConfig{ID: "node-second", Protocol: "vless", Purpose: "node", Listen: "10.20.0.3:2444", Enabled: true}
	cfg.NodeInbound = append(cfg.NodeInbound, second)
	accounts := func(cfg configstore.Config, inbound configstore.InboundConfig) []string {
		t.Helper()
		_, auth, err := prepareCarrierCompilation(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		credentials, err := auth.inboundCredentials(inbound)
		if err != nil {
			t.Fatal(err)
		}
		nodes := []string{}
		for _, credential := range credentials {
			nodes = append(nodes, credential.NodeID)
		}
		return nodes
	}
	only := func(nodes []string, want ...string) bool {
		return strings.Join(nodes, ",") == strings.Join(want, ",")
	}
	if got := accounts(cfg, main); !only(got, "node-a") {
		t.Fatalf("unbound peer on its main inbound: %v", got)
	}
	if got := accounts(cfg, second); !only(got, "node-a") {
		t.Fatalf("unbound peer on another node inbound: %v", got)
	}

	binding := configstore.NodeSecurityBinding{Version: configstore.NodeSecurityVersion, Mode: configstore.NodeSecurityDirectV1, CredentialMode: "static", BookID: strings.Repeat("a", 64), PeerName: "A", LocalInboundID: configstore.EffectiveInboundID(main), Enabled: true}
	cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"secure": binding}
	if got := accounts(cfg, main); !only(got, "node-a") {
		t.Fatalf("bound peer on its local inbound: %v", got)
	}
	if got := accounts(cfg, second); !only(got) {
		t.Fatalf("bound peer admitted on a node inbound outside its binding: %v", got)
	}

	binding.Enabled = false
	cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"secure": binding}
	for _, inbound := range []configstore.InboundConfig{main, second} {
		if got := accounts(cfg, inbound); !only(got) {
			t.Fatalf("peer of a disabled binding admitted on %s: %v", configstore.EffectiveInboundID(inbound), got)
		}
	}
}
