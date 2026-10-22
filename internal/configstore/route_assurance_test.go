package configstore

import "testing"

// No route may claim a node session: it was removed, and Xray's own carrier
// authentication is all that protects a route, path intents included.
func TestRouteAssuranceNeverClaimsANodeSession(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Peers = []PeerConfig{{Name: "peer", NodeID: "node-0000000000000000000000000000000b"}}
	cfg.NodeSecurity = map[string]NodeSecurityBinding{"secure": {PeerName: "peer", Enabled: true}}
	for name, intent := range map[string]RouteIntent{
		"path intent":          {Version: RouteIntentPathsVersion},
		"node-security peer":   {Version: RouteIntentVersion, TerminalNodeID: "node-0000000000000000000000000000000b"},
		"plain terminal route": {Version: RouteIntentVersion, TerminalNodeID: "node-0000000000000000000000000000000c"},
	} {
		if got := RouteIntentAssurance(cfg, intent); got != "xray_bearer" {
			t.Errorf("%s assurance = %q, want xray_bearer", name, got)
		}
	}
}
