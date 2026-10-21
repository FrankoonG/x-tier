package configstore

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/route"
)

func TestPairwiseTransportProfileRequiresExplicitBindingForEveryReference(t *testing.T) {
	cfg, binding := nodeSecurityFixture(t, route.DirectionBidirectional)
	binding.CredentialMode = "pairwise"
	cfg.NodeSecurity["primary"] = binding
	profile := cfg.XrayProfiles["carrier"]
	profile.VLESS.UUID = ""
	profile.VLESS.CredentialMode = "pairwise"
	cfg.XrayProfiles["carrier"] = profile
	if err := Validate(cfg); err != nil {
		t.Fatal("transport-only pairwise profile rejected", err)
	}
	for _, mode := range []string{"", "static", "unknown"} {
		copy := cfg
		copy.NodeSecurity = map[string]NodeSecurityBinding{"primary": binding}
		bad := binding
		bad.CredentialMode = mode
		copy.NodeSecurity["primary"] = bad
		if Validate(copy) == nil {
			t.Fatal("empty credential allowed without exact pairwise reference", mode)
		}
	}
	copy := cfg
	copy.Peers = append(append([]PeerConfig(nil), cfg.Peers...), PeerConfig{Name: "other", NodeID: routeTestIdentity(t, 0x31).NodeID.String(), Direction: route.DirectionOutbound, GatewayAddr: "127.0.0.1:29445", XrayProfileID: "carrier", Enabled: true})
	if Validate(copy) == nil {
		t.Fatal("shared profile acquired an unbound static consumer")
	}
	profile.VLESS.UUID = "8c79c17d-3b2c-4ae4-852a-b00f2a26cd43"
	cfg.XrayProfiles["carrier"] = profile
	if Validate(cfg) == nil {
		t.Fatal("transport-only profile retained static secret")
	}
}

func TestPairwiseTransportProfileDoesNotCreateStaticCredentialEvidence(t *testing.T) {
	cfg, binding := nodeSecurityFixture(t, route.DirectionOutbound)
	binding.CredentialMode = "pairwise"
	cfg.NodeSecurity["primary"] = binding
	profile := cfg.XrayProfiles["carrier"]
	profile.VLESS.UUID = ""
	profile.VLESS.CredentialMode = "pairwise"
	cfg.XrayProfiles["carrier"] = profile
	changed, err := quarantinePeerCredentialCollisions(&cfg)
	if err != nil || changed || len(cfg.PeerCredentialQuarantines) != 0 {
		t.Fatal("empty transport profile entered static quarantine ledger", err)
	}
	evidence, err := unverifiedConfigCredentialQuarantines(cfg, nil)
	if err != nil || len(evidence) != 0 {
		t.Fatal("recovery invented an empty static credential fingerprint", err)
	}
	cfg.Peers = nil
	cfg.NodeSecurity = nil
	if err := Validate(cfg); err != nil {
		t.Fatal("unreferenced public transport profile cannot be created before peer binding", err)
	}
}
