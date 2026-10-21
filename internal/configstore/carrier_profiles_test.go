package configstore

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
)

func carrierProfileFixture() xraycarrierprofile.Profile {
	return xraycarrierprofile.Profile{Version: 1, Protocol: "trojan", CredentialMode: "static", Credential: "synthetic-node-carrier-secret", CertificateID: "server", InboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{}}`), OutboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{"serverName":"node.example.test"}}`)}
}

func TestCarrierProfileNamespacesSecretsAndSnapshotOwnership(t *testing.T) {
	cfg := DefaultConfig()
	profile := carrierProfileFixture()
	next, err := PutCarrierProfile(cfg, "node-trojan", profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CarrierProfiles) != 0 {
		t.Fatal("modified original configuration")
	}
	profile.OutboundStreamSettings[0] = '['
	if next.CarrierProfiles["node-trojan"].OutboundStreamSettings[0] != '{' {
		t.Fatal("accepted profile aliases caller JSON")
	}
	views := PublicCarrierProfiles(next)
	raw, err := json.Marshal(views)
	if err != nil || bytes.Contains(raw, []byte(profile.Credential)) {
		t.Fatal("public profile leaked static credential")
	}
	next.XrayProfiles["node-trojan"] = XrayProfile{ID: "node-trojan", Kind: "historical"}
	if ValidateCarrierProfiles(next) == nil {
		t.Fatal("profile namespace collision accepted")
	}
	delete(next.XrayProfiles, "node-trojan")
	next.Users = map[string]User{"alice": {ID: "alice", Credentials: map[string]UserCredential{"trojan": {Secret: profile.Credential}}}}
	if ValidateCarrierProfiles(next) == nil {
		t.Fatal("node and user realms reused a credential")
	}
}
func TestCarrierInboundRequiresExactProtocolAndRealmShape(t *testing.T) {
	p := carrierProfileFixture()
	profiles := map[string]xraycarrierprofile.Profile{"carrier": p}
	base := InboundConfig{ID: "entry", Protocol: "trojan", Purpose: "both", Listen: "127.0.0.1:19443", CarrierProfileID: "carrier", ManagedUsers: true}
	if err := validateCarrierInbound(base, profiles, nil); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"no-user-policy", "raw-native", "legacy-profile", "wrong-protocol", "duplicate-cert", "node-user-route"} {
		t.Run(variant, func(t *testing.T) {
			in := base
			switch variant {
			case "no-user-policy":
				in.ManagedUsers = false
			case "raw-native":
				in.Native = &NativeInbound{}
			case "legacy-profile":
				in.XrayProfileID = "legacy"
			case "wrong-protocol":
				in.Protocol = "vless"
			case "duplicate-cert":
				in.CertificateID = "another"
			case "node-user-route":
				in.Purpose = "node"
			}
			if validateCarrierInbound(in, profiles, nil) == nil {
				t.Fatal("ambiguous carrier listener accepted")
			}
		})
	}
}
func TestCarrierEnabledPeerCannotOmitNodeSessionPolicy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CarrierProfiles = map[string]xraycarrierprofile.Profile{"carrier": carrierProfileFixture()}
	cfg.Peers = []PeerConfig{{Name: "peer", NodeID: "placeholder", XrayProfileID: "carrier", Enabled: true, Direction: route.DirectionOutbound, GatewayAddr: "node.example.test:443"}}
	if ValidateCarrierProfiles(cfg) == nil {
		t.Fatal("enabled native carrier omitted node security")
	}
	cfg.Peers[0].Enabled = false
	if err := ValidateCarrierProfiles(cfg); err != nil {
		t.Fatal("disabled repairable peer rejected", err)
	}
	cfg.NodeInbound = []InboundConfig{{ID: "entry", CarrierProfileID: "carrier", Protocol: "trojan", Purpose: "node", Listen: "127.0.0.1:19443"}}
	if _, err := RemoveCarrierProfile(cfg, "carrier"); err == nil {
		t.Fatal("removed referenced carrier profile")
	}
}
