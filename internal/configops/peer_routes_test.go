package configops

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
)

func routePeerConfig(t *testing.T) configstore.Config {
	t.Helper()
	makeRoot := func(n byte) *identity.Identity {
		seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{n}, 32))
		if err != nil {
			t.Fatal(err)
		}
		root, err := identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	a, b := makeRoot(104), makeRoot(105)
	cfg := configstore.DefaultConfig()
	cfg.Node = configstore.NodeConfig{NodeID: a.NodeID().String(), PublicKey: a.Public().PublicKey}
	cfg.Revision = 9
	cfg.Peers = []configstore.PeerConfig{{Name: "B", NodeID: b.NodeID().String(), Enabled: true, Direction: route.DirectionOutbound, GatewayAddr: "10.77.0.2:443", XrayProfileID: "carrier"}}
	cfg.XrayProfiles["carrier"] = configstore.XrayProfile{ID: "carrier", Kind: "vless", VLESS: &configstore.VLESSProfile{UUID: "66ad4540-b58c-4ad2-9926-ea63445a9b57", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}
	cfg.RouteIntents = map[string]configstore.RouteIntent{"primary": {Version: 1, ID: "primary", Name: "B path", TerminalNodeID: b.NodeID().String(), Enabled: true, Locator: "10.77.0.2:443", Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector}}
	cfg.NodeInbound = []configstore.InboundConfig{{ID: "user", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:18090", Enabled: true, RouteIntentID: "primary", Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"test-private"}],"udp":false}`)}}}
	if err := configstore.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}
func TestRouteReferencedPeerCannotBeRemovedOrLoseOutboundDirection(t *testing.T) {
	cfg := routePeerConfig(t)
	cfg.NodeInbound = nil
	intent := cfg.RouteIntents["primary"]
	intent.Enabled = false
	cfg.RouteIntents["primary"] = intent
	before := cloneForTest(t, cfg)
	if _, err := RemovePeer(cfg, "B"); publicerr.Code(err, "") != CodePeerInUse {
		t.Fatal("disabled unbound route lost its referenced peer", err)
	}
	if _, err := UpdatePeerDirection(cfg, "B", route.DirectionInbound, false); publicerr.Code(err, "") != CodePeerInUse {
		t.Fatal("route peer direction changed behind saved constraint", err)
	}
	assertConfigEqual(t, cfg, before)
	cleared, err := configstore.RemoveRouteIntent(cfg, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RemovePeer(cleared, "B"); err != nil {
		t.Fatal("unreferenced peer could not be removed", err)
	}
}

func TestRouteBoundInboundFollowsPeerDisableWithoutRevivingManualState(t *testing.T) {
	cfg := routePeerConfig(t)
	manual := cfg.NodeInbound[0]
	manual.ID = "manual"
	manual.Listen = "127.0.0.1:18091"
	manual.Enabled = false
	manual.DisabledCause = "maintenance"
	cfg.NodeInbound = append(cfg.NodeInbound, manual)
	before := cloneForTest(t, cfg)
	disabled, err := SetPeerEnabled(cfg, "B", false, "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Config.NodeInbound[0].Enabled || disabled.Config.NodeInbound[0].DisabledCause != configstore.ExitPeerDisabledInboundCause || disabled.Config.NodeInbound[1].DisabledCause != "maintenance" {
		t.Fatal("peer disable did not suspend route reference correctly")
	}
	if err := configstore.Validate(disabled.Config); err != nil {
		t.Fatal(err)
	}
	enabled, err := SetPeerEnabled(disabled.Config, "B", true, "")
	if err != nil || !enabled.Config.NodeInbound[0].Enabled || enabled.Config.NodeInbound[1].Enabled {
		t.Fatal("peer enable revived wrong route inbound", err)
	}
	assertConfigEqual(t, cfg, before)
	r := enabled.Config.RouteIntents["primary"]
	r.Networks[0] = "changed"
	enabled.Config.RouteIntents["primary"] = r
	enabled.Config.NodeInbound[0].Native.Settings[0] = '!'
	assertConfigEqual(t, cfg, before)
}

func TestRouteDisableOwnsRestorationAcrossPeerLifecycle(t *testing.T) {
	cfg := routePeerConfig(t)
	peerOff, err := SetPeerEnabled(cfg, "B", false, "")
	if err != nil {
		t.Fatal(err)
	}
	routeOff, err := configstore.SetRouteIntentEnabled(peerOff.Config, "primary", false)
	if err != nil {
		t.Fatal(err)
	}
	if routeOff.NodeInbound[0].DisabledCause != configstore.RouteIntentDisabledInboundCause {
		t.Fatal("route disable did not retain system suspension intent")
	}
	peerOn, err := SetPeerEnabled(routeOff, "B", true, "")
	if err != nil || peerOn.Config.NodeInbound[0].Enabled {
		t.Fatal("peer enable overrode explicit route disable", err)
	}
	routeOn, err := configstore.SetRouteIntentEnabled(peerOn.Config, "primary", true)
	if err != nil || !routeOn.NodeInbound[0].Enabled {
		t.Fatal("route re-enable did not restore its own suspension", err)
	}
}

func TestRouteReferencesPreserveCredentialRotationQuarantine(t *testing.T) {
	cfg := routePeerConfig(t)
	cfg.Peers[0].Enabled = false
	cfg.Peers[0].DisabledCause = configstore.PeerCredentialQuarantineCause
	cfg.NodeInbound[0].Enabled = false
	cfg.NodeInbound[0].DisabledCause = configstore.PeerCredentialQuarantineInboundCause
	fingerprint, err := xraycredential.VLESSFingerprint(cfg.XrayProfiles["carrier"].VLESS.UUID)
	if err != nil {
		t.Fatal(err)
	}
	cfg.PeerCredentialQuarantines = []configstore.PeerCredentialQuarantine{{CredentialFingerprint: fingerprint, PeerNodeIDs: []string{cfg.Peers[0].NodeID}, Reason: configstore.PeerCredentialCollisionReason}}
	if _, err := SetPeerEnabled(cfg, "B", true, ""); publicerr.Code(err, "") != CodePeerCredentialQuarantined {
		t.Fatal("route bypassed quarantined peer gate", err)
	}
	cfg.XrayProfiles["replacement"] = configstore.XrayProfile{ID: "replacement", Kind: "vless", VLESS: &configstore.VLESSProfile{UUID: "16f5cc3e-8186-4751-b6cd-45cc70d4b4fe", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}
	rotated, err := UpdatePeerProfile(cfg, "B", "replacement")
	if err != nil || rotated.Peer.Enabled || rotated.Peer.DisabledCause != configstore.PeerCredentialRotatedDisabled {
		t.Fatal("credential rotation skipped explicit peer enable", err)
	}
	enabled, err := SetPeerEnabled(rotated.Config, "B", true, "")
	if err != nil {
		t.Fatal(err)
	}
	if enabled.Config.NodeInbound[0].Enabled || enabled.Config.NodeInbound[0].DisabledCause != configstore.PeerCredentialQuarantineInboundCause {
		t.Fatal("credential rotation silently restored quarantined route inbound")
	}
	if _, _, err := configstore.ResolveRouteIntent(enabled.Config, "primary"); err != nil {
		t.Fatal("new distinct credential cannot resolve after explicit peer enable", err)
	}
}
