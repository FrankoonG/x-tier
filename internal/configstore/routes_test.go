package configstore

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
)

func routeTestIdentity(t *testing.T, n byte) identity.PublicIdentity {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.Public()
}
func routeTestConfig(t *testing.T) Config {
	t.Helper()
	local, remote := routeTestIdentity(t, 101), routeTestIdentity(t, 102)
	cfg := DefaultConfig()
	cfg.Revision = 4
	cfg.Node = NodeConfig{NodeID: local.NodeID.String(), PublicKey: local.PublicKey, RendrCapable: true}
	cfg.Peers = []PeerConfig{{Name: "peer-b", DisplayName: "Peer B", NodeID: remote.NodeID.String(), Direction: route.DirectionOutbound, GatewayAddr: "10.77.0.2:2443", Enabled: true, RendrCapable: true, XrayProfileID: "carrier"}}
	cfg.XrayProfiles["carrier"] = XrayProfile{ID: "carrier", Kind: "vless", VLESS: &VLESSProfile{UUID: "66ad4540-b58c-4ad2-9926-ea63445a9b57", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}
	cfg.RouteIntents = map[string]RouteIntent{"primary": {Version: RouteIntentVersion, ID: "primary", Name: "Explicit B", Enabled: true, TerminalNodeID: remote.NodeID.String(), Locator: "10.77.0.3:3443", SourceIP: "10.77.0.1", Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector}}
	cfg.NodeInbound = []InboundConfig{nativeSOCKS("user-main", "127.0.0.1:18189")}
	cfg.NodeInbound[0].RouteIntentID = "primary"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}
func routeConfigBytes(t *testing.T, cfg Config) []byte {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRouteIntentSchemaAndDirectPeerBoundary(t *testing.T) {
	for _, variant := range []string{"version", "id", "id-key", "name-empty", "name-spaces", "name-control", "name-long", "unknown-local", "legacy-local", "own-terminal", "legacy-terminal", "missing-peer", "child-only", "duplicate-peer", "inbound-direction", "hostname", "zero-port", "unspecified", "multicast", "ipv6-zone", "mapped", "noncanonical", "source-hostname", "source-af", "source-zone", "source-unspecified", "networks-empty", "networks-order", "networks-duplicate", "network-unknown", "strategy"} {
		t.Run(variant, func(t *testing.T) {
			cfg := routeTestConfig(t)
			intent := cfg.RouteIntents["primary"]
			switch variant {
			case "version":
				intent.Version = 2
			case "id":
				intent.ID = strings.Repeat("a", 65)
			case "id-key":
				intent.ID = "other"
			case "name-empty":
				intent.Name = ""
			case "name-spaces":
				intent.Name = " B "
			case "name-control":
				intent.Name = "B\nC"
			case "name-long":
				intent.Name = strings.Repeat("名", 129)
			case "unknown-local":
				cfg.Node = NodeConfig{}
			case "legacy-local":
				cfg.Node = NodeConfig{NodeID: "node-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
			case "own-terminal":
				intent.TerminalNodeID = cfg.Node.NodeID
			case "legacy-terminal":
				intent.TerminalNodeID = "node-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			case "missing-peer":
				cfg.Peers = nil
			case "child-only":
				p := cfg.Peers[0]
				cfg.Peers[0].NodeID = routeTestIdentity(t, 103).NodeID.String()
				cfg.Peers[0].Name = "parent"
				cfg.Peers[0].Children = []PeerConfig{p}
			case "duplicate-peer":
				p := cfg.Peers[0]
				p.Name = "alias"
				cfg.Peers = append(cfg.Peers, p)
			case "inbound-direction":
				cfg.Peers[0].Direction = route.DirectionInbound
			case "hostname":
				intent.Locator = "example.invalid:443"
			case "zero-port":
				intent.Locator = "10.77.0.3:0"
			case "unspecified":
				intent.Locator = "0.0.0.0:2443"
			case "multicast":
				intent.Locator = "224.0.0.1:2443"
			case "ipv6-zone":
				intent.Locator = "[fe80::1%eth0]:2443"
			case "mapped":
				intent.Locator = "[::ffff:10.77.0.3]:2443"
			case "noncanonical":
				intent.Locator = "[fd00:0:0:0:0:0:0:2]:2443"
			case "source-hostname":
				intent.SourceIP = "source.invalid"
			case "source-af":
				intent.SourceIP = "fd00::1"
			case "source-zone":
				intent.SourceIP = "fe80::1%eth0"
			case "source-unspecified":
				intent.SourceIP = "0.0.0.0"
			case "networks-empty":
				intent.Networks = nil
			case "networks-order":
				intent.Networks = []string{"udp", "tcp"}
			case "networks-duplicate":
				intent.Networks = []string{"tcp", "tcp"}
			case "network-unknown":
				intent.Networks = []string{"icmp"}
			case "strategy":
				intent.Strategy = route.StrategyBond
			}
			cfg.RouteIntents["primary"] = intent
			if Validate(cfg) == nil {
				t.Fatal("invalid route config accepted", variant)
			}
			if _, _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
				t.Fatal("invalid route resolved", variant)
			}
		})
	}
}

func TestRouteIntentIPv6AndInactiveReferences(t *testing.T) {
	cfg := routeTestConfig(t)
	intent := cfg.RouteIntents["primary"]
	intent.Locator = "[fd00::2]:2443"
	intent.SourceIP = "fd00::1"
	intent.Networks = []string{"udp"}
	cfg.RouteIntents["primary"] = intent
	if err := Validate(cfg); err != nil {
		t.Fatal("literal source validity incorrectly required host interface ownership", err)
	}
	intent.Enabled = false
	cfg.RouteIntents["primary"] = intent
	cfg.NodeInbound[0].Enabled = false
	cfg.Peers[0].Enabled = false
	if err := Validate(cfg); err != nil {
		t.Fatal("inactive structurally valid reference rejected", err)
	}
	if _, _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
		t.Fatal("inactive route resolved")
	}
	intent.Enabled = true
	cfg.RouteIntents["primary"] = intent
	cfg.NodeInbound = nil
	if err := Validate(cfg); err != nil {
		t.Fatal("unbound enabled route with disabled peer rejected", err)
	}
	if _, _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
		t.Fatal("disabled peer resolved")
	}
	delete(cfg.RouteIntents, "primary")
	cfg.NodeInbound = []InboundConfig{nativeSOCKS("disabled", "127.0.0.1:18189")}
	cfg.NodeInbound[0].Enabled = false
	cfg.NodeInbound[0].RouteIntentID = "primary"
	if Validate(cfg) == nil {
		t.Fatal("inactive inbound accepted dangling route reference")
	}
}

func TestRouteIntentStrictDecodePreservesExplicitNetworksAndRejectsNewConstraints(t *testing.T) {
	cfg := routeTestConfig(t)
	raw := routeConfigBytes(t, cfg)
	read, err := DecodeDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, routeConfigBytes(t, read)) {
		t.Fatal("route decode rewrote intent")
	}
	for _, field := range []string{"runtime_instance_id", "target_inbound_id", "paths", "transit"} {
		t.Run(field, func(t *testing.T) {
			var doc map[string]any
			_ = json.Unmarshal(raw, &doc)
			doc["route_intents"].(map[string]any)["primary"].(map[string]any)[field] = "unsupported"
			changed, _ := json.Marshal(doc)
			if _, err := DecodeDocument(changed); err == nil {
				t.Fatal("unknown constraint silently ignored")
			}
		})
	}
	intentRaw, _ := json.Marshal(cfg.RouteIntents["primary"])
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	fields["route_intents"] = json.RawMessage(`{"primary":` + string(intentRaw) + `,"primary":` + string(intentRaw) + `}`)
	duplicate, _ := json.Marshal(fields)
	if _, err := DecodeDocument(duplicate); err == nil {
		t.Fatal("duplicate route key accepted")
	}
	cfg.SchemaVersion = 1
	if _, err := decodeConfigV1(routeConfigBytes(t, cfg)); err == nil {
		t.Fatal("historical v1 wire accepted new route fields")
	}
}

func TestRouteIntentInboundSelectionIsExclusiveAndPublic(t *testing.T) {
	for _, variant := range []string{"both", "node", "missing", "disabled-route", "disabled-peer"} {
		t.Run(variant, func(t *testing.T) {
			cfg := routeTestConfig(t)
			switch variant {
			case "both":
				cfg.NodeInbound[0].ExitPeer = "peer-b"
			case "node":
				cfg.NodeInbound[0].Purpose = "node"
			case "missing":
				cfg.NodeInbound[0].RouteIntentID = "missing"
			case "disabled-route":
				intent := cfg.RouteIntents["primary"]
				intent.Enabled = false
				cfg.RouteIntents["primary"] = intent
			case "disabled-peer":
				cfg.Peers[0].Enabled = false
			}
			if Validate(cfg) == nil {
				t.Fatal("inbound route bypass", variant)
			}
		})
	}
	cfg := routeTestConfig(t)
	public := PublicInboundView(cfg.NodeInbound[0])
	if public.RouteIntentID != "primary" || public.ExitPeer != "" {
		t.Fatal("route reference missing in public view")
	}
	id := "other"
	patched, err := PatchInbound(cfg.NodeInbound[0], InboundPatch{RouteIntentID: &id})
	if err != nil || patched.RouteIntentID != id || cfg.NodeInbound[0].RouteIntentID != "primary" {
		t.Fatal("patch alias or missing field", err)
	}
	empty := ""
	unbound, err := PatchInbound(cfg.NodeInbound[0], InboundPatch{RouteIntentID: &empty})
	if err != nil || unbound.Enabled || unbound.DisabledCause != RouteIntentUnboundInboundCause {
		t.Fatal("patch unbind silently switched to direct", err)
	}
	cfg.NodeInbound = []InboundConfig{{Kind: "socks", Purpose: "user", Listen: "127.0.0.1:18189", Enabled: true, XrayProfileID: "user", RouteIntentID: "primary"}}
	cfg.XrayProfiles["user"] = XrayProfile{ID: "user", Kind: "socks", SOCKS: &SOCKSProfile{Username: "u", Password: "p"}}
	if err := Validate(cfg); err != nil {
		t.Fatal("legacy user route still demanded exit_peer", err)
	}
}

func TestRouteIntentMutationLifecycleAndDetachedValues(t *testing.T) {
	cfg := routeTestConfig(t)
	cfg.NodeInbound = append(cfg.NodeInbound, nativeSOCKS("manual", "127.0.0.1:18190"))
	cfg.NodeInbound[1].RouteIntentID = "primary"
	cfg.NodeInbound[1].Enabled = false
	cfg.NodeInbound[1].DisabledCause = "maintenance"
	before := routeConfigBytes(t, cfg)
	disabled, err := SetRouteIntentEnabled(cfg, "primary", false)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.NodeInbound[0].Enabled || disabled.NodeInbound[0].DisabledCause != RouteIntentDisabledInboundCause || disabled.NodeInbound[1].DisabledCause != "maintenance" {
		t.Fatal("route disable lost inbound provenance")
	}
	enabled, err := SetRouteIntentEnabled(disabled, "primary", true)
	if err != nil || !enabled.NodeInbound[0].Enabled || enabled.NodeInbound[1].Enabled {
		t.Fatal("route enable revived unrelated disabled inbound", err)
	}
	if _, err := RemoveRouteIntent(disabled, "primary"); err == nil {
		t.Fatal("removed route referenced by disabled inbound")
	}
	unbound, err := BindRouteIntent(cfg, "user-main", "")
	if err != nil || unbound.NodeInbound[0].Enabled || unbound.NodeInbound[0].RouteIntentID != "" || unbound.NodeInbound[0].DisabledCause != RouteIntentUnboundInboundCause {
		t.Fatal("unbind silently switched traffic to direct", err)
	}
	unbound, err = BindRouteIntent(unbound, "manual", "")
	if err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveRouteIntent(unbound, "primary")
	if err != nil || len(removed.RouteIntents) != 0 {
		t.Fatal("unreferenced route could not be removed", err)
	}
	intent := cfg.RouteIntents["primary"]
	intent.Name = "Updated"
	updated, err := PutRouteIntent(cfg, intent)
	if err != nil {
		t.Fatal(err)
	}
	intent.Networks[0] = "changed-caller"
	r := updated.RouteIntents["primary"]
	if r.Networks[0] != "tcp" {
		t.Fatal("upsert retained caller network slice")
	}
	intent.Networks[0] = "tcp"
	r.Networks[0] = "changed-result"
	updated.RouteIntents["primary"] = r
	updated.NodeInbound[0].Native.Settings[0] = '!'
	if !bytes.Equal(before, routeConfigBytes(t, cfg)) {
		t.Fatal("pure route mutation changed source")
	}
	resolved, peer, err := ResolveRouteIntent(cfg, "primary")
	if err != nil {
		t.Fatal(err)
	}
	resolved.Networks[0] = "different"
	peer.Name = "different"
	if !bytes.Equal(before, routeConfigBytes(t, cfg)) {
		t.Fatal("resolver exposed source aliases")
	}
	if enabled.Revision != cfg.Revision || unbound.Revision != cfg.Revision {
		t.Fatal("pure route helper changed CAS revision")
	}
}

func TestRouteIntentExplicitBindingAndEnableFailureStayAtomic(t *testing.T) {
	cfg := routeTestConfig(t)
	cfg.NodeInbound[0].RouteIntentID = ""
	cfg.NodeInbound[0].ExitPeer = "peer-b"
	bound, err := BindRouteIntent(cfg, "user-main", "primary")
	if err != nil || bound.NodeInbound[0].ExitPeer != "" || bound.NodeInbound[0].RouteIntentID != "primary" || cfg.NodeInbound[0].ExitPeer != "peer-b" {
		t.Fatal("explicit binding failed to replace old selection atomically", err)
	}
	disabled, err := SetRouteIntentEnabled(bound, "primary", false)
	if err != nil {
		t.Fatal(err)
	}
	disabled.Peers[0].Enabled = false
	before := routeConfigBytes(t, disabled)
	if _, err := SetRouteIntentEnabled(disabled, "primary", true); err == nil {
		t.Fatal("route enabled without usable peer")
	}
	if !bytes.Equal(before, routeConfigBytes(t, disabled)) {
		t.Fatal("failed enable changed configuration")
	}
	intent := bound.RouteIntents["primary"]
	intent.Enabled = false
	changed, err := PutRouteIntent(bound, intent)
	if err != nil || changed.NodeInbound[0].Enabled {
		t.Fatal("upsert bypassed disable lifecycle", err)
	}
	intent = bound.RouteIntents["primary"]
	intent.Locator = "203.0.113.2:443"
	bound.RouteIntents["primary"] = intent
	if _, _, err := ResolveRouteIntent(bound, "primary"); err == nil {
		t.Fatal("route override bypassed plaintext address policy")
	}
}

func TestRouteIntentInboundIsDisabledByCredentialRecoveryQuarantine(t *testing.T) {
	cfg := routeTestConfig(t)
	other := cfg.Peers[0]
	other.Name = "peer-c"
	other.NodeID = routeTestIdentity(t, 106).NodeID.String()
	cfg.Peers = append(cfg.Peers, other)
	changed, err := quarantinePeerCredentialCollisions(&cfg)
	if err != nil || !changed {
		t.Fatal("credential quarantine did not process shared carrier", err)
	}
	if cfg.NodeInbound[0].Enabled || cfg.NodeInbound[0].DisabledCause != PeerCredentialQuarantineInboundCause || cfg.Peers[0].Enabled || cfg.Peers[1].Enabled {
		t.Fatal("route-bound ingress escaped credential quarantine")
	}
	if _, _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
		t.Fatal("quarantined route remained executable")
	}
}

func TestRouteIntentRetargetActiveRouteRequiresAvailableNewPeer(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "suspended", true: "active"}[active], func(t *testing.T) {
			cfg := routeTestConfig(t)
			cfg.NodeInbound[0].Enabled = active
			if !active {
				cfg.NodeInbound[0].DisabledCause = "maintenance"
			}
			other := cfg.Peers[0]
			other.Name = "peer-c"
			other.NodeID = routeTestIdentity(t, 107).NodeID.String()
			other.Enabled = false
			cfg.Peers = append(cfg.Peers, other)
			before := routeConfigBytes(t, cfg)
			intent := cfg.RouteIntents["primary"]
			intent.TerminalNodeID = other.NodeID
			updated, err := PutRouteIntent(cfg, intent)
			if active && err == nil {
				t.Fatal("active bound route retargeted to disabled peer")
			}
			if !active && (err != nil || updated.NodeInbound[0].Enabled || updated.NodeInbound[0].DisabledCause != "maintenance") {
				t.Fatal("inactive route staging rejected or restored manual inbound", err)
			}
			if !bytes.Equal(before, routeConfigBytes(t, cfg)) {
				t.Fatal("failed route retarget changed source")
			}
			cfg.NodeInbound = nil
			if _, err := PutRouteIntent(cfg, intent); err != nil {
				t.Fatal("unbound route cannot retain unavailable explicit peer", err)
			}
		})
	}
}
