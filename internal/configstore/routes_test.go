package configstore

import (
	"bytes"
	"encoding/json"
	"errors"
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
	local, remote, via := routeTestIdentity(t, 101), routeTestIdentity(t, 102), routeTestIdentity(t, 103)
	cfg := DefaultConfig()
	cfg.Revision = 4
	cfg.Node = NodeConfig{NodeID: local.NodeID.String(), PublicKey: local.PublicKey, RendrCapable: true}
	cfg.RouteIntents = map[string]RouteIntent{"primary": {
		ID: "primary", Name: "Explicit B", Enabled: true, TerminalNodeID: remote.NodeID.String(),
		Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector,
		Paths: []RoutePath{
			{ID: "direct", Hops: []RouteHop{{NodeID: remote.NodeID.String()}}},
			{ID: "via-c", Hops: []RouteHop{{NodeID: via.NodeID.String()}, {NodeID: remote.NodeID.String()}}},
		},
	}}
	cfg.Inbounds = []InboundConfig{nativeSOCKS("user-main", "127.0.0.1:18189")}
	cfg.Inbounds[0].RouteIntentID = "primary"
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

func TestRouteIntentSchemaIsANodeSequence(t *testing.T) {
	for _, variant := range []string{
		"id", "id-key", "name-empty", "name-spaces", "name-control", "name-long", "unknown-local", "own-terminal",
		"invalid-terminal", "networks-empty", "networks-order", "networks-duplicate", "network-unknown", "strategy-peak",
		"strategy-unknown", "paths-empty", "path-id", "path-duplicate", "hop-invalid", "hop-repeat", "hop-local",
		"hop-terminal", "hops-over-limit", "paths-over-limit",
	} {
		t.Run(variant, func(t *testing.T) {
			cfg := routeTestConfig(t)
			intent := cfg.RouteIntents["primary"]
			intent.Paths = cloneRoutePaths(intent.Paths)
			switch variant {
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
			case "own-terminal":
				intent.TerminalNodeID = cfg.Node.NodeID
			case "invalid-terminal":
				intent.TerminalNodeID = "peer-b"
			case "networks-empty":
				intent.Networks = nil
			case "networks-order":
				intent.Networks = []string{"udp", "tcp"}
			case "networks-duplicate":
				intent.Networks = []string{"tcp", "tcp"}
			case "network-unknown":
				intent.Networks = []string{"icmp"}
			case "strategy-peak":
				intent.Strategy = "peak"
			case "strategy-unknown":
				intent.Strategy = "random"
			case "paths-empty":
				intent.Paths = nil
			case "path-id":
				intent.Paths[0].ID = "bad id"
			case "path-duplicate":
				intent.Paths[1].ID = intent.Paths[0].ID
			case "hop-invalid":
				intent.Paths[1].Hops[0].NodeID = "peer-c"
			case "hop-repeat":
				intent.Paths[1].Hops[0] = intent.Paths[1].Hops[1]
			case "hop-local":
				intent.Paths[1].Hops[0].NodeID = cfg.Node.NodeID
			case "hop-terminal":
				intent.Paths[1].Hops = intent.Paths[1].Hops[:1]
			case "hops-over-limit":
				cfg.System.MaxPathHops = 1
			case "paths-over-limit":
				for i := len(intent.Paths); i <= MaxRoutePaths; i++ {
					path := intent.Paths[0]
					path.ID = "extra" + strings.Repeat("x", i)
					intent.Paths = append(intent.Paths, path)
				}
			}
			cfg.RouteIntents["primary"] = intent
			if Validate(cfg) == nil {
				t.Fatal("invalid route config accepted", variant)
			}
			if _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
				t.Fatal("invalid route resolved", variant)
			}
		})
	}
}

// A path the planner would refuse for its length or a cycle is refused on
// save with the planner's own code, so the CLI and the panel read the same
// reason whether the configuration or the compile finds it (13 §7.3).
func TestRouteIntentRefusalsUseRouteCodes(t *testing.T) {
	for variant, want := range map[string]string{
		"hop-repeat":       route.CodePathCycle,
		"hop-local":        route.CodePathCycle,
		"hops-over-limit":  route.CodePathTooLong,
		"paths-over-limit": route.CodeTooManyPaths,
	} {
		t.Run(variant, func(t *testing.T) {
			cfg := routeTestConfig(t)
			intent := cfg.RouteIntents["primary"]
			intent.Paths = cloneRoutePaths(intent.Paths)
			switch variant {
			case "hop-repeat":
				intent.Paths[1].Hops[0] = intent.Paths[1].Hops[1]
			case "hop-local":
				intent.Paths[1].Hops[0].NodeID = cfg.Node.NodeID
			case "hops-over-limit":
				cfg.System.MaxPathHops = 1
			case "paths-over-limit":
				for i := len(intent.Paths); i <= MaxRoutePaths; i++ {
					path := intent.Paths[0]
					path.ID = "extra" + strings.Repeat("x", i)
					intent.Paths = append(intent.Paths, path)
				}
			}
			cfg.RouteIntents["primary"] = intent
			var coded interface{ PublicErrorCode() string }
			if err := Validate(cfg); !errors.As(err, &coded) || coded.PublicErrorCode() != want {
				t.Fatalf("err = %v, want %s", err, want)
			}
		})
	}
}

func TestRouteIntentStrictDecodeRejectsDerivedHopFields(t *testing.T) {
	cfg := routeTestConfig(t)
	raw := routeConfigBytes(t, cfg)
	read, err := DecodeDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, routeConfigBytes(t, read)) {
		t.Fatal("route decode rewrote intent")
	}
	for _, field := range []string{"version", "locator", "source_ip", "peak_targets", "runtime_instance_id", "transit"} {
		t.Run("intent-"+field, func(t *testing.T) {
			var doc map[string]any
			_ = json.Unmarshal(raw, &doc)
			doc["route_intents"].(map[string]any)["primary"].(map[string]any)[field] = "unsupported"
			changed, _ := json.Marshal(doc)
			if _, err := DecodeDocument(changed); err == nil {
				t.Fatal("removed route field silently accepted")
			}
		})
	}
	for _, field := range []string{"inbound_id", "locator", "source_ip"} {
		t.Run("hop-"+field, func(t *testing.T) {
			var doc map[string]any
			_ = json.Unmarshal(raw, &doc)
			path := doc["route_intents"].(map[string]any)["primary"].(map[string]any)["paths"].([]any)[0].(map[string]any)
			path["hops"].([]any)[0].(map[string]any)[field] = "unsupported"
			changed, _ := json.Marshal(doc)
			if _, err := DecodeDocument(changed); err == nil {
				t.Fatal("derived hop field silently accepted")
			}
		})
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	intentRaw, _ := json.Marshal(cfg.RouteIntents["primary"])
	fields["route_intents"] = json.RawMessage(`{"primary":` + string(intentRaw) + `,"primary":` + string(intentRaw) + `}`)
	duplicate, _ := json.Marshal(fields)
	if _, err := DecodeDocument(duplicate); err == nil {
		t.Fatal("duplicate route key accepted")
	}
}

func TestRouteIntentInactiveReferences(t *testing.T) {
	cfg := routeTestConfig(t)
	intent := cfg.RouteIntents["primary"]
	intent.Enabled = false
	cfg.RouteIntents["primary"] = intent
	cfg.Inbounds[0].Enabled = false
	if err := Validate(cfg); err != nil {
		t.Fatal("inactive structurally valid reference rejected", err)
	}
	if _, err := ResolveRouteIntent(cfg, "primary"); err == nil {
		t.Fatal("inactive route resolved")
	}
	cfg.Inbounds[0].Enabled = true
	if Validate(cfg) == nil {
		t.Fatal("enabled inbound bound to a disabled route accepted")
	}
	delete(cfg.RouteIntents, "primary")
	cfg.Inbounds[0].Enabled = false
	if Validate(cfg) == nil {
		t.Fatal("inactive inbound accepted dangling route reference")
	}
}

func TestRouteIntentInboundSelectionIsUserOnlyAndPublic(t *testing.T) {
	for _, variant := range []string{"node", "missing"} {
		t.Run(variant, func(t *testing.T) {
			cfg := routeTestConfig(t)
			switch variant {
			case "node":
				cfg.Inbounds = append(cfg.Inbounds, InboundConfig{Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:18190", RouteIntentID: "primary"})
			case "missing":
				cfg.Inbounds[0].RouteIntentID = "missing"
			}
			if Validate(cfg) == nil {
				t.Fatal("inbound route bypass", variant)
			}
		})
	}
	cfg := routeTestConfig(t)
	public := PublicInboundView(cfg.Inbounds[0])
	if public.RouteIntentID != "primary" {
		t.Fatal("route reference missing in public view")
	}
	id := "other"
	patched, err := PatchInbound(cfg.Inbounds[0], InboundPatch{RouteIntentID: &id})
	if err != nil || patched.RouteIntentID != id || cfg.Inbounds[0].RouteIntentID != "primary" {
		t.Fatal("patch alias or missing field", err)
	}
	empty := ""
	unbound, err := PatchInbound(cfg.Inbounds[0], InboundPatch{RouteIntentID: &empty})
	if err != nil || unbound.Enabled || unbound.DisabledCause != RouteIntentUnboundInboundCause {
		t.Fatal("patch unbind silently switched to direct", err)
	}
}

func TestRouteIntentMutationLifecycleAndDetachedValues(t *testing.T) {
	cfg := routeTestConfig(t)
	cfg.Inbounds = append(cfg.Inbounds, nativeSOCKS("manual", "127.0.0.1:18190"))
	cfg.Inbounds[1].RouteIntentID = "primary"
	cfg.Inbounds[1].Enabled = false
	cfg.Inbounds[1].DisabledCause = "maintenance"
	before := routeConfigBytes(t, cfg)
	disabled, err := SetRouteIntentEnabled(cfg, "primary", false)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Inbounds[0].Enabled || disabled.Inbounds[0].DisabledCause != RouteIntentDisabledInboundCause || disabled.Inbounds[1].DisabledCause != "maintenance" {
		t.Fatal("route disable lost inbound provenance")
	}
	enabled, err := SetRouteIntentEnabled(disabled, "primary", true)
	if err != nil || !enabled.Inbounds[0].Enabled || enabled.Inbounds[1].Enabled {
		t.Fatal("route enable revived unrelated disabled inbound", err)
	}
	if _, err := RemoveRouteIntent(disabled, "primary"); err == nil {
		t.Fatal("removed route referenced by disabled inbound")
	}
	unbound, err := BindRouteIntent(cfg, "user-main", "")
	if err != nil || unbound.Inbounds[0].Enabled || unbound.Inbounds[0].RouteIntentID != "" || unbound.Inbounds[0].DisabledCause != RouteIntentUnboundInboundCause {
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
	r.Paths[0].Hops[0].NodeID = "changed-result"
	updated.RouteIntents["primary"] = r
	if !bytes.Equal(before, routeConfigBytes(t, cfg)) {
		t.Fatal("pure route mutation changed source")
	}
	resolved, err := ResolveRouteIntent(cfg, "primary")
	if err != nil {
		t.Fatal(err)
	}
	resolved.Networks[0] = "different"
	resolved.Paths[1].Hops[0].NodeID = "different"
	if !bytes.Equal(before, routeConfigBytes(t, cfg)) {
		t.Fatal("resolver exposed source aliases")
	}
	if enabled.Revision != cfg.Revision || unbound.Revision != cfg.Revision {
		t.Fatal("pure route helper changed CAS revision")
	}
}

func TestRouteIntentEnableFailureStaysAtomic(t *testing.T) {
	cfg := routeTestConfig(t)
	disabled, err := SetRouteIntentEnabled(cfg, "primary", false)
	if err != nil {
		t.Fatal(err)
	}
	intent := disabled.RouteIntents["primary"]
	intent.TerminalNodeID = disabled.Node.NodeID
	disabled.RouteIntents["primary"] = intent
	before := routeConfigBytes(t, disabled)
	if _, err := SetRouteIntentEnabled(disabled, "primary", true); err == nil {
		t.Fatal("invalid route enabled")
	}
	if !bytes.Equal(before, routeConfigBytes(t, disabled)) {
		t.Fatal("failed enable changed configuration")
	}
	intent = cfg.RouteIntents["primary"]
	intent.Enabled = false
	changed, err := PutRouteIntent(cfg, intent)
	if err != nil || changed.Inbounds[0].Enabled {
		t.Fatal("upsert bypassed disable lifecycle", err)
	}
}
