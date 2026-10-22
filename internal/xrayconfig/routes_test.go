package xrayconfig

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/xtls/xray-core/proxy/blackhole"
)

func directRouteConfig(t *testing.T) configstore.Config {
	t.Helper()
	cfg := testConfig()
	localSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{11}, 32))
	local, _ := identity.FromSeed(localSeed)
	peerSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{12}, 32))
	peer, _ := identity.FromSeed(peerSeed)
	viaSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{13}, 32))
	via, _ := identity.FromSeed(viaSeed)
	terminal := peer.NodeID().String()
	cfg.Node.NodeID, cfg.Node.PublicKey = local.NodeID().String(), local.Public().PublicKey
	cfg.Revision = 7
	cfg.RouteIntents = map[string]configstore.RouteIntent{
		"lane-one": {ID: "lane-one", Name: "First lane", Enabled: true, TerminalNodeID: terminal, Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector,
			Paths: []configstore.RoutePath{{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}}}},
		"lane-two": {ID: "lane-two", Name: "Second lane", Enabled: true, TerminalNodeID: terminal, Networks: []string{"tcp"}, Strategy: route.StrategyRace,
			Paths: []configstore.RoutePath{
				{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}},
				{ID: "via", Hops: []configstore.RouteHop{{NodeID: via.NodeID().String()}, {NodeID: terminal}}},
			}},
	}
	cfg.Inbounds[0].RouteIntentID = "lane-one"
	cfg.Inbounds = append(cfg.Inbounds, configstore.InboundConfig{ID: "native-route", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:22445", Enabled: true, RouteIntentID: "lane-two", Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"synthetic-route-password"}],"udp":true}`)}})
	return cfg
}

// No hop is reachable before realm directories exist, so a route never
// falls back to this node's own egress: its outbound refuses every session.
func TestCompileRouteIntentWaitsForRealmAndRefusesTraffic(t *testing.T) {
	cfg := directRouteConfig(t)
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.RouteIntents) != 2 {
		t.Fatalf("route bindings = %+v", compiled.RouteIntents)
	}
	for id, binding := range compiled.RouteIntents {
		if binding.State != RouteStateWaitingForRealm || binding.OutboundTag != directRouteTag(id) || binding.SecurityDigest == "" || binding.DescriptorDigest == "" || len(binding.Lanes) != 0 {
			t.Fatalf("route %s binding = %+v", id, binding)
		}
	}
	for _, tag := range []string{testUserSOCKSTag, "xtier-inbound/user/native-route"} {
		route := compiled.Routes[tag]
		if route.PeerTag != compiled.RouteIntents[route.RouteIntentID].OutboundTag || route.PeerTag == "" {
			t.Fatalf("inbound %s route = %+v", tag, route)
		}
	}
	for id := range compiled.RouteIntents {
		outbounds, _, err := compileRouteIntent(cfg, id, nil)
		if err != nil || len(outbounds) != 1 {
			t.Fatalf("route %s outbounds=%d err=%v", id, len(outbounds), err)
		}
		message, err := outbounds[0].ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if _, refuses := message.(*blackhole.Config); !refuses {
			t.Fatalf("route outbound %s is %T, want a refusing outbound", outbounds[0].Tag, message)
		}
	}
}

func TestCompileRouteIntentOnlyBuildsActiveReferences(t *testing.T) {
	cfg := directRouteConfig(t)
	cfg.Inbounds[2].Enabled = false
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.RouteIntents) != 1 || compiled.RouteIntents["lane-one"].ID != "lane-one" {
		t.Fatal("disabled/unreferenced lane became active")
	}
	intent := cfg.RouteIntents["lane-one"]
	intent.Enabled = false
	cfg.RouteIntents["lane-one"] = intent
	cfg.Inbounds[0].Enabled = false
	compiled, err = Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.RouteIntents) != 0 {
		t.Fatalf("disabled route compiled: %+v", compiled.RouteIntents)
	}
}

func TestCompileRouteDescriptorBindsConfiguration(t *testing.T) {
	cfg := directRouteConfig(t)
	first, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first.RouteIntents["lane-two"].SecurityDigest != again.RouteIntents["lane-two"].SecurityDigest {
		t.Fatal("unchanged route changed its security digest")
	}
	intent := cfg.RouteIntents["lane-two"]
	intent.Paths = intent.Paths[:1]
	cfg.RouteIntents["lane-two"] = intent
	changed, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if changed.RouteIntents["lane-two"].SecurityDigest == first.RouteIntents["lane-two"].SecurityDigest ||
		changed.RouteIntents["lane-two"].DescriptorDigest == first.RouteIntents["lane-two"].DescriptorDigest {
		t.Fatal("a changed path kept the route identity")
	}
	encoded, err := json.Marshal(first.RouteIntents["lane-one"])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(first.RouteIntents["lane-one"].SecurityDigest)) {
		t.Fatal("internal security digest was serialized")
	}
}
