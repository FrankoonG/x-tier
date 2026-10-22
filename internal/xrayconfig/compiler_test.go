package xrayconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

const testUUID = "66ad4540-b58c-4ad2-9926-ea63445a9b57"

const testUserSOCKSTag = "xtier-inbound/user/user-socks"

// Before realm keys exist a node listener has no account: it opens no
// socket and is reported as waiting for a realm, while user listeners work.
func TestCompileNodeInboundWaitsForRealm(t *testing.T) {
	cfg := testConfig()
	cfg.Inbounds = append(cfg.Inbounds, configstore.InboundConfig{ID: "node-trojan", Protocol: "trojan", Purpose: "node", Listen: "10.20.0.3:2444", Enabled: true})
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Inbounds) != 1 || compiled.Inbounds[0].Tag != testUserSOCKSTag {
		t.Fatalf("inbounds = %d, want only the user listener", len(compiled.Inbounds))
	}
	if compiled.Routes[testUserSOCKSTag].Kind != RouteNativeDirect {
		t.Fatalf("user route = %+v", compiled.Routes[testUserSOCKSTag])
	}
	for _, tag := range []string{NodeVLESSTag, "xtier-inbound/node/node-trojan"} {
		if compiled.Routes[tag].Kind != RouteNode || !compiled.WaitingForRealm[tag] || compiled.RequiredListeners[tag] {
			t.Fatalf("node listener %s route=%+v waiting=%v required=%v", tag, compiled.Routes[tag], compiled.WaitingForRealm[tag], compiled.RequiredListeners[tag])
		}
	}
	if len(compiled.CarrierPeers) != 0 || len(compiled.NodePrincipals) != 0 {
		t.Fatalf("node accounts compiled without a realm: %d", len(compiled.NodePrincipals))
	}
	if info, err := compiled.Outbound.Info(); err != nil || info.EncodedBytes == 0 {
		t.Fatalf("generation info = %+v, %v", info, err)
	}
}
func TestCompileRetainsDisabledKnownInboundAsDeclaredListener(t *testing.T) {
	cfg := testConfig()
	listen := cfg.Inbounds[0].Listen
	cfg.Inbounds[0].Enabled = false
	cfg.Inbounds[0].DisabledCause = "maintenance"

	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Inbounds) != 0 {
		t.Fatalf("active inbounds=%d, want none", len(compiled.Inbounds))
	}
	if _, exists := compiled.Routes[testUserSOCKSTag]; exists {
		t.Fatalf("disabled user inbound retained an active route: %+v", compiled.Routes[testUserSOCKSTag])
	}
	if compiled.Listeners[testUserSOCKSTag] != listen {
		t.Fatalf("declared listener=%q, want %q", compiled.Listeners[testUserSOCKSTag], listen)
	}
	if compiled.RequiredListeners[testUserSOCKSTag] {
		t.Fatal("disabled user inbound remained required")
	}
}
func TestCompileRejectsConflictingEnabledInboundListeners(t *testing.T) {
	cfg := testConfig()
	cfg.Inbounds[1].Listen = cfg.Inbounds[0].Listen
	if _, err := Compile(cfg); err == nil || !strings.Contains(err.Error(), "config.inbound_listen_conflict") {
		t.Fatalf("Compile error = %v, want listener conflict", err)
	}
}

func testConfig() configstore.Config {
	cfg := configstore.DefaultConfig()
	cfg.Inbounds = []configstore.InboundConfig{
		{ID: "user-socks", Protocol: "socks", Purpose: "user", Listen: "10.20.0.3:1080", Enabled: true,
			Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"terminal","pass":"not-a-fixture-secret"}],"udp":false}`)}},
		{Kind: "node-vless", Purpose: "node", Listen: "10.20.0.3:2443", Enabled: true},
	}
	return cfg
}
