package xrayconfig

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func directRouteConfig(t *testing.T) configstore.Config {
	t.Helper()
	cfg := testConfig()
	localSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{11}, 32))
	local, _ := identity.FromSeed(localSeed)
	peerSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{12}, 32))
	peer, _ := identity.FromSeed(peerSeed)
	cfg.Node.NodeID, cfg.Node.PublicKey = local.NodeID().String(), local.Public().PublicKey
	cfg.Peers[0].NodeID = peer.NodeID().String()
	cfg.Revision = 7
	cfg.RouteIntents = map[string]configstore.RouteIntent{
		"lane-one": {Version: 1, ID: "lane-one", Name: "First lane", Enabled: true, TerminalNodeID: peer.NodeID().String(), Locator: "127.0.0.1:22441", SourceIP: "127.0.0.1", Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector},
		"lane-two": {Version: 1, ID: "lane-two", Name: "Second lane", Enabled: true, TerminalNodeID: peer.NodeID().String(), Locator: "127.0.0.1:22442", Networks: []string{"tcp"}, Strategy: route.StrategySelector},
	}
	cfg.NodeInbound[0].ExitPeer = ""
	cfg.NodeInbound[0].RouteIntentID = "lane-one"
	cfg.NodeInbound = append(cfg.NodeInbound, configstore.InboundConfig{ID: "native-route", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:22445", Enabled: true, RouteIntentID: "lane-two", Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"synthetic-route-password"}],"udp":true}`)}})
	return cfg
}

func routeOutbound(t *testing.T, outbound *core.OutboundHandlerConfig) *vlessoutbound.Config {
	t.Helper()
	message, err := outbound.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := message.(*vlessoutbound.Config)
	if !ok {
		t.Fatal("route changed peer carrier protocol")
	}
	return config
}

func routeSender(t *testing.T, outbound *core.OutboundHandlerConfig) *proxyman.SenderConfig {
	t.Helper()
	if outbound.SenderSettings == nil {
		return nil
	}
	message, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := message.(*proxyman.SenderConfig)
	if !ok {
		t.Fatal("route sender type changed")
	}
	return config
}

func TestCompileRouteIntentDistinctLanesReachActualOutboundSettings(t *testing.T) {
	cfg := directRouteConfig(t)
	original, _ := json.Marshal(cfg)
	one, a, err := compileDirectRoute(cfg, "lane-one", nil)
	if err != nil {
		t.Fatal(err)
	}
	two, b, err := compileDirectRoute(cfg, "lane-two", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.OutboundTag == b.OutboundTag || a.DescriptorDigest == b.DescriptorDigest || a.TerminalNodeID != b.TerminalNodeID || a.OutboundTag == peerTag(a.TerminalNodeID) {
		t.Fatal("same terminal collapsed distinct route lanes")
	}
	for _, item := range []struct {
		outbound *core.OutboundHandlerConfig
		binding  DirectRouteBinding
		port     uint32
	}{{one, a, 22441}, {two, b, 22442}} {
		actual := routeOutbound(t, item.outbound)
		if actual.Vnext.Address.AsAddress().String() != "127.0.0.1" || actual.Vnext.Port != item.port || item.outbound.Tag != item.binding.OutboundTag || item.binding.Revision != cfg.Revision || item.binding.Assurance != "xray_bearer" {
			t.Fatal("descriptor did not control physical carrier destination")
		}
	}
	if sender := routeSender(t, one); sender == nil || sender.Via == nil || sender.Via.AsAddress().String() != "127.0.0.1" {
		t.Fatal("explicit source did not reach Xray send-through")
	}
	if sender := routeSender(t, two); sender != nil && sender.Via != nil {
		t.Fatal("source leaked between same-terminal route lanes")
	}
	after, _ := json.Marshal(cfg)
	if !bytes.Equal(original, after) {
		t.Fatal("route compilation rewrote legacy peer/profile input")
	}
	raw, _ := json.Marshal(a)
	for _, forbidden := range []string{"target_inbound_id", "terminal_proof", "actual_data_hops", "runtime_instance_id", testUUID, a.SecurityDigest} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("public route binding invented identity evidence or exposed credentials")
		}
	}
	cfg.RouteIntents["lane-one"].Networks[0] = "changed"
	if a.Networks[0] != "tcp" {
		t.Fatal("binding retained mutable requested network slice")
	}
}

func TestCompileRouteIntentConnectsLegacyAndNativeUserInbounds(t *testing.T) {
	cfg := directRouteConfig(t)
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		inbound configstore.InboundConfig
		kind    RouteKind
	}{{cfg.NodeInbound[0], RouteUser}, {cfg.NodeInbound[2], RouteNativePeer}} {
		tag := configstore.InboundRuntimeTag(expected.inbound)
		binding := compiled.RouteIntents[expected.inbound.RouteIntentID]
		route := compiled.Routes[tag]
		if route.Kind != expected.kind || route.RouteIntentID != binding.ID || route.PeerTag != binding.OutboundTag || route.PeerTag == "" {
			t.Fatal("inbound bypassed its explicit route", tag, route.Kind)
		}
	}
	if compiled.PeerTags[cfg.Peers[0].NodeID] == "" || compiled.PeerTags[cfg.Peers[0].NodeID] == compiled.RouteIntents["lane-one"].OutboundTag {
		t.Fatal("explicit route replaced legacy peer mapping")
	}
	// Reusing one lane from another inbound must not create another outbound.
	firstInfo, err := compiled.Outbound.Info()
	if err != nil {
		t.Fatal(err)
	}
	copy := cfg.NodeInbound[2]
	copy.ID, copy.Listen, copy.RouteIntentID = "second-consumer", "127.0.0.1:22446", "lane-one"
	cfg.NodeInbound = append(cfg.NodeInbound, copy)
	shared, err := Compile(cfg)
	if err != nil {
		t.Fatal("same route compiled twice", err)
	}
	sharedInfo, err := shared.Outbound.Info()
	if err != nil || sharedInfo.SHA256 != firstInfo.SHA256 || len(shared.RouteIntents) != 2 {
		t.Fatal("shared inbound reference duplicated outbound generation", err)
	}
}

func TestCompileRouteIntentRetainsTLSVerificationWhenBindingSource(t *testing.T) {
	cfg := directRouteConfig(t)
	profile := cfg.XrayProfiles["vless"]
	profile.VLESS.Security, profile.VLESS.AllowInsecurePlaintext, profile.VLESS.ServerName = "tls", false, "terminal.example"
	cfg.XrayProfiles["vless"] = profile
	outbound, _, err := compileDirectRoute(cfg, "lane-one", nil)
	if err != nil {
		t.Fatal(err)
	}
	sender := routeSender(t, outbound)
	if sender == nil || sender.Via == nil || sender.StreamSettings == nil || sender.StreamSettings.ProtocolName != "tcp" || len(sender.StreamSettings.SecuritySettings) != 1 {
		t.Fatal("source binding discarded TLS stream configuration")
	}
	message, err := sender.StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tls := message.(*xraytls.Config)
	if tls.AllowInsecure || tls.ServerName != "terminal.example" || tls.MinVersion != "1.2" {
		t.Fatal("literal locator silently changed TLS identity requirements")
	}
}

func TestCompileRouteIntentOnlyBuildsActiveReferences(t *testing.T) {
	cfg := directRouteConfig(t)
	cfg.NodeInbound[2].Enabled = false
	unused := cfg.RouteIntents["lane-two"]
	unused.SourceIP = "192.0.2.199" // Valid structural source, absent from this host.
	cfg.RouteIntents["lane-two"] = unused
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal("unreferenced lane was needlessly host-resolved", err)
	}
	if len(compiled.RouteIntents) != 1 || compiled.RouteIntents["lane-one"].ID != "lane-one" {
		t.Fatal("disabled/unreferenced lane became active")
	}
	cfg.NodeInbound[2].Enabled = true
	if _, err := Compile(cfg); err == nil {
		t.Fatal("active route ignored unassigned source")
	}
}

func TestCompileRouteIntentRejectsUnavailableOrUnsupportedConstraints(t *testing.T) {
	for _, mode := range []string{"nonlocal-source", "wrong-family", "domain-locator", "missing-route", "disabled-route", "inbound-only-peer", "ambiguous-exit", "race"} {
		t.Run(mode, func(t *testing.T) {
			cfg := directRouteConfig(t)
			intent := cfg.RouteIntents["lane-one"]
			switch mode {
			case "nonlocal-source":
				intent.SourceIP = "192.0.2.199"
				if localRouteSource(netip.MustParseAddr(intent.SourceIP)) {
					t.Fatal("negative source fixture unexpectedly exists on this host")
				}
			case "wrong-family":
				intent.SourceIP = "::1"
			case "domain-locator":
				intent.Locator = "terminal.example:443"
			case "missing-route":
				cfg.NodeInbound[0].RouteIntentID = "missing"
			case "disabled-route":
				intent.Enabled = false
			case "inbound-only-peer":
				cfg.Peers[0].Direction = route.DirectionInbound
			case "ambiguous-exit":
				cfg.NodeInbound[0].ExitPeer = "B"
			case "race":
				intent.Strategy = route.StrategyRace
			}
			cfg.RouteIntents["lane-one"] = intent
			if _, err := Compile(cfg); err == nil {
				t.Fatal("explicit unsupported constraint silently ignored")
			}
		})
	}
	for _, field := range []string{"target_inbound_id", "source_offer_id", "terminal_runtime_id"} {
		cfg := directRouteConfig(t)
		raw, _ := json.Marshal(cfg)
		var doc map[string]json.RawMessage
		_ = json.Unmarshal(raw, &doc)
		var intents map[string]map[string]any
		_ = json.Unmarshal(doc["route_intents"], &intents)
		intents["lane-one"][field] = "unverified-expectation"
		doc["route_intents"], _ = json.Marshal(intents)
		raw, _ = json.Marshal(doc)
		if _, err := configstore.DecodeDocument(raw); err == nil {
			t.Fatal("unsupported identity/offer field accepted", field)
		}
	}
}

func TestCompileRouteDescriptorBindsConfigurationAndCarrier(t *testing.T) {
	cfg := directRouteConfig(t)
	_, original, err := compileDirectRoute(cfg, "lane-one", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, again, err := compileDirectRoute(cfg, "lane-one", nil)
	if err != nil || !reflect.DeepEqual(original, again) {
		t.Fatal("unchanged route descriptor is unstable", err)
	}
	for _, field := range []string{"revision", "locator", "source", "networks", "credential"} {
		t.Run(field, func(t *testing.T) {
			copy := directRouteConfig(t)
			intent := copy.RouteIntents["lane-one"]
			switch field {
			case "revision":
				copy.Revision++
			case "locator":
				intent.Locator = "127.0.0.1:22449"
			case "source":
				intent.SourceIP = ""
			case "networks":
				intent.Networks = []string{"tcp"}
			case "credential":
				profile := copy.XrayProfiles["vless"]
				profile.VLESS.UUID = "66ad4540-b58c-4ad2-9926-ea63445a9b59"
				copy.XrayProfiles["vless"] = profile
			}
			copy.RouteIntents["lane-one"] = intent
			_, changed, err := compileDirectRoute(copy, "lane-one", nil)
			if err != nil || changed.DescriptorDigest == original.DescriptorDigest || !strings.HasPrefix(changed.OutboundTag, "route-") {
				t.Fatal("descriptor failed to bind changed route semantics", field, err)
			}
			if (changed.SecurityDigest != original.SecurityDigest) != (field == "credential") {
				t.Fatal("security lifetime digest confused configuration with authorization", field)
			}
		})
	}
}

func TestRouteSecurityDigestPinsTLSIdentityCAAndTerminal(t *testing.T) {
	cfg := directRouteConfig(t)
	certificate, err := statestore.GenerateTLSCertificate("route-ca", "Route test", []string{"terminal.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	source := testCertificateSource{"route-ca": certificate}
	profile := cfg.XrayProfiles["vless"]
	profile.VLESS.Security, profile.VLESS.AllowInsecurePlaintext, profile.VLESS.ServerName, profile.VLESS.CACertificateID = "tls", false, "terminal.example", "route-ca"
	cfg.XrayProfiles["vless"] = profile
	outbound, original, err := compileDirectRoute(cfg, "lane-one", source)
	if err != nil || len(original.SecurityDigest) != 64 {
		t.Fatal("TLS route did not produce security digest", err)
	}
	if changed, err := directRouteSecurityDigest(outbound, "other-terminal"); err != nil || changed == original.SecurityDigest {
		t.Fatal("security digest omitted configured terminal identity", err)
	}
	for _, field := range []string{"source", "locator", "revision", "server-name", "ca-content", "credential"} {
		t.Run(field, func(t *testing.T) {
			copy := directRouteConfig(t)
			copy.XrayProfiles["vless"] = configstore.XrayProfile{ID: "vless", Kind: "vless", VLESS: &configstore.VLESSProfile{UUID: testUUID, Transport: "tcp", Security: "tls", ServerName: "terminal.example", CACertificateID: "route-ca"}}
			trust := testCertificateSource{"route-ca": certificate}
			intent := copy.RouteIntents["lane-one"]
			switch field {
			case "source":
				intent.SourceIP = ""
			case "locator":
				intent.Locator = "127.0.0.1:22449"
			case "revision":
				copy.Revision++
			case "server-name":
				copy.XrayProfiles["vless"].VLESS.ServerName = "different.example"
			case "ca-content":
				other, err := statestore.GenerateTLSCertificate("route-ca", "Replacement", []string{"terminal.example"}, 30)
				if err != nil {
					t.Fatal(err)
				}
				trust["route-ca"] = other
			case "credential":
				copy.XrayProfiles["vless"].VLESS.UUID = "66ad4540-b58c-4ad2-9926-ea63445a9b59"
			}
			copy.RouteIntents["lane-one"] = intent
			_, changed, err := compileDirectRoute(copy, "lane-one", trust)
			if err != nil {
				t.Fatal(err)
			}
			securityChanged := field == "server-name" || field == "ca-content" || field == "credential"
			if (changed.SecurityDigest != original.SecurityDigest) != securityChanged {
				t.Fatal("TLS route security lifetime bound the wrong settings", field)
			}
		})
	}
}
