package xraycarrierprofile

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/tls"
)

func dialerTestOutbound(t *testing.T, tag string, extra map[string]any) *core.OutboundHandlerConfig {
	t.Helper()
	stream := map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"pinnedPeerCertSha256": strings.Repeat("ab", 32), "minVersion": "1.3"}}
	detour := map[string]any{"tag": tag, "protocol": "vless", "settings": map[string]any{"address": "10.0.0.5", "port": 443,
		"id": "00000000-0000-8000-8000-000000000000", "encryption": "none"}, "streamSettings": stream}
	for key, value := range extra {
		detour[key] = value
	}
	raw, err := json.Marshal(detour)
	if err != nil {
		t.Fatal(err)
	}
	var config conf.OutboundDetourConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func TestWithDialerProxyNestsTheTransportOnly(t *testing.T) {
	outer := dialerTestOutbound(t, "outer", nil)
	inner := dialerTestOutbound(t, "inner", nil)
	nested, err := WithDialerProxy(inner, "outer")
	if err != nil {
		t.Fatal(err)
	}
	if DialerProxy(nested) != "outer" || DialerProxy(inner) != "" || DialerProxy(outer) != "" {
		t.Fatalf("dialer proxies: nested %q, original %q", DialerProxy(nested), DialerProxy(inner))
	}
	message, err := nested.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sender := message.(*proxyman.SenderConfig)
	if sender.ProxySettings != nil || sender.StreamSettings.SecurityType == "" {
		t.Fatal("the nested outbound lost its own security or gained proxySettings")
	}
	if again, err := WithDialerProxy(nested, "outer"); err != nil || DialerProxy(again) != "outer" {
		t.Fatalf("setting the same proxy again: %v", err)
	}
	if _, err := xrayrt.NewGenerationConfig([]*core.OutboundHandlerConfig{outer, nested}); err != nil {
		t.Fatalf("a chain does not form a generation: %v", err)
	}
	if _, err := xrayrt.NewGenerationConfig([]*core.OutboundHandlerConfig{nested}); err == nil {
		t.Fatal("a nested outbound without its proxy formed a generation")
	}
}

func TestWithDialerProxyRefusesWhatItCannotNest(t *testing.T) {
	inner := dialerTestOutbound(t, "inner", nil)
	nested, _ := WithDialerProxy(inner, "outer")
	withProxySettings := dialerTestOutbound(t, "inner", map[string]any{"proxySettings": map[string]any{"tag": "outer"}})
	for name, call := range map[string]func() (*core.OutboundHandlerConfig, error){
		"nil":         func() (*core.OutboundHandlerConfig, error) { return WithDialerProxy(nil, "outer") },
		"empty proxy": func() (*core.OutboundHandlerConfig, error) { return WithDialerProxy(inner, " ") },
		"itself":      func() (*core.OutboundHandlerConfig, error) { return WithDialerProxy(inner, "inner") },
		"no sender": func() (*core.OutboundHandlerConfig, error) {
			return WithDialerProxy(&core.OutboundHandlerConfig{Tag: "x"}, "outer")
		},
		"proxy settings": func() (*core.OutboundHandlerConfig, error) { return WithDialerProxy(withProxySettings, "outer") },
		"other proxy":    func() (*core.OutboundHandlerConfig, error) { return WithDialerProxy(nested, "elsewhere") },
	} {
		if _, err := call(); !errors.Is(err, ErrDialerProxy) {
			t.Fatalf("%s: %v, want ErrDialerProxy", name, err)
		}
	}
}
