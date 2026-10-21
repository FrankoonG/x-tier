package xraynative

import (
	"encoding/json"
	"strings"
	"testing"
)

// Authentication-failure fallback dials outside the X-Tier outbound bridge.
// No decoy-service registry exists yet, so even a loopback TCP destination
// cannot be inferred to be an approved decoy rather than a control service.
func TestNativeAuthenticationFallbackRequiresManagedDecoy(t *testing.T) {
	for _, protocol := range []string{"vless", "trojan"} {
		for _, destination := range []any{"127.0.0.1:19090", "169.254.169.254:80", "private-service.test:443", 443} {
			t.Run(protocol+"/"+strings.ReplaceAll(string(mustFallbackJSON(t, destination)), "/", "_"), func(t *testing.T) {
				config := protocolFixture(t, protocol)
				var settings map[string]any
				if err := json.Unmarshal(config.Settings, &settings); err != nil {
					t.Fatal(err)
				}
				settings["fallbacks"] = []any{map[string]any{"dest": destination}}
				config.Settings = mustFallbackJSON(t, settings)
				if err := Validate(protocol, config.Listen, config.Settings, config.StreamSettings, config.Sniffing); err == nil {
					t.Error("dry run accepted an unmanaged authentication-failure destination")
				}
				if _, err := Build(config); err == nil {
					t.Error("build accepted an unmanaged authentication-failure destination")
				} else if strings.Contains(err.Error(), "private-service") || strings.Contains(err.Error(), "169.254") {
					t.Error("validation error disclosed a submitted fallback destination")
				}
			})
		}
		t.Run(protocol+"/disabled", func(t *testing.T) {
			config := protocolFixture(t, protocol)
			var settings map[string]any
			_ = json.Unmarshal(config.Settings, &settings)
			settings["fallbacks"] = []any{}
			config.Settings = mustFallbackJSON(t, settings)
			if _, err := Build(config); err != nil {
				t.Fatal("explicitly disabled fallback rejected:", err)
			}
		})
	}
}

func mustFallbackJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
