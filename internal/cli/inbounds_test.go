package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestCLIInboundIDLifecyclePreservesWriteOnlyBlocks(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	nativeFile := filepath.Join(t.TempDir(), "native.json")
	if _, err := controlapi.CreateToken(nativeFile); err != nil {
		t.Fatal(err)
	}
	secret := "cli-private-native-password"
	payload := []byte(`{"settings":{"auth":"password","accounts":[{"user":"operator","pass":"` + secret + `"}],"udp":false}}`)
	if err := os.WriteFile(nativeFile, payload, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(revision string, args ...string) string {
		t.Helper()
		base := []string{"--offline", "--config", path, "--json", "--revision", revision, "local", "inbound"}
		code, output := runDaemonCLI(t, append(base, args...)...)
		if code != 0 {
			t.Fatalf("inbound command failed: %s", output)
		}
		if strings.Contains(output, secret) {
			t.Fatal("CLI mutation output leaked native credentials")
		}
		return output
	}
	run("0", "add", "one", "--protocol", "socks", "--purpose", "user", "--listen", "127.0.0.1:29101", "--native-file", nativeFile)
	run("1", "add", "two", "--protocol", "socks", "--purpose", "user", "--listen", "127.0.0.1:29102", "--native-file", nativeFile)
	run("2", "disable", "one", "--reason", "maintenance")
	output := run("3", "update", "one", "--name", "First renamed")
	var decoded any
	if json.Unmarshal([]byte(output), &decoded) != nil {
		t.Fatal("CLI response was not JSON")
	}
	compactOutput, _ := json.Marshal(decoded)
	if !strings.Contains(string(compactOutput), `"settings_configured":true`) {
		t.Fatal("safe native flags were redacted or omitted")
	}
	cfg, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	in, _, ok := configstore.FindInbound(cfg.NodeInbound, "one")
	if !ok || in.Enabled || in.DisabledCause != "maintenance" || !strings.Contains(string(in.Native.Settings), secret) {
		t.Fatal("CLI edit changed state or lost native credentials")
	}
	for _, command := range [][]string{{"local", "inbound", "list"}, {"local", "status"}} {
		code, output := runCLI(t, append([]string{"--offline", "--config", path, "--json"}, command...)...)
		if code != 0 || strings.Contains(output, secret) || strings.Contains(output, `"accounts"`) {
			t.Fatal("CLI read failed or exposed credentials")
		}
	}
	run("4", "remove", "one")
	cfg, err = configstore.Load(path)
	if err != nil || len(cfg.NodeInbound) != 1 || configstore.EffectiveInboundID(cfg.NodeInbound[0]) != "two" {
		t.Fatal("remove selected wrong same-protocol instance")
	}
	for _, action := range []string{"add", "update", "remove"} {
		if !CommandMutates([]string{"local", "inbound", action, "id"}) {
			t.Fatal("new inbound write bypassed CAS/idempotency classification")
		}
	}
}

func TestCLISanitizesNativeBlocksButPreservesPublicFlags(t *testing.T) {
	value := map[string]any{"native": map[string]any{"settings": map[string]any{"id": "sensitive-value"}}}
	safe, err := sanitizeOutput(value)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(safe)
	if strings.Contains(string(payload), "sensitive-value") {
		t.Fatal("opaque native settings leaked through generic CLI output")
	}
	view := configstore.PublicInboundView(configstore.InboundConfig{ID: "safe", Protocol: "socks", Purpose: "user", Native: &configstore.NativeInbound{Settings: json.RawMessage(`{}`)}})
	safe, err = sanitizeOutput(view)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ = json.Marshal(safe)
	if !strings.Contains(string(payload), `"settings_configured":true`) {
		t.Fatal("safe native flags not readable")
	}
	safe, err = sanitizeOutput(map[string]any{"xray_profiles": map[string]any{"native": map[string]any{"id": "native", "kind": "socks"}}})
	if err != nil {
		t.Fatal(err)
	}
	payload, _ = json.Marshal(safe)
	if strings.Contains(string(payload), "[REDACTED]") {
		t.Fatal("profile ID named native was mistaken for a private block")
	}
}

func TestCLIInboundProtocolCatalogIsReadOnly(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	code, output := runCLI(t, "--offline", "--config", path, "--json", "local", "inbound", "protocols")
	if code != 0 {
		t.Fatal(output)
	}
	var response struct {
		Protocols []json.RawMessage `json:"protocols"`
	}
	if json.Unmarshal([]byte(output), &response) != nil || len(response.Protocols) != 12 {
		t.Fatal("CLI protocol catalog incomplete")
	}
	if CommandMutates([]string{"local", "inbound", "protocols"}) {
		t.Fatal("protocol catalog classified as write")
	}
}
