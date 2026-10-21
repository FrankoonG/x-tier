package configstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func nativeSOCKS(id, listen string) InboundConfig {
	return InboundConfig{ID: id, Protocol: "socks", Purpose: "user", Listen: listen, Enabled: true, Native: &NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"private-native-password"}],"udp":false}`)}}
}

func TestInboundLegacyIdentityDoesNotRewriteDigest(t *testing.T) {
	cfg := DefaultConfig()
	cfg.NodeInbound = []InboundConfig{{Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:29090", Enabled: false}}
	before, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	read, err := DecodeDocument(before)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("reading legacy inbound changed persisted shape")
	}
	digest, err := ContentDigest(read)
	if err != nil {
		t.Fatal(err)
	}
	if digest != sha256.Sum256(before) {
		t.Fatal("legacy inbound content digest changed")
	}
	view := PublicInboundView(read.NodeInbound[0])
	if view.ID != "node-vless" || view.Protocol != "vless" || view.RuntimeTag != "xtier-node-vless" {
		t.Fatal("legacy derived view invalid")
	}
	if read.NodeInbound[0].ID != "" || read.NodeInbound[0].Protocol != "" {
		t.Fatal("public identity was materialized into private record")
	}
}

func TestMultipleInboundsUseIDsAndPreserveNativeSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.NodeInbound = []InboundConfig{nativeSOCKS("one", "127.0.0.1:18001"), nativeSOCKS("two", "127.0.0.1:18002")}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	first := cfg.NodeInbound[0]
	first.Enabled = false
	first.DisabledCause = "maintenance"
	name := "New display name"
	changed, err := PatchInbound(first, InboundPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	if changed.Enabled || changed.DisabledCause != "maintenance" || !bytes.Equal(changed.Native.Settings, first.Native.Settings) {
		t.Fatal("ordinary edit lost administrative state or secrets")
	}
	changed, err = PatchInbound(first, InboundPatch{Native: &NativeInbound{Sniffing: json.RawMessage(`{}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if string(changed.Native.Sniffing) != "{}" || len(first.Native.Sniffing) != 0 || !bytes.Equal(changed.Native.Settings, first.Native.Settings) {
		t.Fatal("partial native block replacement mutated existing snapshot")
	}
	public, _ := json.Marshal(PublicInboundViews(cfg.NodeInbound))
	if bytes.Contains(public, []byte("private-native-password")) || bytes.Contains(public, []byte(`"accounts"`)) {
		t.Fatal("public view leaked native settings")
	}
	if !bytes.Contains(public, []byte(`"settings_configured":true`)) {
		t.Fatal("public view omitted opaque block marker")
	}
	if InboundRuntimeTag(cfg.NodeInbound[0]) == InboundRuntimeTag(cfg.NodeInbound[1]) {
		t.Fatal("same protocol shared runtime tag")
	}
	cfg.NodeInbound[1].ID = "one"
	if err := Validate(cfg); err == nil {
		t.Fatal("duplicate inbound ID accepted")
	}
}

func TestInboundNativeValidationAndLegacyNamespace(t *testing.T) {
	for _, block := range []string{`null`, `[]`, `{"auth":"password","auth":"noauth"}`, `{"settings":null} {}`} {
		if ValidateNativeInboundBlock(json.RawMessage(block)) == nil {
			t.Fatal("invalid native block accepted")
		}
	}
	cfg := DefaultConfig()
	cfg.NodeInbound = []InboundConfig{{Kind: "node-vless", Purpose: "node", Enabled: false}, nativeSOCKS("node-vless", "127.0.0.1:18001")}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "inbound_duplicate") {
		t.Fatal("explicit ID shadowed legacy identity")
	}
	cfg.NodeInbound = []InboundConfig{nativeSOCKS("one", "127.0.0.1:18001")}
	cfg.NodeInbound[0].Purpose = "node"
	if Validate(cfg) == nil {
		t.Fatal("user native credentials gained node admission")
	}
	cfg.NodeInbound[0] = nativeSOCKS("one", "127.0.0.1:18001")
	cfg.NodeInbound[0].Native.Settings = json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"private-native-password"}],"typo":true}`)
	if err := Validate(cfg); err == nil || strings.Contains(err.Error(), "private-native-password") {
		t.Fatal("native typo accepted or secret leaked in validation error")
	}
}

func TestV1InboundWireShapeRejectsNewFields(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SchemaVersion = 1
	cfg.NodeInbound = []InboundConfig{{Kind: "node-vless", Purpose: "node", Enabled: false}}
	payload, _ := json.Marshal(cfg)
	if _, err := decodeConfigV1(payload); err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound[0].ID = "new-id"
	payload, _ = json.Marshal(cfg)
	if _, err := decodeConfigV1(payload); err == nil {
		t.Fatal("v1 nested shape silently accepted new inbound identity")
	}
}

func TestNativeInboundTLSRequiresManagedCertificateBeforeDryRun(t *testing.T) {
	cfg := DefaultConfig()
	in := nativeSOCKS("tls-socks", "127.0.0.1:19001")
	in.Native.StreamSettings = json.RawMessage(`{"security":"tls"}`)
	cfg.NodeInbound = []InboundConfig{in}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "config.inbound_certificate_required") {
		t.Fatal("TLS native shape accepted without managed certificate")
	}
	cfg.NodeInbound[0].CertificateID = "managed-cert"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if refs := CertificateReferences(cfg, "managed-cert"); len(refs) != 1 || refs[0] != "inbound:tls-socks" {
		t.Fatal("certificate references lost inbound ID")
	}
}
