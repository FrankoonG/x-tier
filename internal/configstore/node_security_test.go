package configstore

import (
	"encoding/json"
	"strings"
	"testing"
)

func realityNodeInbound(listen, stream string) InboundConfig {
	return InboundConfig{ID: "node-in", Name: "node-in", Protocol: "vless", Purpose: "node", Listen: listen, Enabled: true,
		Native: &NativeInbound{Settings: json.RawMessage(`{"decryption":"none"}`), StreamSettings: json.RawMessage(stream)}}
}

// A complete REALITY block of the shape ProvisionNodeREALITY writes.
const completeREALITY = `{"network":"tcp","security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk","shortIds":["0123456789abcdef"]}}`

func TestNodeListenerAcceptsPublicREALITY(t *testing.T) {
	for _, listen := range []string{"198.18.0.10:8443", "203.0.113.5:8443", "10.88.1.2:8443", "0.0.0.0:8443"} {
		cfg := validRuntimeConfigForValidation()
		cfg.Inbounds = append(cfg.Inbounds, realityNodeInbound(listen, completeREALITY))
		if err := Validate(cfg); err != nil {
			t.Fatalf("REALITY node inbound on %s refused: %v", listen, err)
		}
	}
	both := realityNodeInbound("203.0.113.5:8444", completeREALITY)
	both.ID, both.Purpose, both.ManagedUsers = "both-in", "both", true
	cfg := validRuntimeConfigForValidation()
	cfg.Inbounds = append(cfg.Inbounds, both)
	if err := Validate(cfg); err != nil {
		t.Fatalf("REALITY both inbound refused: %v", err)
	}
	// Managed users may be assigned to a both inbound (12 §8).
	cfg.Users = map[string]User{"alice": {Version: UserVersion, ID: "alice", Username: "Alice", Enabled: true, InboundIDs: []string{"both-in"},
		Credentials: map[string]UserCredential{"vless": {Enabled: true, Kind: "uuid", Secret: "8f2b3c1e-7d4a-4b6e-9c0d-1a2b3c4d5e6f"}}}}
	if err := Validate(cfg); err != nil {
		t.Fatalf("a managed user on the both inbound was refused: %v", err)
	}
}

func TestNodeListenerRefusesIncompleteOrUnsafeREALITY(t *testing.T) {
	tests := []struct {
		name, protocol, stream, want string
	}{
		{"no settings", "vless", `{"network":"tcp","security":"reality"}`, "config.inbound_reality_incomplete"},
		{"no private key", "vless", `{"security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"shortIds":["01"]}}`, "config.inbound_reality_incomplete"},
		{"bad private key", "vless", `{"security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"short","shortIds":["01"]}}`, "config.inbound_reality_incomplete"},
		{"no short ID", "vless", `{"security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk"}}`, "config.inbound_reality_incomplete"},
		{"bad short ID", "vless", `{"security":"reality","realitySettings":{"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk","shortIds":["xyz"]}}`, "config.inbound_reality_invalid"},
		{"no target", "vless", `{"security":"reality","realitySettings":{"serverNames":["www.example.com"],"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk","shortIds":["01"]}}`, "config.inbound_reality_target_required"},
		{"no server names", "vless", `{"security":"reality","realitySettings":{"target":"www.example.com:443","privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk","shortIds":["01"]}}`, "config.inbound_reality_server_names_required"},
		{"debug output", "vless", `{"security":"reality","realitySettings":{"show":true,"target":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyAzMiBieXRlcyBrZXk","shortIds":["01"]}}`, ""},
		{"trojan", "trojan", completeREALITY, "config.inbound_reality_protocol_invalid"},
		{"unknown security", "vless", `{"security":"xtls"}`, ""},
		{"public plaintext", "vless", `{"network":"tcp","security":"none"}`, "config.plaintext_endpoint_private_ip_required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := realityNodeInbound("203.0.113.5:8443", tc.stream)
			in.Protocol = tc.protocol
			if tc.protocol == "trojan" {
				in.Native.Settings = json.RawMessage(`{}`)
			}
			cfg := validRuntimeConfigForValidation()
			cfg.Inbounds = append(cfg.Inbounds, in)
			err := Validate(cfg)
			// An empty want accepts any refusal: the strict native check
			// may refuse the block before the listener rule does.
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %s", err, tc.want)
			}
			if strings.Contains(err.Error(), "aGVsbG8") {
				t.Fatalf("error echoes the private key: %v", err)
			}
		})
	}
}

func provisionedREALITY(t *testing.T, in InboundConfig) realityServer {
	t.Helper()
	reality, ok := readRealityServer(in)
	if !ok {
		t.Fatalf("no realitySettings in %s", in.Native.StreamSettings)
	}
	return reality
}

func TestProvisionNodeREALITYGeneratesServerMaterial(t *testing.T) {
	in := realityNodeInbound("203.0.113.5:8443", `{"network":"tcp","security":"reality","realitySettings":{"target":"www.example.com:443"}}`)
	first, err := ProvisionNodeREALITY(in, nil)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	second, err := ProvisionNodeREALITY(in, nil)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	a, b := provisionedREALITY(t, first), provisionedREALITY(t, second)
	if !validRealityPrivateKey(a.PrivateKey) || len(a.ShortIDs) != 1 || len(a.ShortIDs[0]) != 16 {
		t.Fatalf("generated material is incomplete: key valid %v, short IDs %d", validRealityPrivateKey(a.PrivateKey), len(a.ShortIDs))
	}
	if a.PrivateKey == b.PrivateKey || a.ShortIDs[0] == b.ShortIDs[0] {
		t.Fatal("two inbounds were given the same REALITY material")
	}
	if len(a.ServerNames) != 1 || a.ServerNames[0] != "www.example.com" {
		t.Fatalf("server names = %v, want the target host", a.ServerNames)
	}
	if string(in.Native.StreamSettings) == string(first.Native.StreamSettings) {
		t.Fatal("the request's native block was modified in place")
	}
	cfg := validRuntimeConfigForValidation()
	cfg.Inbounds = append(cfg.Inbounds, first)
	if err := Validate(cfg); err != nil {
		t.Fatalf("provisioned inbound is invalid: %v", err)
	}
}

func TestProvisionNodeREALITYKeepsMaterialAcrossUpdates(t *testing.T) {
	created, err := ProvisionNodeREALITY(realityNodeInbound("203.0.113.5:8443", `{"security":"reality","realitySettings":{"target":"www.example.com:443"}}`), nil)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	// An editor never sees the private key, so an update resends the stream
	// block without it.
	update := realityNodeInbound("203.0.113.5:8443", `{"network":"tcp","security":"reality","realitySettings":{}}`)
	updated, err := ProvisionNodeREALITY(update, &created)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	before, after := provisionedREALITY(t, created), provisionedREALITY(t, updated)
	if after.PrivateKey != before.PrivateKey || strings.Join(after.ShortIDs, ",") != strings.Join(before.ShortIDs, ",") ||
		realityTarget(after) != realityTarget(before) || strings.Join(after.ServerNames, ",") != strings.Join(before.ServerNames, ",") {
		t.Fatal("an update without material replaced the inbound's REALITY identity")
	}
	// Material the request does carry wins.
	explicit := realityNodeInbound("203.0.113.5:8443", completeREALITY)
	kept, err := ProvisionNodeREALITY(explicit, &created)
	if err != nil {
		t.Fatalf("explicit: %v", err)
	}
	if string(kept.Native.StreamSettings) != completeREALITY {
		t.Fatalf("complete material was rewritten: %s", kept.Native.StreamSettings)
	}
}

func TestProvisionNodeREALITYNeedsAnOperatorTarget(t *testing.T) {
	_, err := ProvisionNodeREALITY(realityNodeInbound("203.0.113.5:8443", `{"network":"tcp","security":"reality"}`), nil)
	if err == nil || !strings.Contains(err.Error(), "config.inbound_reality_target_required") {
		t.Fatalf("error = %v, want target required", err)
	}
	_, err = ProvisionNodeREALITY(realityNodeInbound("203.0.113.5:8443", `{"security":"reality","realitySettings":{"target":"192.0.2.7:443"}}`), nil)
	if err == nil || !strings.Contains(err.Error(), "config.inbound_reality_server_names_required") {
		t.Fatalf("error = %v, want server names required for an IP target", err)
	}
	named, err := ProvisionNodeREALITY(realityNodeInbound("203.0.113.5:8443", `{"security":"reality","realitySettings":{"dest":"192.0.2.7:443","serverNames":["cdn.example.net"]}}`), nil)
	if err != nil {
		t.Fatalf("dest with server names: %v", err)
	}
	if reality := provisionedREALITY(t, named); reality.ServerNames[0] != "cdn.example.net" || !validRealityPrivateKey(reality.PrivateKey) {
		t.Fatal("operator server names were not kept or no key was generated")
	}
}

func TestProvisionNodeREALITYLeavesOtherInboundsAlone(t *testing.T) {
	for _, in := range []InboundConfig{
		{ID: "user-vless", Protocol: "vless", Purpose: "user", Listen: "203.0.113.5:443", Native: &NativeInbound{StreamSettings: json.RawMessage(`{"security":"reality"}`)}},
		{ID: "node-tls", Protocol: "vless", Purpose: "node", Listen: "203.0.113.5:443", CertificateID: "c1", Native: &NativeInbound{StreamSettings: json.RawMessage(`{"security":"tls"}`)}},
		{ID: "node-trojan", Protocol: "trojan", Purpose: "node", Listen: "203.0.113.5:443", Native: &NativeInbound{StreamSettings: json.RawMessage(`{"security":"reality"}`)}},
		{ID: "node-plain", Protocol: "vless", Purpose: "node", Listen: "10.0.0.1:443"},
	} {
		out, err := ProvisionNodeREALITY(in, nil)
		if err != nil {
			t.Fatalf("%s: %v", in.ID, err)
		}
		if in.Native != nil && string(out.Native.StreamSettings) != string(in.Native.StreamSettings) {
			t.Fatalf("%s was changed: %s", in.ID, out.Native.StreamSettings)
		}
	}
}
