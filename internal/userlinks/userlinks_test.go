package userlinks

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/infra/conf"
)

func linkFixture(t *testing.T, protocol string) configstore.Config {
	t.Helper()
	settings := map[string]any{}
	stream := map[string]any{"network": "tcp", "security": "none"}
	actual := protocol
	credential := configstore.UserCredential{Enabled: true, Kind: credentialKind(protocol), Secret: "synthetic:user@secret/?#%+雪"}
	switch protocol {
	case "vless":
		settings["decryption"] = "none"
		credential.Secret = "8c79c17d-3b2c-4ae4-852a-b00f2a26cd43"
	case "vmess":
		credential.Secret = "8c79c17d-3b2c-4ae4-852a-b00f2a26cd43"
	case "trojan":
		stream["security"] = "tls"
	case "hysteria":
		settings["version"] = 2
		stream = map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 2}}
	case "shadowsocks":
		credential.Method = "aes-256-gcm"
		settings["method"] = credential.Method
	case "shadowsocks-2022":
		actual = "shadowsocks"
		credential.Method = "2022-blake3-aes-256-gcm"
		credential.Secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x35}, 32))
		settings["method"], settings["password"] = credential.Method, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x64}, 32))
	}
	inbound := configstore.InboundConfig{ID: "entry", Name: "entry", Protocol: actual, Purpose: "user", Enabled: true, ManagedUsers: true, Listen: "127.0.0.1:19443", Native: &configstore.NativeInbound{Settings: encode(settings), StreamSettings: encode(stream)}}
	if protocol == "trojan" || protocol == "hysteria" {
		inbound.CertificateID = "fixture-cert"
	}
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{inbound}
	cfg.Users = map[string]configstore.User{"alice": {Version: configstore.UserVersion, ID: "alice", Username: "Alice 雪", Enabled: true, InboundIDs: []string{"entry"}, Credentials: map[string]configstore.UserCredential{protocol: credential}}}
	return cfg
}

func TestShareURLRoundTripsEveryManagedProtocolAndEscaping(t *testing.T) {
	for _, protocol := range []string{"socks", "http", "mixed", "vless", "vmess", "trojan", "shadowsocks", "shadowsocks-2022", "hysteria"} {
		t.Run(protocol, func(t *testing.T) {
			cfg := linkFixture(t, protocol)
			endpoint := Endpoint{Host: "2001:db8::7", Port: 24443, Name: "label /?#%+ 雪"}
			if protocol == "mixed" {
				endpoint.MixedClient = "socks"
			}
			raw, err := Export(cfg, "alice", "entry", endpoint, URL)
			if err != nil {
				t.Fatal("export rejected valid fixture", err)
			}
			defer clear(raw)
			draft, err := Parse(raw, MaxBytes)
			if err != nil {
				t.Fatal("share URL could not roundtrip", err)
			}
			if draft.Credential.Secret != cfg.Users["alice"].Credentials[protocol].Secret || draft.Endpoint.Host != endpoint.Host || draft.Endpoint.Port != endpoint.Port || draft.Endpoint.Name != endpoint.Name {
				t.Fatal("roundtrip changed credentials, endpoint or escaped label")
			}
			if protocol == "shadowsocks-2022" && (draft.ServerKey == "" || draft.ServerKey == draft.Credential.Secret) {
				t.Fatal("2022 multi-user server/user keys were collapsed")
			}
			cfg.Users = nil
			user, err := Import(cfg, draft, ImportOptions{UserID: "imported", InboundID: "entry", ExpectedProtocol: protocol, Username: "Alice 雪"})
			if err != nil || user.Enabled || user.ID != "imported" || user.Credentials[protocol].Secret != draft.Credential.Secret {
				t.Fatal("import did not produce a disabled validated user", err)
			}
			if len(cfg.Users) != 0 {
				t.Fatal("import changed its source configuration")
			}
		})
	}
}

func TestNativeJSONUsesPinnedClientFieldsAndNeverOtherUsers(t *testing.T) {
	for _, protocol := range []string{"socks", "http", "mixed", "vless", "vmess", "trojan", "shadowsocks", "shadowsocks-2022", "hysteria"} {
		t.Run(protocol, func(t *testing.T) {
			cfg := linkFixture(t, protocol)
			otherCredential := cfg.Users["alice"].Credentials[protocol]
			otherCredential.Secret = "unrelated-other-user-secret"
			if otherCredential.Kind == "uuid" {
				otherCredential.Secret = "e27c90db-8c1b-4c7c-b3c0-54b8f16ce81b"
			}
			if protocol == "shadowsocks-2022" {
				otherCredential.Secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x56}, 32))
			}
			cfg.Users["bob"] = configstore.User{Version: configstore.UserVersion, ID: "bob", Username: "Other", Enabled: true, InboundIDs: []string{"entry"}, Credentials: map[string]configstore.UserCredential{protocol: otherCredential}}
			endpoint := Endpoint{Host: "proxy.example", Port: 443}
			if protocol == "mixed" {
				endpoint.MixedClient = "http"
			}
			raw, err := Export(cfg, "alice", "entry", endpoint, ClientJSON)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			var client struct {
				Outbounds []conf.OutboundDetourConfig `json:"outbounds"`
			}
			if json.Unmarshal(raw, &client) != nil || len(client.Outbounds) != 1 {
				t.Fatal("not a single native client outbound")
			}
			if _, err := client.Outbounds[0].Build(); err != nil {
				t.Fatal("pinned client builder rejected generated JSON")
			}
			if bytes.Contains(raw, []byte("privateKey")) || bytes.Contains(raw, []byte(".xtier-state")) {
				t.Fatal("client export contains private server state")
			}
			if bytes.Contains(raw, []byte(otherCredential.Secret)) {
				t.Fatal("export included another user's protocol credential")
			}
		})
	}
}

func TestExportRequiresEnabledCurrentAssignmentAndExplicitEndpoint(t *testing.T) {
	for _, invalid := range []string{"user-disabled", "credential-disabled", "expired", "unassigned", "inbound-disabled", "wildcard", "missing-port", "mixed-choice"} {
		t.Run(invalid, func(t *testing.T) {
			cfg := linkFixture(t, "socks")
			user := cfg.Users["alice"]
			endpoint := Endpoint{Host: "proxy.example", Port: 443}
			switch invalid {
			case "user-disabled":
				user.Enabled = false
			case "credential-disabled":
				credential := user.Credentials["socks"]
				credential.Enabled = false
				user.Credentials["socks"] = credential
			case "expired":
				user.ExpiresAt = uint64(time.Now().Add(-time.Second).Unix())
			case "unassigned":
				user.InboundIDs = nil
			case "inbound-disabled":
				cfg.NodeInbound[0].Enabled = false
			case "wildcard":
				endpoint.Host = "0.0.0.0"
			case "missing-port":
				endpoint.Port = 0
			case "mixed-choice":
				cfg = linkFixture(t, "mixed")
				user = cfg.Users["alice"]
			}
			cfg.Users["alice"] = user
			if raw, err := Export(cfg, "alice", "entry", endpoint, URL); err == nil || raw != nil {
				t.Fatal("ineligible or ambiguous export succeeded")
			}
		})
	}
}

func TestComplexTransportUsesJSONOrExplicitlyRefusesURL(t *testing.T) {
	cfg := linkFixture(t, "vless")
	cfg.NodeInbound[0].Native.StreamSettings = encode(map[string]any{"network": "ws", "wsSettings": map[string]any{"path": "/socket?ed=2048", "host": "edge.example", "headers": map[string]string{"X-User-Transport": "retained"}}})
	endpoint := Endpoint{Host: "proxy.example", Port: 443}
	if raw, err := Export(cfg, "alice", "entry", endpoint, URL); !errors.Is(err, ErrUnsupported) || raw != nil {
		t.Fatal("URL silently dropped a custom HTTP header")
	}
	raw, err := Export(cfg, "alice", "entry", endpoint, ClientJSON)
	if err != nil || !bytes.Contains(raw, []byte("X-User-Transport")) || !bytes.Contains(raw, []byte("retained")) {
		t.Fatal("native JSON did not preserve client transport parameters", err)
	}
	clear(raw)
	cfg.NodeInbound[0].Native.StreamSettings = encode(map[string]any{"network": "tcp", "sockopt": map[string]any{"dialerProxy": "another-outbound"}})
	if _, err := Export(cfg, "alice", "entry", endpoint, ClientJSON); err == nil {
		t.Fatal("server socket policy was silently dropped")
	}
}

func TestTLSAndREALITYNeverExportServerPrivateMaterial(t *testing.T) {
	cfg := linkFixture(t, "vless")
	private := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, 32))
	cfg.NodeInbound[0].Native.StreamSettings = encode(map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{"target": "example.com:443", "serverNames": []string{"example.com"}, "privateKey": private, "shortIds": []string{"12ab"}}})
	raw, err := Export(cfg, "alice", "entry", Endpoint{Host: "proxy.example", Port: 443}, ClientJSON)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	if bytes.Contains(raw, []byte(private)) || bytes.Contains(raw, []byte("privateKey")) || !bytes.Contains(raw, []byte("publicKey")) {
		t.Fatal("REALITY client JSON exposed or omitted the wrong key material")
	}
	parsed := map[string]json.RawMessage{}
	_ = json.Unmarshal(cfg.NodeInbound[0].Native.StreamSettings, &parsed)
	reality, _ := object(parsed["realitySettings"])
	reality["mldsa65Seed"] = encode(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	parsed["realitySettings"] = encode(reality)
	cfg.NodeInbound[0].Native.StreamSettings = encode(parsed)
	if output, err := Export(cfg, "alice", "entry", Endpoint{Host: "proxy.example", Port: 443}, ClientJSON); err == nil || output != nil {
		t.Fatal("unrepresentable REALITY authentication was silently dropped")
	}
}

func TestParseRejectsOversizeDuplicateAndUnsupportedParameters(t *testing.T) {
	uuid := "8c79c17d-3b2c-4ae4-852a-b00f2a26cd43"
	for _, raw := range []string{
		"vless://" + uuid + "@proxy.example:443?security=none&security=tls",
		"vless://" + uuid + "@proxy.example:443?unknown=must-not-drop",
		"vless://" + uuid + "@0.0.0.0:443",
		"trojan://hidden@proxy.example:443?security=tls&allowInsecure=1",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@proxy.example:443?plugin=opaque",
		"hysteria2://secret@proxy.example:443/?insecure=1",
		"socks5://alice:%XX@proxy.example:443",
	} {
		if _, err := Parse([]byte(raw), MaxBytes); err == nil {
			t.Fatal("invalid or unrepresented options were accepted")
		}
	}
	if _, err := Parse([]byte(strings.Repeat("x", 40)), 32); err == nil {
		t.Fatal("oversized import was accepted")
	}
	if _, err := Parse([]byte("http://alice:secret@proxy.example:443"), 0); err == nil {
		t.Fatal("unbounded parse was accepted")
	}
}

func TestImportChecksTargetProtocolTransportServerKeyAndNewIdentity(t *testing.T) {
	cfg := linkFixture(t, "shadowsocks-2022")
	raw, err := Export(cfg, "alice", "entry", Endpoint{Host: "proxy.example", Port: 443}, URL)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	draft, err := Parse(raw, MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Import(cfg, draft, ImportOptions{UserID: "alice", InboundID: "entry", ExpectedProtocol: "shadowsocks-2022", Username: "alice"}); !errors.Is(err, ErrExists) {
		t.Fatal("existing user could be replaced by import")
	}
	cfg.Users = nil
	draft.ServerKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	if _, err := Import(cfg, draft, ImportOptions{UserID: "new", InboundID: "entry", ExpectedProtocol: "shadowsocks-2022", Username: "new"}); !errors.Is(err, ErrMismatch) {
		t.Fatal("foreign 2022 server key was ignored")
	}
	if _, err := Import(cfg, draft, ImportOptions{UserID: "new", InboundID: "entry", ExpectedProtocol: "vless", Username: "new"}); !errors.Is(err, ErrMismatch) {
		t.Fatal("target protocol mismatch was ignored")
	}
}

func TestSecretDTOsAndErrorsDoNotFormatCredentials(t *testing.T) {
	secret := "fixture-must-never-format"
	draft := Draft{Credential: configstore.UserCredential{Secret: secret}, ServerKey: secret, StreamSettings: encode(map[string]any{"auth": secret})}
	if strings.Contains(fmt.Sprint(draft), secret) || strings.Contains(fmt.Sprintf("%#v", draft), secret) {
		t.Fatal("private draft default formatting exposed a credential")
	}
	u := &url.URL{Scheme: "trojan", User: url.User(secret), Host: "proxy.example:443", RawQuery: "invalid=%XX"}
	_, err := Parse([]byte(u.String()), MaxBytes)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("parse error included URI credential material")
	}
}

func TestUserPasswordWhitespaceIsEncodedWithoutChangingCredential(t *testing.T) {
	cfg := linkFixture(t, "socks")
	user := cfg.Users["alice"]
	credential := user.Credentials["socks"]
	credential.Secret = " leading\tpassword @%+ "
	user.Credentials["socks"] = credential
	cfg.Users["alice"] = user
	raw, err := Export(cfg, "alice", "entry", Endpoint{Host: "proxy.example", Port: 1080}, URL)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	draft, err := Parse(raw, MaxBytes)
	if err != nil || draft.Credential.Secret != credential.Secret || bytes.Contains(raw, []byte{'\t'}) {
		t.Fatal("URL escaping changed an otherwise valid user password", err)
	}
}
