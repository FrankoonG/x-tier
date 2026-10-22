package xraynative

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const (
	nodeHandle   = "r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:1"
	nodeUUID     = "6c1e8d4a-55aa-8f00-9b11-0123456789ab"
	nodePassword = "node-password-synthetic-0123456789abcdefghijk"
)

func nodeAccount(protocol string) json.RawMessage {
	entry := map[string]any{"email": nodeHandle, "level": 0}
	switch protocol {
	case "vless", "vmess":
		entry["id"] = nodeUUID
	case "trojan":
		entry["password"] = nodePassword
	case "hysteria":
		entry["auth"] = nodePassword
	}
	raw, _ := json.Marshal(entry)
	return raw
}

func builtUsers(t *testing.T, built *core.InboundHandlerConfig) []*protocol.User {
	t.Helper()
	message, err := built.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	switch config := message.(type) {
	case *vlessin.Config:
		return config.Users
	case *vmessin.Config:
		return config.User
	case *trojan.ServerConfig:
		return config.Users
	case *hysteria.ServerConfig:
		return config.Users
	}
	t.Fatalf("unexpected proxy settings %T", message)
	return nil
}

func emails(users []*protocol.User) map[string]bool {
	out := map[string]bool{}
	for _, user := range users {
		out[user.Email] = true
	}
	return out
}

func TestNodeAccountsJoinUserAccountsOnOneListener(t *testing.T) {
	for _, protocol := range []string{"vless", "vmess", "trojan", "hysteria"} {
		t.Run(protocol, func(t *testing.T) {
			config := protocolFixture(t, protocol)
			if protocol != "hysteria" {
				config.TLSCertificate, config.TLSPrivateKey = testCertificate(t)
			}
			config.Node = true
			config.NodeAccounts = []json.RawMessage{nodeAccount(protocol)}
			built, err := Build(config)
			if err != nil {
				t.Fatal(err)
			}
			got := emails(builtUsers(t, built))
			if len(got) != 2 || !got["fixture-user"] || !got[nodeHandle] {
				t.Fatalf("accounts = %v, want the user and the node account", got)
			}
		})
	}
}

func TestNodeOnlyListenerNeedsNoUserSettings(t *testing.T) {
	config := Config{Protocol: "vless", Listen: "127.0.0.1:23456", Tag: "xtier-inbound/node/n1", Settings: json.RawMessage(`{}`), Node: true, NodeAccounts: []json.RawMessage{nodeAccount("vless")}}
	if _, err := Build(config); err == nil || !strings.Contains(err.Error(), "TLS or REALITY") {
		t.Fatalf("public-rule plaintext node listener built: %v", err)
	}
	config.NodePlaintext = true
	built, err := Build(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := emails(builtUsers(t, built)); len(got) != 1 || !got[nodeHandle] {
		t.Fatalf("accounts = %v", got)
	}
	message, _ := built.ProxySettings.GetInstance()
	if message.(*vlessin.Config).Decryption != "none" {
		t.Fatal("node-only VLESS listener did not get decryption none")
	}
}

func TestNodeListenerForcesTLS13(t *testing.T) {
	config := protocolFixture(t, "trojan")
	config.TLSCertificate, config.TLSPrivateKey = testCertificate(t)
	config.Node = true
	built, err := Build(config)
	if err != nil {
		t.Fatal(err)
	}
	settings := streamTLS(t, built)
	if settings.MinVersion != "1.3" {
		t.Fatalf("TLS minimum = %q, want 1.3", settings.MinVersion)
	}
}

func TestNodeListenerRefusesUnsafeSettings(t *testing.T) {
	cert, key := testCertificate(t)
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	realityKey := base64.RawURLEncoding.EncodeToString(private.Bytes())
	cases := map[string]Config{
		"fallbacks":          {Protocol: "trojan", Settings: json.RawMessage(`{"fallbacks":[{"dest":80}]}`)},
		"tls 1.2":            {Protocol: "trojan", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"tls","tlsSettings":{"minVersion":"1.2"}}`)},
		"tls key log":        {Protocol: "trojan", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"tls","tlsSettings":{"masterKeyLog":"private-path"}}`)},
		"proxy protocol":     {Protocol: "trojan", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"tls","sockopt":{"acceptProxyProtocol":true}}`)},
		"tcp proxy protocol": {Protocol: "trojan", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"tls","tcpSettings":{"acceptProxyProtocol":true}}`)},
		"reality on trojan":  {Protocol: "trojan", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"reality","realitySettings":{"dest":"127.0.0.1:443","serverNames":["a.test"],"privateKey":"` + realityKey + `","shortIds":[""]}}`)},
		"reality key log":    {Protocol: "vless", Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"security":"reality","realitySettings":{"masterKeyLog":"private-path","dest":"127.0.0.1:443","serverNames":["a.test"],"privateKey":"` + realityKey + `","shortIds":[""]}}`)},
		"masquerade":         {Protocol: "hysteria", Settings: json.RawMessage(`{"version":2}`), StreamSettings: json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"masquerade":{"type":"proxy","url":"http://127.0.0.1:8080"}}}`)},
		"shadowsocks":        {Protocol: "shadowsocks", Settings: json.RawMessage(`{"method":"2022-blake3-aes-256-gcm","password":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `","network":"tcp"}`)},
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			config.Listen, config.Tag, config.Node = "203.0.113.7:443", "xtier-inbound/node/n1", true
			if strings.Contains(string(config.StreamSettings), `"tls"`) || config.Protocol == "hysteria" {
				config.TLSCertificate, config.TLSPrivateKey = cert, key
			}
			if name == "fallbacks" {
				config.TLSCertificate, config.TLSPrivateKey = cert, key
			}
			if config.Protocol != "shadowsocks" {
				config.NodeAccounts = []json.RawMessage{nodeAccount(config.Protocol)}
			}
			_, err := Build(config)
			if err == nil {
				t.Fatal("unsafe node listener built")
			}
			for _, secret := range []string{nodeUUID, nodePassword, "private-path", realityKey} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("error echoes configuration")
				}
			}
		})
	}
	reality := Config{Protocol: "vless", Listen: "203.0.113.7:443", Tag: "xtier-inbound/node/n1", Node: true, Settings: json.RawMessage(`{}`),
		StreamSettings: json.RawMessage(`{"security":"reality","realitySettings":{"dest":"127.0.0.1:443","serverNames":["a.test"],"privateKey":"` + realityKey + `","shortIds":[""]}}`),
		NodeAccounts:   []json.RawMessage{nodeAccount("vless")}}
	if _, err := Build(reality); err != nil {
		t.Fatalf("VLESS REALITY node listener refused: %v", err)
	}
}

func TestNodeAccountsRequireNodeListener(t *testing.T) {
	config := protocolFixture(t, "vless")
	config.NodeAccounts = []json.RawMessage{nodeAccount("vless")}
	if _, err := Build(config); err == nil {
		t.Fatal("node accounts accepted on a user listener")
	}
}

func streamTLS(t *testing.T, built *core.InboundHandlerConfig) *tls.Config {
	t.Helper()
	receiver, err := built.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range receiver.(*proxyman.ReceiverConfig).GetStreamSettings().GetSecuritySettings() {
		message, err := typed.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if config, ok := message.(*tls.Config); ok {
			return config
		}
	}
	t.Fatal("no TLS settings")
	return nil
}
