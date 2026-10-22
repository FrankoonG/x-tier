package xraycarrierprofile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessout "github.com/xtls/xray-core/proxy/vmess/outbound"
)

func testProfile(protocol string) Profile {
	p := Profile{Version: Version, Protocol: protocol, CertificateID: "server", InboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{}}`), OutboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{"serverName":"node.example.test"}}`)}
	if protocol == "hysteria" {
		p.InboundStreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"]},"hysteriaSettings":{"version":2}}`)
		p.OutboundStreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"node.example.test","alpn":["h3"]},"hysteriaSettings":{"version":2}}`)
	}
	if protocol == "shadowsocks-2022" {
		p.CertificateID = ""
		p.Method = "2022-blake3-aes-256-gcm"
		p.ServerKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		p.InboundStreamSettings = json.RawMessage(`{"network":"tcp","security":"none"}`)
		p.OutboundStreamSettings = bytes.Clone(p.InboundStreamSettings)
	}
	return p
}
func testAccount(protocol, class string) Account {
	secret := "synthetic-" + class + "-carrier-credential"
	switch protocol {
	case "vless", "vmess":
		secret = "00000000-0000-4000-8000-000000000001"
		if class == "user" {
			secret = "00000000-0000-4000-8000-000000000002"
		}
	case "shadowsocks-2022":
		secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
		if class == "user" {
			secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
		}
	}
	handle := "r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:1"
	if class == "user" {
		handle = "xtier-user-synthetic"
	}
	return Account{Handle: handle, Kind: CredentialKind(protocol), Secret: secret}
}

type testCertificates struct{ cert, key []byte }

func (c testCertificates) LoadCertificate(string) ([]byte, []byte, error) {
	return bytes.Clone(c.cert), bytes.Clone(c.key), nil
}
func (c testCertificates) LoadTrustAnchors(string) ([]byte, error) { return bytes.Clone(c.cert), nil }
func certificates(t *testing.T) testCertificates {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node.example.test"}, DNSNames: []string{"node.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return testCertificates{cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}
}

func TestAllCarrierProtocolsBuildRealInboundOutboundMessages(t *testing.T) {
	certs := certificates(t)
	for _, protocol := range []string{"vless", "trojan", "vmess", "hysteria", "shadowsocks-2022"} {
		t.Run(protocol, func(t *testing.T) {
			p := testProfile(protocol)
			node := testAccount(protocol, "node")
			before := Clone(p)
			options := InboundOptions{Tag: "xtier-inbound/node/carrier", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Certificates: certs}
			class := NodeAccount
			if protocol == "shadowsocks-2022" {
				// Not a node protocol: only a user-only listener builds.
				if _, err := BuildInbound(p, options); err != ErrNodeProtocol {
					t.Fatal("SS2022 node account accepted", err)
				}
				options.Nodes, options.Users, class = nil, []Account{node}, UserAccount
			}
			in, err := BuildInbound(p, options)
			if err != nil {
				t.Fatal(err)
			}
			out, err := BuildOutbound(p, OutboundOptions{Tag: "xtier-peer/carrier", Endpoint: "127.0.0.1:19443", Account: node, Certificates: certs})
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := in.Class(node.Handle); !ok || got != class {
				t.Fatal("lost account class")
			}
			if _, ok := in.Class("unknown"); ok {
				t.Fatal("unknown principal gained a class")
			}
			var wantIn, wantOut string
			switch protocol {
			case "vless":
				wantIn = serial.GetMessageType(&vlessin.Config{})
				wantOut = serial.GetMessageType(&vlessout.Config{})
			case "vmess":
				wantIn = serial.GetMessageType(&vmessin.Config{})
				wantOut = serial.GetMessageType(&vmessout.Config{})
			case "trojan":
				wantIn = serial.GetMessageType(&trojan.ServerConfig{})
				wantOut = serial.GetMessageType(&trojan.ClientConfig{})
			case "hysteria":
				wantIn = serial.GetMessageType(&hysteria.ServerConfig{})
				wantOut = serial.GetMessageType(&hysteria.ClientConfig{})
			case "shadowsocks-2022":
				wantIn = serial.GetMessageType(&shadowsocks_2022.MultiUserServerConfig{})
				wantOut = serial.GetMessageType(&shadowsocks_2022.ClientConfig{})
			}
			if in.Config.ProxySettings.Type != wantIn || out.ProxySettings.Type != wantOut {
				t.Fatal("wrong real protocol builder")
			}
			if !bytes.Equal(p.InboundStreamSettings, before.InboundStreamSettings) || !bytes.Equal(p.OutboundStreamSettings, before.OutboundStreamSettings) {
				t.Fatal("builder mutated durable settings")
			}
		})
	}
}
func TestMixedClassesRejectCredentialOrPrincipalCollision(t *testing.T) {
	certs := certificates(t)
	p := testProfile("trojan")
	node, user := testAccount("trojan", "node"), testAccount("trojan", "user")
	in, err := BuildInbound(p, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Users: []Account{user}, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	classes := in.Principals()
	classes[node.Handle] = UserAccount
	if c, _ := in.Class(node.Handle); c != NodeAccount {
		t.Fatal("public map changed immutable class")
	}
	for _, collision := range []bool{false, true} {
		other := user
		if collision {
			other.Handle = node.Handle
		} else {
			other.Secret = node.Secret
		}
		if _, err = BuildInbound(p, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Users: []Account{other}, Certificates: certs}); err != ErrAccount {
			t.Fatal("ambiguous classes accepted", err)
		}
	}
	ss := testProfile("shadowsocks-2022")
	if _, err = BuildInbound(ss, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{testAccount(ss.Protocol, "node")}, Users: []Account{testAccount(ss.Protocol, "user")}}); err != ErrNodeProtocol {
		t.Fatal("SS2022 node account accepted beside users", err)
	}
}
func TestCarrierStreamRejectsHiddenFilesFallbacksAuthAndSecurityDowngrade(t *testing.T) {
	for _, raw := range []string{`{"network":"tcp","network":"tcp","security":"tls","tlsSettings":{}}`, `{"network":"tcp","security":"none"}`, `{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}`, `{"network":"tcp","security":"tls","tlsSettings":{"minVersion":"1.2"}}`, `{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificateFile":"private-path"}]}}`, `{"network":"tcp","security":"tls","tlsSettings":{"masterKeyLog":"private-path"}}`, `{"network":"tcp","security":"tls","tlsSettings":{},"sockopt":{"dialerProxy":"untrusted"}}`, `{"network":"tcp","security":"tls","tlsSettings":{},"tcpSettings":{"acceptProxyProtocol":true}}`, `{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":"private-secret"}}`} {
		p := testProfile("trojan")
		p.InboundStreamSettings = json.RawMessage(raw)
		err := Validate(p)
		if err == nil || strings.Contains(err.Error(), "private-") {
			t.Fatal("unsafe settings accepted or echoed")
		}
	}
}
func TestPublicProfileCarriesNoServerKey(t *testing.T) {
	p := testProfile("shadowsocks-2022")
	raw, err := json.Marshal(Public(p))
	if err != nil || bytes.Contains(raw, []byte(p.ServerKey)) || !bytes.Contains(raw, []byte(`"server_key_configured":true`)) {
		t.Fatal("profile server key exposed or not reported")
	}
	old := testProfile("trojan")
	old.Version = 1
	if Validate(old) == nil {
		t.Fatal("version 1 (credential-mode) profile accepted")
	}
}

func TestNodeAccountSettingsEncodesOnlyNodeProtocols(t *testing.T) {
	for protocol, field := range map[string]string{"vless": "id", "vmess": "id", "trojan": "password", "hysteria": "auth"} {
		account := testAccount(protocol, "node")
		raw, err := NodeAccountSettings(protocol, account)
		if err != nil {
			t.Fatal(protocol, err)
		}
		var entry map[string]any
		if json.Unmarshal(raw, &entry) != nil || entry["email"] != account.Handle || entry[field] != account.Secret || len(entry) != 3 {
			t.Fatalf("%s entry has the wrong shape", protocol)
		}
	}
	if _, err := NodeAccountSettings("shadowsocks-2022", testAccount("shadowsocks-2022", "node")); err != ErrNodeProtocol {
		t.Fatal("SS2022 node account encoded", err)
	}
	bad := testAccount("vless", "node")
	bad.Secret = "00000000-0000-4000-8000-00000000000A"
	if _, err := NodeAccountSettings("vless", bad); err != ErrAccount {
		t.Fatal("non-canonical UUID accepted", err)
	}
	bad = testAccount("trojan", "node")
	bad.Handle = "r:bad handle"
	if _, err := NodeAccountSettings("trojan", bad); err != ErrAccount {
		t.Fatal("invalid handle accepted", err)
	}
}
