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
	p := Profile{Version: 1, Protocol: protocol, CredentialMode: "static", CertificateID: "server", InboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{}}`), OutboundStreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{"serverName":"node.example.test"}}`)}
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
func testAccount(protocol, realm string) Account {
	secret := "synthetic-" + realm + "-carrier-credential"
	switch protocol {
	case "vless", "vmess":
		secret = "00000000-0000-4000-8000-000000000001"
		if realm == "user" {
			secret = "00000000-0000-4000-8000-000000000002"
		}
	case "shadowsocks-2022":
		secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
		if realm == "user" {
			secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
		}
	}
	return Account{Handle: Handle(Realm(realm), "synthetic-owner", secret), Kind: CredentialKind(protocol), Secret: secret}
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
			in, err := BuildInbound(p, InboundOptions{Tag: "xtier-inbound/node/carrier", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Certificates: certs})
			if err != nil {
				t.Fatal(err)
			}
			out, err := BuildOutbound(p, OutboundOptions{Tag: "xtier-peer/carrier", Endpoint: "127.0.0.1:19443", Account: node, Certificates: certs})
			if err != nil {
				t.Fatal(err)
			}
			if realm, ok := in.Realm(node.Handle); !ok || realm != NodeRealm {
				t.Fatal("lost node account realm")
			}
			if _, ok := in.Realm("unknown"); ok {
				t.Fatal("unknown principal gained a realm")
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
func TestMixedRealmsRejectCredentialOrPrincipalCollision(t *testing.T) {
	certs := certificates(t)
	p := testProfile("trojan")
	node, user := testAccount("trojan", "node"), testAccount("trojan", "user")
	in, err := BuildInbound(p, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Users: []Account{user}, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	realms := in.Principals()
	realms[node.Handle] = UserRealm
	if r, _ := in.Realm(node.Handle); r != NodeRealm {
		t.Fatal("public map changed immutable realm")
	}
	for _, collision := range []bool{false, true} {
		other := user
		if collision {
			other.Handle = node.Handle
		} else {
			other.Secret = node.Secret
		}
		if _, err = BuildInbound(p, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Users: []Account{other}, Certificates: certs}); err != ErrAccount {
			t.Fatal("ambiguous realms accepted", err)
		}
	}
	ss := testProfile("shadowsocks-2022")
	if _, err = BuildInbound(ss, InboundOptions{Tag: "mixed", Listen: "127.0.0.1:19443", Nodes: []Account{testAccount(ss.Protocol, "node")}, Users: []Account{testAccount(ss.Protocol, "user")}}); err != ErrMixedRealm {
		t.Fatal("SS2022 mixed realm accepted", err)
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
func TestPrivateProfileProjectionAndPairwiseSeparation(t *testing.T) {
	p := testProfile("trojan")
	p.Credential = "synthetic-secret-private"
	raw, err := json.Marshal(Public(p))
	if err != nil || bytes.Contains(raw, []byte(p.Credential)) {
		t.Fatal("profile credential exposed")
	}
	p.CredentialMode = "pairwise"
	if Validate(p) == nil {
		t.Fatal("pairwise profile carried a static secret")
	}
	p.Credential = ""
	if Validate(p) != nil {
		t.Fatal("credential-free pairwise template rejected")
	}
	if Handle(NodeRealm, "owner", "credential") == Handle(UserRealm, "owner", "credential") || Handle("", "owner", "secret") != "" {
		t.Fatal("realm separator missing")
	}
}
