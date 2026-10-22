package realmsync

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

type certificates struct {
	cert, key []byte
	keyReads  int
}

func (c *certificates) LoadCertificate(id string) ([]byte, []byte, error) {
	if id != "node-cert" {
		return nil, nil, errors.New("unknown")
	}
	c.keyReads++
	return c.cert, append([]byte(nil), c.key...), nil
}
func (c *certificates) LoadTrustAnchors(string) ([]byte, error) { return nil, errors.New("none") }

func testCertificate(t *testing.T) (*certificates, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	sum := sha256.Sum256(der)
	return &certificates{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}, hex.EncodeToString(sum[:])
}

func TestLocalFromConfigDescribesNodeInbounds(t *testing.T) {
	source, pin := testCertificate(t)
	realityKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reality, _ := json.Marshal(map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
		"privateKey": base64.RawURLEncoding.EncodeToString(realityKey.Bytes()), "shortIds": []string{"0A1B"},
		"serverNames": []string{"www.example.com"}, "dest": "www.example.com:443"}})
	ws, _ := json.Marshal(map[string]any{"network": "ws", "wsSettings": map[string]any{"path": "/x", "headers": map[string]string{"Host": "Edge.Example.com"}}})
	cfg := configstore.Config{Node: configstore.NodeConfig{DisplayName: "n1"}, Inbounds: []configstore.InboundConfig{
		{ID: "tls-in", Purpose: "node", Protocol: "trojan", Listen: "0.0.0.0:443", Enabled: true, CertificateID: "node-cert"},
		{ID: "reality-in", Purpose: "both", Protocol: "vless", Listen: "198.51.100.7:8443", Enabled: true,
			Native: &configstore.NativeInbound{StreamSettings: reality}},
		{ID: "ws-in", Purpose: "node", Protocol: "vmess", Listen: "198.51.100.7:80", Enabled: true, CertificateID: "node-cert",
			Native: &configstore.NativeInbound{StreamSettings: ws}},
		{ID: "plain-in", Purpose: "node", Protocol: "vless", Listen: "10.0.0.5:1000", Enabled: true},
		{ID: "public-plain", Purpose: "node", Protocol: "vless", Listen: "198.51.100.7:1000", Enabled: true},
		{ID: "user-in", Purpose: "user", Protocol: "vless", Listen: "198.51.100.7:2000", Enabled: true},
		{ID: "off-in", Purpose: "node", Protocol: "vless", Listen: "10.0.0.5:3000", Enabled: false},
	}}
	addresses := func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::9")}
	}
	local := LocalFromConfig(cfg, source, addresses, realmdir.Software{XTier: "2.0.0"})
	byID := map[string]realmdir.InboundLocator{}
	for _, in := range local.Inbounds {
		byID[in.InboundID] = in
	}
	if len(byID) != 4 || local.DisplayName != "n1" {
		t.Fatalf("described %d inbounds: %v", len(byID), byID)
	}
	tls := byID["tls-in"]
	if tls.Security.Kind != "tls" || tls.Security.TLSCertSHA256 != pin || tls.Protocol != "trojan" ||
		len(tls.Locators) != 1 || tls.Locators[0].Address != "203.0.113.9:443" {
		t.Fatalf("tls inbound %+v", tls)
	}
	r := byID["reality-in"]
	if r.Security.Kind != "reality" || r.Security.RealityPublicKey != base64.RawURLEncoding.EncodeToString(realityKey.PublicKey().Bytes()) ||
		r.Security.RealityShortID != "0a1b" || r.Security.RealityServerName != "www.example.com" || r.Locators[0].Address != "198.51.100.7:8443" {
		t.Fatalf("reality inbound %+v", r)
	}
	w := byID["ws-in"]
	if w.Transport.Type != "ws" || w.Transport.Path != "/x" || w.Transport.Host != "edge.example.com" || w.Security.Kind != "tls" {
		t.Fatalf("ws inbound %+v", w)
	}
	if p := byID["plain-in"]; p.Security.Kind != "none" {
		t.Fatalf("isolated plaintext inbound %+v", p)
	}
	if _, ok := byID["public-plain"]; ok {
		t.Fatal("a public plaintext inbound was described")
	}
	// The private key PEM is read only through the source and never kept.
	for _, in := range local.Inbounds {
		raw, _ := json.Marshal(in)
		if bytes.Contains(raw, source.key) {
			t.Fatal("certificate key in a locator")
		}
	}
}
