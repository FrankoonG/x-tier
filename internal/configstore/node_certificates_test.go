package configstore

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProvisionNodeCertificateGeneratesOnePerTLSInbound(t *testing.T) {
	generated := &GeneratedCertificates{}
	tls := InboundConfig{ID: "both-in", Protocol: "trojan", Purpose: "both", Listen: "203.0.113.5:8444",
		Native: &NativeInbound{Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{"serverName":"Both.Example.test"}}`)}}
	first, err := ProvisionNodeServerMaterial(tls, nil, generated)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ProvisionNodeServerMaterial(tls, nil, generated)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.CertificateID, "inbound-") || first.CertificateID == second.CertificateID || generated.Len() != 2 {
		t.Fatalf("certificate IDs %q %q, %d generated", first.CertificateID, second.CertificateID, generated.Len())
	}
	certificate, key, err := generated.Source(nil).LoadCertificate(first.CertificateID)
	if err != nil || len(key) == 0 {
		t.Fatalf("generated certificate is not loadable: %v", err)
	}
	if err := ValidateServerCertificate(certificate, key, time.Now()); err != nil {
		t.Fatalf("generated certificate is not a server certificate: %v", err)
	}
	block, _ := pem.Decode(certificate)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(leaf.DNSNames, "both.example.test") || len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "203.0.113.5" {
		t.Fatalf("certificate names %v %v", leaf.DNSNames, leaf.IPAddresses)
	}

	hysteria := InboundConfig{ID: "hy-in", Protocol: "hysteria", Purpose: "node", Listen: "0.0.0.0:8443"}
	out, err := ProvisionNodeServerMaterial(hysteria, nil, generated)
	if err != nil || out.CertificateID == "" {
		t.Fatalf("Hysteria 2 node inbound got no certificate: %v", err)
	}
	certificate, _, _ = generated.Source(nil).LoadCertificate(out.CertificateID)
	block, _ = pem.Decode(certificate)
	if leaf, _ = x509.ParseCertificate(block.Bytes); !slices.Contains(leaf.DNSNames, "x-tier.invalid") {
		t.Fatalf("wildcard listener certificate names %v", leaf.DNSNames)
	}

	for _, in := range []InboundConfig{
		{ID: "user-tls", Protocol: "trojan", Purpose: "user", Listen: "203.0.113.5:443", Native: &NativeInbound{StreamSettings: json.RawMessage(`{"security":"tls"}`)}},
		{ID: "own-cert", Protocol: "trojan", Purpose: "node", Listen: "203.0.113.5:443", CertificateID: "mine", Native: &NativeInbound{StreamSettings: json.RawMessage(`{"security":"tls"}`)}},
		{ID: "plain", Protocol: "vless", Purpose: "node", Listen: "10.0.0.1:443"},
	} {
		before := generated.Len()
		out, err := ProvisionNodeServerMaterial(in, nil, generated)
		if err != nil || out.CertificateID != in.CertificateID || generated.Len() != before {
			t.Fatalf("%s: certificate %q generated, %v", in.ID, out.CertificateID, err)
		}
	}
	generated.Reset()
	if generated.Len() != 0 {
		t.Fatal("reset kept certificates")
	}
}
