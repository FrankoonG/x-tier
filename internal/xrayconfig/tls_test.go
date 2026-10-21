package xrayconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/xtls/xray-core/app/proxyman"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

type testCertificateSource map[string]statestore.TLSCertificateRecord

func (source testCertificateSource) LoadCertificate(id string) ([]byte, []byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM), nil
}
func (source testCertificateSource) LoadTrustAnchors(id string) ([]byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), nil
}

func TestCompileVLESSTLSUsesVerifiedTransportAndPrivateInboundKey(t *testing.T) {
	record, err := statestore.GenerateTLSCertificate("node-cert", "Node", []string{"node.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	source := testCertificateSource{"node-cert": record}
	cfg := testConfig()
	cfg.NodeInbound[1].Listen = "0.0.0.0:2443"
	cfg.NodeInbound[1].CertificateID = "node-cert"
	profile := cfg.XrayProfiles["vless"]
	profile.VLESS.Security = "tls"
	profile.VLESS.AllowInsecurePlaintext = false
	profile.VLESS.ServerName = "node.example"
	profile.VLESS.CACertificateID = "node-cert"
	cfg.XrayProfiles["vless"] = profile
	cfg.Peers[0].GatewayAddr = "node.example:2443"
	if _, err := Compile(cfg); err == nil {
		t.Fatal("TLS compiled without its private inventory")
	}
	compiled, err := CompileWithCertificates(cfg, source)
	if err != nil {
		t.Fatal(err)
	}
	var receiver *proxyman.ReceiverConfig
	for _, inbound := range compiled.Inbounds {
		if inbound.Tag == NodeVLESSTag {
			message, err := inbound.ReceiverSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			receiver = message.(*proxyman.ReceiverConfig)
		}
	}
	if receiver == nil || receiver.StreamSettings == nil {
		t.Fatal("VLESS listener has no TLS stream")
	}
	message, err := receiver.StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := message.(*xraytls.Config)
	if serverTLS.AllowInsecure || serverTLS.MinVersion != "1.2" || len(serverTLS.Certificate) != 1 || len(serverTLS.Certificate[0].Key) == 0 {
		t.Fatal("server TLS configuration is incomplete")
	}
	outbound, _, err := compileVLESSOutbound(cfg.Peers[0], profile, source)
	if err != nil {
		t.Fatal(err)
	}
	message, err = outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	message, err = message.(*proxyman.SenderConfig).StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS := message.(*xraytls.Config)
	if clientTLS.AllowInsecure || clientTLS.ServerName != "node.example" || !clientTLS.DisableSystemRoot || len(clientTLS.Certificate) != 1 {
		t.Fatal("client certificate verification is not configured")
	}
	if len(clientTLS.Certificate[0].Key) != 0 || clientTLS.Certificate[0].Usage != xraytls.Certificate_AUTHORITY_VERIFY {
		t.Fatal("outbound TLS contains server private material")
	}
	metadata, err := json.Marshal(compiled.Outbound)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := compiled.Outbound.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(metadata, []byte("BEGIN CERTIFICATE")) || bytes.Contains(metadata, []byte("PRIVATE KEY")) || bytes.Contains(wire, []byte("PRIVATE KEY")) {
		t.Fatal("private certificate material appeared in generation metadata or outbounds")
	}
}

func TestCompileVLESSTLSSystemRootsNeedNoPrivateSource(t *testing.T) {
	profile := configstore.XrayProfile{ID: "system", Kind: "vless", VLESS: &configstore.VLESSProfile{UUID: testUUID, Transport: "tcp", Security: "tls", ServerName: "node.example"}}
	if err := CompileProfile(profile); err != nil {
		t.Fatal(err)
	}
	outbound, _, err := compileVLESSOutbound(configstore.PeerConfig{Name: "node", NodeID: "remote", GatewayAddr: "node.example:443"}, profile)
	if err != nil {
		t.Fatal(err)
	}
	message, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	message, err = message.(*proxyman.SenderConfig).StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	settings := message.(*xraytls.Config)
	if settings.DisableSystemRoot || settings.AllowInsecure || len(settings.Certificate) != 0 {
		t.Fatal("system trust was replaced or bypassed")
	}
}
