package xraynative

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const fixtureUUID = "f0295683-11c3-44b4-a428-941a3a9388d9"

func wireguardKey(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func testCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

func protocolFixture(t *testing.T, protocol string) Config {
	t.Helper()
	config := Config{Protocol: protocol, Listen: "127.0.0.1:23456", Tag: "native-test-" + protocol}
	switch protocol {
	case "tunnel", "dokodemo-door":
		config.Settings = json.RawMessage(`{"address":"127.0.0.1","port":12345,"network":"tcp,udp"}`)
	case "socks", "mixed":
		config.Settings = json.RawMessage(`{"auth":"password","accounts":[{"user":"fixture-user","pass":"fixture-password"}],"udp":true}`)
	case "http":
		config.Settings = json.RawMessage(`{"accounts":[{"user":"fixture-user","pass":"fixture-password"}]}`)
	case "vless":
		config.Settings = json.RawMessage(`{"clients":[{"id":"` + fixtureUUID + `","email":"fixture-user"}],"decryption":"none"}`)
	case "vmess":
		config.Settings = json.RawMessage(`{"clients":[{"id":"` + fixtureUUID + `","email":"fixture-user"}]}`)
	case "trojan":
		config.Settings = json.RawMessage(`{"clients":[{"password":"fixture-password","email":"fixture-user"}]}`)
	case "shadowsocks":
		config.Settings = json.RawMessage(`{"method":"chacha20-ietf-poly1305","password":"fixture-password","network":"tcp,udp"}`)
	case "wireguard":
		private, _ := wireguardKey(t)
		_, public := wireguardKey(t)
		config.Settings, _ = json.Marshal(map[string]any{"secretKey": private, "address": []string{"10.99.0.1/32"}, "peers": []map[string]any{{"publicKey": public, "allowedIPs": []string{"10.99.0.2/32"}}}, "noKernelTun": true, "workers": 1})
	case "hysteria":
		config.Settings = json.RawMessage(`{"version":2,"users":[{"auth":"fixture-password","email":"fixture-user"}]}`)
		config.StreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}`)
		config.TLSCertificate, config.TLSPrivateKey = testCertificate(t)
	case "tun":
		config.Listen = ""
		config.Settings = json.RawMessage(`{"name":"xtier-native0","mtu":1500,"gateway":[],"dns":[]}`)
	default:
		t.Fatal("test missing protocol fixture")
	}
	return config
}

func TestEveryPinnedInboundProtocolBuilds(t *testing.T) {
	want := []string{"socks", "mixed", "http", "vless", "vmess", "trojan", "shadowsocks", "tunnel", "dokodemo-door", "wireguard", "hysteria", "tun"}
	var got []string
	for _, protocol := range Protocols() {
		got = append(got, protocol.Name)
		t.Run(protocol.Name, func(t *testing.T) {
			config := protocolFixture(t, protocol.Name)
			if err := Validate(config.Protocol, config.Listen, config.Settings, config.StreamSettings, config.Sniffing); err != nil {
				t.Fatal(err)
			}
			inbound, err := Build(config)
			if err != nil {
				t.Fatal(err)
			}
			if inbound.Tag != config.Tag || inbound.ProxySettings == nil || inbound.ReceiverSettings == nil {
				t.Fatal("incomplete native handler")
			}
		})
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog changed: %v", got)
	}
	for _, outboundOnly := range []string{"dns", "freedom", "direct", "blackhole", "block", "loopback", "hysteria2"} {
		if Supported(outboundOnly) || Validate(outboundOnly, "127.0.0.1:1", nil, nil, nil) == nil {
			t.Fatal("unsupported inbound accepted")
		}
	}
}

func TestNativeStrictNestedSettingsAndSensitiveErrors(t *testing.T) {
	for name, config := range map[string]Config{
		"unknown root":                     {Protocol: "socks", Settings: json.RawMessage(`{"private-unknown-field":"fixture-sensitive"}`)},
		"wrong case":                       {Protocol: "socks", Settings: json.RawMessage(`{"AUTH":"password"}`)},
		"duplicate nested":                 {Protocol: "socks", Settings: json.RawMessage(`{"accounts":[{"user":"a","pass":"fixture-sensitive","pass":"b"}]}`)},
		"unknown nested":                   {Protocol: "trojan", Settings: json.RawMessage(`{"clients":[{"password":"fixture-sensitive","unknown":true}]}`)},
		"raw unknown nested":               {Protocol: "vless", Settings: json.RawMessage(`{"decryption":"none","clients":[{"id":"` + fixtureUUID + `","typo":"fixture-sensitive"}]}`)},
		"raw wrong type":                   {Protocol: "vmess", Settings: json.RawMessage(`{"clients":[{"id":"` + fixtureUUID + `","level":"fixture-sensitive"}]}`)},
		"raw reverse tag":                  {Protocol: "vless", Settings: json.RawMessage(`{"decryption":"none","clients":[{"id":"` + fixtureUUID + `","reverse":{"tag":"xtier-egress"}}]}`)},
		"wireguard client override":        {Protocol: "wireguard", Settings: json.RawMessage(`{"IsClient":true,"secretKey":"fixture-sensitive"}`)},
		"environment address":              {Protocol: "tunnel", Settings: json.RawMessage(`{"address":"env:PRIVATE_TEST_KEY","port":80}`)},
		"upstream error":                   {Protocol: "vless", Settings: json.RawMessage(`{"decryption":"fixture-sensitive"}`)},
		"null client":                      {Protocol: "vmess", Settings: json.RawMessage(`{"clients":[null]}`)},
		"ambiguous aliases":                {Protocol: "http", Settings: json.RawMessage(`{"users":[],"accounts":[]}`)},
		"top-level array":                  {Protocol: "socks", Settings: json.RawMessage(`[]`)},
		"typo auth must not become noauth": {Protocol: "socks", Settings: json.RawMessage(`{"auth":"pasword"}`)},
		"empty password account":           {Protocol: "mixed", Settings: json.RawMessage(`{"auth":"password","accounts":[]}`)},
	} {
		t.Run(name, func(t *testing.T) {
			config.Listen, config.Tag = "127.0.0.1:1", "native-test"
			_, err := Build(config)
			if err == nil {
				t.Fatal("invalid native block accepted")
			}
			if strings.Contains(err.Error(), "fixture-sensitive") || strings.Contains(err.Error(), "PRIVATE_TEST_KEY") || strings.Contains(err.Error(), "private-unknown-field") {
				t.Fatal("sensitive input echoed in validation error")
			}
		})
	}
}

func TestNativeStrictTransportExtensions(t *testing.T) {
	bad := []string{
		`{"sockopt":{"dialerProxy":"xtier-egress"}}`,
		`{"tlsSettings":{"certificates":[{"certificateFile":"fixture-sensitive"}]}}`,
		`{"tlsSettings":{"masterKeyLog":"fixture-sensitive"}}`,
		`{"tlsSettings":{"allowInsecure":true}}`,
		`{"rawSettings":{"header":{"type":"http","request":{"unknown":"fixture-sensitive"}}}}`,
		`{"xhttpSettings":{"extra":{"unknown":"fixture-sensitive"}}}`,
		`{"xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"xtier-egress"}}}}}`,
		`{"finalmask":{"tcp":[{"type":"header-custom","settings":{"servers":[[{"packet":{"unknown":true}}]]}}]}}`,
		`{"finalmask":{"udp":[{"type":"salamander","settings":{"password":"fixture-sensitive","typo":1}}]}}`,
		`{"realitySettings":{"show":true}}`,
		`{"hysteriaSettings":{"version":2,"masquerade":{"type":"file","dir":"fixture-sensitive"}}}`,
	}
	for i, stream := range bad {
		if err := Validate("socks", "127.0.0.1:1", nil, json.RawMessage(stream), nil); err == nil {
			t.Fatalf("unsafe transport case %d accepted", i)
		} else if strings.Contains(err.Error(), "fixture-sensitive") {
			t.Fatal("transport error exposed input")
		}
	}
	good := []string{
		`{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/"],"headers":{"Host":["example.test"]}}}}}`,
		`{"network":"xhttp","xhttpSettings":{"path":"/transport","extra":{"scMaxBufferedPosts":8,"xmux":{"maxConcurrency":"1-4"}}}}`,
		`{"finalmask":{"udp":[{"type":"salamander","settings":{"password":"fixture-password"}}]}}`,
		`{"sockopt":{"tcpFastOpen":true,"happyEyeballs":{"prioritizeIPv6":true}}}`,
	}
	for i, stream := range good {
		if err := Validate("socks", "127.0.0.1:1", nil, json.RawMessage(stream), nil); err != nil {
			t.Fatalf("valid transport %d: %v", i, err)
		}
	}
}

func TestManagedTLSShapeAndBuildAreSeparate(t *testing.T) {
	config := protocolFixture(t, "hysteria")
	config.TLSCertificate, config.TLSPrivateKey = nil, nil
	if err := Validate(config.Protocol, config.Listen, config.Settings, config.StreamSettings, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(config); err == nil {
		t.Fatal("TLS listener built without managed certificate")
	}
	if needed, err := RequiresCertificate(config.Protocol, config.StreamSettings); err != nil || !needed {
		t.Fatal("certificate requirement lost")
	}
	config.StreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h2"]},"hysteriaSettings":{"version":2}}`)
	if err := Validate(config.Protocol, config.Listen, config.Settings, config.StreamSettings, nil); err == nil {
		t.Fatal("Hysteria missing h3 ALPN accepted")
	}
}

func TestNativeSniffingCannotLoadHostFiles(t *testing.T) {
	for _, raw := range []string{`{"domainsExcluded":["ext:fixture-sensitive:private"]}`, `{"ipsExcluded":["geoip:private"]}`} {
		if err := Validate("socks", "127.0.0.1:1", nil, nil, json.RawMessage(raw)); err == nil {
			t.Fatal("file-backed sniffing rule accepted")
		}
	}
}

func TestNativeQUICDebugCannotMutateProcessEnvironment(t *testing.T) {
	const sentinel = "fixture-environment-value-not-public"
	keys := []string{"HYSTERIA_BBR_DEBUG", "HYSTERIA_BRUTAL_DEBUG"}
	for _, initial := range []string{"absent", "present"} {
		t.Run(initial, func(t *testing.T) {
			for _, key := range keys {
				t.Setenv(key, sentinel)
				if initial == "absent" {
					if err := os.Unsetenv(key); err != nil {
						t.Fatal("could not arrange environment fixture")
					}
				}
			}
			assertUnchanged := func() {
				t.Helper()
				for _, key := range keys {
					value, present := os.LookupEnv(key)
					if present != (initial == "present") || (present && value != sentinel) {
						t.Fatal("native validation changed transport debug environment")
					}
				}
			}
			for _, raw := range []string{
				`{"finalmask":{"quicParams":{"debug":true}}}`,
				`{"xhttpSettings":{"extra":{"downloadSettings":{"finalmask":{"quicParams":{"debug":true}}}}}}`,
			} {
				stream := json.RawMessage(raw)
				if err := Validate("socks", "127.0.0.1:1", nil, stream, nil); err == nil {
					t.Fatal("dry run accepted process-wide debug mutation")
				} else if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), raw) {
					t.Fatal("dry-run error echoed private environment or input")
				}
				assertUnchanged()
				if _, err := Build(Config{Protocol: "socks", Listen: "127.0.0.1:1", Tag: "native-debug-test", StreamSettings: stream}); err == nil {
					t.Fatal("build accepted process-wide debug mutation")
				} else if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), raw) {
					t.Fatal("build error echoed private environment or input")
				}
				assertUnchanged()
			}
			disabled := json.RawMessage(`{"finalmask":{"quicParams":{"debug":false}}}`)
			if err := Validate("socks", "127.0.0.1:1", nil, disabled, nil); err != nil {
				t.Fatal("debug false should remain valid:", err)
			}
			assertUnchanged()
			if _, err := Build(Config{Protocol: "socks", Listen: "127.0.0.1:1", Tag: "native-debug-test", StreamSettings: disabled}); err != nil {
				t.Fatal("debug false should build:", err)
			}
			assertUnchanged()
		})
	}
}

func TestNativeSecurityCaseCannotBypassTLSRequirements(t *testing.T) {
	for _, security := range []string{"TLS", "TlS", "NONE", "REALITY", "fixture-sensitive"} {
		stream, err := json.Marshal(map[string]any{"security": security, "tlsSettings": map[string]any{"minVersion": "1.0"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RequiresCertificate("socks", stream); err == nil {
			t.Fatal("noncanonical security bypassed certificate classification")
		} else if strings.Contains(err.Error(), security) {
			t.Fatal("certificate classification echoed security input")
		}
		if err := Validate("socks", "127.0.0.1:1", nil, stream, nil); err == nil {
			t.Fatal("noncanonical security bypassed dry-run TLS validation")
		} else if strings.Contains(err.Error(), security) {
			t.Fatal("dry-run failure echoed security input")
		}
		if _, err := Build(Config{Protocol: "socks", Listen: "127.0.0.1:1", Tag: "native-security-test", StreamSettings: stream}); err == nil {
			t.Fatal("noncanonical security built without managed TLS validation")
		} else if strings.Contains(err.Error(), security) {
			t.Fatal("build failure echoed security input")
		}
	}
	canonical := json.RawMessage(`{"security":"tls","tlsSettings":{"minVersion":"1.0"}}`)
	if required, err := RequiresCertificate("socks", canonical); err != nil || !required {
		t.Fatal("canonical TLS must require a certificate")
	}
	if err := Validate("socks", "127.0.0.1:1", nil, canonical, nil); err == nil {
		t.Fatal("TLS 1.0 minimum was accepted")
	}
	config := protocolFixture(t, "hysteria")
	config.StreamSettings = json.RawMessage(`{"network":"HYSTERIA","security":"tls","hysteriaSettings":{"version":2}}`)
	if err := Validate(config.Protocol, config.Listen, config.Settings, config.StreamSettings, nil); err != nil {
		t.Fatal("upstream case-insensitive transport should normalize:", err)
	}
	if _, err := Build(config); err != nil {
		t.Fatal("Hysteria transport normalization must preserve TLS validation:", err)
	}
}

func TestNativeTUNCannotInstallGlobalOutboundRouting(t *testing.T) {
	for _, raw := range []string{
		`{"name":"validation-only","autoOutboundsInterface":"auto"}`,
		`{"name":"validation-only","autoOutboundsInterface":"fixture-sensitive-interface"}`,
		`{"name":"validation-only","autoSystemRoutingTable":["0.0.0.0/0"]}`,
	} {
		err := Validate("tun", "", json.RawMessage(raw), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "global outbound routing is managed") {
			t.Fatal("TUN process-global outbound routing was not rejected")
		}
		if strings.Contains(err.Error(), "fixture-sensitive-interface") {
			t.Fatal("TUN validation echoed the supplied interface")
		}
	}
	settings := json.RawMessage(`{"name":"validation-only","mtu":1500,"gateway":["10.99.0.1/24"],"dns":["10.99.0.2"],"autoOutboundsInterface":"","autoSystemRoutingTable":[]}`)
	if err := Validate("tun", "", settings, nil, nil); err != nil {
		t.Fatal("interface-local TUN settings should remain accepted:", err)
	}
}

func TestNativeWireGuardRejectsMTUAboveReceiverCapacity(t *testing.T) {
	fixture := protocolFixture(t, "wireguard")
	var settings map[string]any
	if err := json.Unmarshal(fixture.Settings, &settings); err != nil {
		t.Fatal(err)
	}
	settings["mtu"] = 8160
	fixture.Settings, _ = json.Marshal(settings)
	if err := Validate(fixture.Protocol, fixture.Listen, fixture.Settings, nil, nil); err != nil {
		t.Fatal("safe MTU limit rejected:", err)
	}
	settings["mtu"] = 8161
	fixture.Settings, _ = json.Marshal(settings)
	if err := Validate(fixture.Protocol, fixture.Listen, fixture.Settings, nil, nil); err == nil {
		t.Fatal("configuration accepted an MTU exceeding the outer receiver")
	}
	if _, err := Build(fixture); err == nil {
		t.Fatal("runtime accepted an MTU exceeding the outer receiver")
	}
}
