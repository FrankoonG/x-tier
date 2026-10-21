package xraynative

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
)

func nativeCoreConfig() *core.Config {
	// The pinned freedom handler blocks loopback for encrypted inbound families
	// by default. This fixture grants only its isolated loopback echo target.
	allowLoopback, err := (&conf.FreedomConfig{FinalRules: []*conf.FreedomFinalRuleConfig{{Action: "allow", IP: conf.NewStringList([]string{"127.0.0.1/32"})}}}).Build()
	if err != nil {
		panic("invalid test-only loopback rule")
	}
	return &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}, Outbound: []*core.OutboundHandlerConfig{{Tag: "native-direct", ProxySettings: serial.ToTypedMessage(allowLoopback)}}}
}

func startNativeCore(t *testing.T, config *core.Config) *core.Instance {
	t.Helper()
	instance, err := core.New(config)
	if err != nil {
		t.Fatalf("create native runtime: %v", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		t.Fatalf("start native runtime: %v", err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	})
	return instance
}

func unusedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

func TestNativeProtocolRuntimeStart(t *testing.T) {
	for _, protocol := range Protocols() {
		t.Run(protocol.Name, func(t *testing.T) {
			config := protocolFixture(t, protocol.Name)
			var tunName string
			if protocol.Name == "tun" {
				if runtime.GOOS != "linux" || os.Getenv("XTIER_TEST_PRIVILEGED_NATIVE_TUN") != "1" {
					t.Skip("requires explicit isolated Linux VM TUN test permission")
				}
				tunName = fmt.Sprintf("xtn%d", os.Getpid())
				interfaces, err := net.Interfaces()
				if err != nil {
					t.Fatal("cannot inspect interfaces before TUN test")
				}
				for _, iface := range interfaces {
					if iface.Name == tunName {
						t.Fatal("test interface name is already occupied")
					}
				}
				if _, err := net.InterfaceByName(tunName); err == nil {
					t.Fatal("test interface appeared before creation")
				}
				t.Cleanup(func() {
					deadline := time.Now().Add(2 * time.Second)
					for {
						interfaces, err := net.Interfaces()
						if err != nil {
							t.Error("cannot verify TUN cleanup")
							return
						}
						found := false
						for _, iface := range interfaces {
							if iface.Name == tunName {
								found = true
							}
						}
						if !found {
							return
						}
						if time.Now().After(deadline) {
							t.Error("native core close left its TUN interface behind")
							return
						}
						time.Sleep(20 * time.Millisecond)
					}
				})
				config.Settings = json.RawMessage(fmt.Sprintf(`{"name":%q,"mtu":1500,"gateway":[],"dns":[]}`, tunName))
			} else {
				config.Listen = unusedAddress(t)
			}
			handler, err := Build(config)
			if err != nil {
				t.Fatal(err)
			}
			coreConfig := nativeCoreConfig()
			coreConfig.Inbound = []*core.InboundHandlerConfig{handler}
			_ = startNativeCore(t, coreConfig)
			if tunName != "" {
				if _, err := net.InterfaceByName(tunName); err != nil {
					t.Fatal("TUN did not create its interface")
				}
			}
		})
	}
}

func echoOrigin(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return listener.Addr().String()
}

func clientOutbound(t *testing.T, protocol, address string, certificate []byte) *core.OutboundHandlerConfig {
	t.Helper()
	host, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	settings := map[string]any{"address": host, "port": port}
	actual := protocol
	switch protocol {
	case "socks", "mixed", "http":
		settings["user"], settings["pass"] = "fixture-user", "fixture-password"
		if protocol == "mixed" {
			actual = "socks"
		}
	case "vless":
		settings["id"], settings["encryption"] = fixtureUUID, "none"
	case "vmess":
		settings["id"], settings["security"] = fixtureUUID, "auto"
	case "trojan":
		settings["password"] = "fixture-password"
	case "shadowsocks":
		settings["method"], settings["password"] = "chacha20-ietf-poly1305", "fixture-password"
	case "hysteria":
		settings["version"] = 2
	default:
		t.Fatal("no native paired client fixture")
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	message := json.RawMessage(raw)
	outbound := conf.OutboundDetourConfig{Protocol: actual, Tag: "paired-client", Settings: &message}
	if protocol == "hysteria" {
		network := conf.TransportProtocol("hysteria")
		outbound.StreamSetting = &conf.StreamConfig{Network: &network, Security: "tls", HysteriaSettings: &conf.HysteriaConfig{Version: 2, Auth: "fixture-password"}, TLSSettings: &conf.TLSConfig{ALPN: conf.NewStringList([]string{"h3"}), ServerName: "localhost", DisableSystemRoot: true, Certs: []*conf.TLSCertConfig{{CertStr: strings.Split(string(certificate), "\n"), Usage: "verify"}}}}
	}
	compiled, err := outbound.Build()
	if err != nil {
		t.Fatal("paired client did not compile")
	}
	return compiled
}

// Real protocol negotiation and application bytes between two Xray cores in
// one process/kernel. This is not a two-host or privilege-isolation claim.
func TestNativeProtocolsCarryTCPBytes(t *testing.T) {
	for _, protocol := range []string{"socks", "mixed", "http", "vless", "vmess", "trojan", "shadowsocks", "hysteria"} {
		t.Run(protocol, func(t *testing.T) {
			origin := echoOrigin(t)
			server := protocolFixture(t, protocol)
			server.Listen = unusedAddress(t)
			handler, err := Build(server)
			if err != nil {
				t.Fatal(err)
			}
			serverCore := nativeCoreConfig()
			serverCore.Inbound = []*core.InboundHandlerConfig{handler}
			startNativeCore(t, serverCore)
			clientCore := nativeCoreConfig()
			clientCore.Outbound = []*core.OutboundHandlerConfig{clientOutbound(t, protocol, server.Listen, server.TLSCertificate)}
			client := startNativeCore(t, clientCore)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			destination, err := xnet.ParseDestination("tcp:" + origin)
			if err != nil {
				t.Fatal(err)
			}
			connection, err := core.Dial(ctx, client, destination)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			payload := bytes.Repeat([]byte("native-inbound-byte-test\x00"), 64)
			completed := make(chan error, 1)
			go func() {
				if _, err := connection.Write(payload); err != nil {
					completed <- err
					return
				}
				response := make([]byte, len(payload))
				_, err := io.ReadFull(connection, response)
				if err == nil && !bytes.Equal(payload, response) {
					err = fmt.Errorf("payload mismatch")
				}
				completed <- err
			}()
			select {
			case err := <-completed:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				_ = connection.Close()
				t.Fatal("native protocol exchange timed out")
			}
		})
	}
}

func TestNativeWireGuardCarriesTCPBytes(t *testing.T) {
	origin := echoOrigin(t)
	serverPrivate, serverPublic := wireguardKey(t)
	clientPrivate, clientPublic := wireguardKey(t)
	server := Config{Protocol: "wireguard", Listen: unusedAddress(t), Tag: "native-wireguard"}
	server.Settings, _ = json.Marshal(map[string]any{
		"secretKey": serverPrivate, "address": []string{"10.99.0.1/32"}, "noKernelTun": true, "workers": 1,
		"peers": []map[string]any{{"publicKey": clientPublic, "allowedIPs": []string{"10.99.0.2/32"}}},
	})
	handler, err := Build(server)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := nativeCoreConfig()
	serverConfig.Inbound = []*core.InboundHandlerConfig{handler}
	// gVisor rejects loopback packet destinations as martian traffic. Route a
	// documentation-only address inside the encrypted tunnel and rewrite it to
	// the local fixture before any host dial. No traffic leaves loopback.
	redirect, err := (&conf.FreedomConfig{Redirect: origin, FinalRules: []*conf.FreedomFinalRuleConfig{{Action: "allow", IP: conf.NewStringList([]string{"127.0.0.1/32"})}}}).Build()
	if err != nil {
		t.Fatal("invalid fixture redirect")
	}
	serverConfig.Outbound[0].ProxySettings = serial.ToTypedMessage(redirect)
	startNativeCore(t, serverConfig)
	clientSettings, _ := json.Marshal(map[string]any{
		"secretKey": clientPrivate, "address": []string{"10.99.0.2/32"}, "noKernelTun": true, "workers": 1,
		"peers": []map[string]any{{"publicKey": serverPublic, "allowedIPs": []string{"0.0.0.0/0"}, "endpoint": server.Listen}},
	})
	raw := json.RawMessage(clientSettings)
	outbound, err := (&conf.OutboundDetourConfig{Protocol: "wireguard", Tag: "paired-wireguard", Settings: &raw}).Build()
	if err != nil {
		t.Fatal("paired WireGuard client failed to build")
	}
	clientConfig := nativeCoreConfig()
	clientConfig.Outbound = []*core.OutboundHandlerConfig{outbound}
	client := startNativeCore(t, clientConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	destination, err := xnet.ParseDestination("tcp:203.0.113.9:8080")
	if err != nil {
		t.Fatal(err)
	}
	connection, err := core.Dial(ctx, client, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	completed := make(chan error, 1)
	go func() {
		payload := []byte("wireguard-native-inbound-test")
		if _, err := connection.Write(payload); err != nil {
			completed <- err
			return
		}
		response := make([]byte, len(payload))
		_, err := io.ReadFull(connection, response)
		if err == nil && !bytes.Equal(payload, response) {
			err = fmt.Errorf("payload mismatch")
		}
		completed <- err
	}()
	select {
	case err := <-completed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		_ = connection.Close()
		t.Fatal("WireGuard protocol exchange timed out")
	}
}
