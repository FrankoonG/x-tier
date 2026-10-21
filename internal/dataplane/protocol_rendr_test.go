package dataplane

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport"
)

type meshProtocolFixture struct {
	inbound                  configstore.InboundConfig
	username, password, uuid string
	clientKey, serverPublic  string
	certificate              []byte
}

func meshProtocolKey(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func meshProtocolJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func meshProtocolConfig(t *testing.T, protocol, id, listen, origin string, certificate []byte) meshProtocolFixture {
	t.Helper()
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		t.Fatal(err)
	}
	fixture := meshProtocolFixture{
		username: "matrix-" + id, password: "matrix-password-" + id,
		uuid:        fmt.Sprintf("%x-%x-%x-%x-%x", identity[:4], identity[4:6], identity[6:8], identity[8:10], identity[10:]),
		certificate: certificate,
		inbound:     configstore.InboundConfig{ID: id, Name: id, Protocol: protocol, Purpose: "user", Listen: listen, Enabled: true, ExitPeer: "B", Native: &configstore.NativeInbound{}},
	}
	var settings any
	switch protocol {
	case "socks", "mixed":
		settings = map[string]any{"auth": "password", "accounts": []map[string]string{{"user": fixture.username, "pass": fixture.password}}, "udp": true, "ip": "127.0.0.1"}
	case "http":
		settings = map[string]any{"accounts": []map[string]string{{"user": fixture.username, "pass": fixture.password}}}
	case "vless":
		settings = map[string]any{"clients": []map[string]string{{"id": fixture.uuid, "email": fixture.username}}, "decryption": "none"}
	case "vmess":
		settings = map[string]any{"clients": []map[string]string{{"id": fixture.uuid, "email": fixture.username}}}
	case "trojan":
		settings = map[string]any{"clients": []map[string]string{{"password": fixture.password, "email": fixture.username}}}
	case "shadowsocks":
		settings = map[string]any{"method": "chacha20-ietf-poly1305", "password": fixture.password, "network": "tcp,udp"}
	case "tunnel", "dokodemo-door":
		host, portText, err := net.SplitHostPort(origin)
		if err != nil {
			t.Fatal(err)
		}
		port, _ := strconv.Atoi(portText)
		settings = map[string]any{"address": host, "port": port, "network": "tcp,udp"}
	case "hysteria":
		settings = map[string]any{"version": 2, "users": []map[string]string{{"auth": fixture.password, "email": fixture.username}}}
		fixture.inbound.CertificateID = "mesh-matrix"
		fixture.inbound.Native.StreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}`)
	case "wireguard":
		serverKey, serverPublic := meshProtocolKey(t)
		clientKey, clientPublic := meshProtocolKey(t)
		fixture.clientKey, fixture.serverPublic = clientKey, serverPublic
		settings = map[string]any{"secretKey": serverKey, "address": []string{"10.99.0.1/32"}, "noKernelTun": true, "workers": 1, "peers": []map[string]any{{"publicKey": clientPublic, "allowedIPs": []string{"10.99.0.2/32"}}}}
	default:
		t.Fatal("missing socket protocol fixture")
	}
	fixture.inbound.Native.Settings = meshProtocolJSON(t, settings)
	return fixture
}

// The fixture talks to the actual native protocol. Only tunnel/dokodemo-door
// are plain TCP/UDP forwarders and therefore do not need a proxy client core.
func meshProtocolDial(t *testing.T, fixture meshProtocolFixture, network, target string, wrongAuth bool, ctx context.Context) (net.Conn, func(), error) {
	t.Helper()
	protocol := fixture.inbound.Protocol
	if protocol == "tunnel" || protocol == "dokodemo-door" {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, fixture.inbound.Listen)
		return conn, func() {}, err
	}
	host, portText, err := net.SplitHostPort(fixture.inbound.Listen)
	if err != nil {
		return nil, func() {}, err
	}
	port, _ := strconv.Atoi(portText)
	settings := map[string]any{"address": host, "port": port}
	password := fixture.password
	id := fixture.uuid
	if wrongAuth {
		password += "-wrong"
		id = "17d21a2f-7939-4378-9b85-d17da664b92e"
	}
	actual := protocol
	switch protocol {
	case "socks", "mixed", "http":
		settings["user"], settings["pass"] = fixture.username, password
		if protocol == "mixed" {
			actual = "socks"
		}
	case "vless":
		settings["id"], settings["encryption"] = id, "none"
	case "vmess":
		settings["id"], settings["security"] = id, "auto"
	case "trojan":
		settings["password"] = password
	case "shadowsocks":
		settings["method"], settings["password"] = "chacha20-ietf-poly1305", password
	case "hysteria":
		settings["version"] = 2
	case "wireguard":
		private := fixture.clientKey
		if wrongAuth {
			private, _ = meshProtocolKey(t)
		}
		settings = map[string]any{"secretKey": private, "address": []string{"10.99.0.2/32"}, "noKernelTun": true, "workers": 1, "peers": []map[string]any{{"publicKey": fixture.serverPublic, "endpoint": fixture.inbound.Listen, "allowedIPs": []string{"0.0.0.0/0"}}}}
	}
	raw := meshProtocolJSON(t, settings)
	outbound := conf.OutboundDetourConfig{Protocol: actual, Tag: "matrix-client", Settings: &raw}
	if protocol == "hysteria" {
		hysteria := conf.TransportProtocol("hysteria")
		outbound.StreamSetting = &conf.StreamConfig{Network: &hysteria, Security: "tls", HysteriaSettings: &conf.HysteriaConfig{Version: 2, Auth: password}, TLSSettings: &conf.TLSConfig{ServerName: "node.example", ALPN: conf.NewStringList([]string{"h3"}), DisableSystemRoot: true, Certs: []*conf.TLSCertConfig{{CertStr: strings.Split(string(fixture.certificate), "\n"), Usage: "verify"}}}}
	}
	compiled, err := outbound.Build()
	if err != nil {
		return nil, func() {}, errors.New("matrix client failed to build")
	}
	instance, err := core.New(&core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}, Outbound: []*core.OutboundHandlerConfig{compiled}})
	if err != nil {
		return nil, func() {}, errors.New("matrix client failed to create")
	}
	closeClient := func() {
		if err := instance.Close(); err != nil {
			t.Error("matrix client failed to close")
		}
	}
	if err := instance.Start(); err != nil {
		closeClient()
		return nil, func() {}, errors.New("matrix client failed to start")
	}
	destination, err := xnet.ParseDestination(network + ":" + target)
	if err != nil {
		closeClient()
		return nil, func() {}, err
	}
	conn, err := core.Dial(ctx, instance, destination)
	return conn, closeClient, err
}

func meshProtocolExchange(t *testing.T, fixture meshProtocolFixture, network, target string, wrongAuth bool, timeout time.Duration, payload []byte) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	connection, closeClient, err := meshProtocolDial(t, fixture, network, target, wrongAuth, ctx)
	defer closeClient()
	if err != nil {
		return err
	}
	defer connection.Close()
	completed := make(chan error, 1)
	go func() {
		if network == "udp" {
			completed <- meshPacketExchange(connection, payload)
			return
		}
		response := make([]byte, len(payload))
		start := 0
		if network == "tcp" && len(payload) > 1024 {
			// Xray's pipe may coalesce many small writes into the first read.
			// Complete one small echo before bulk transfer so the native client
			// has already emitted its protocol header. No bytes are omitted.
			if _, err := connection.Write(payload[:1024]); err != nil {
				completed <- err
				return
			}
			if _, err := io.ReadFull(connection, response[:1024]); err != nil {
				completed <- err
				return
			}
			start = 1024
		}
		// Simultaneous read/write avoids a buffering-dependent deadlock when
		// the origin streams a large echo while the client is still writing.
		writeDone := make(chan error, 1)
		go func() {
			// The pinned Trojan client prepends its request header to the first
			// payload buffer. Keep client writes below that buffer's capacity;
			// every protocol still transfers and hashes the full 128 KiB.
			for offset := start; offset < len(payload); {
				end := min(offset+1024, len(payload))
				count, err := connection.Write(payload[offset:end])
				offset += count
				if err != nil {
					writeDone <- err
					return
				}
				if count == 0 {
					writeDone <- io.ErrShortWrite
					return
				}
			}
			writeDone <- nil
		}()
		_, readErr := io.ReadFull(connection, response[start:])
		if readErr != nil {
			_ = connection.Close()
			completed <- readErr
			return
		}
		if err := <-writeDone; err != nil {
			completed <- err
			return
		}
		if sha256.Sum256(response) != sha256.Sum256(payload) {
			completed <- errors.New("protocol echo checksum mismatch")
			return
		}
		completed <- nil
	}()
	select {
	case err := <-completed:
		return err
	case <-ctx.Done():
		_ = connection.Close()
		return ctx.Err()
	}
}

type meshProtocolErrorTracker struct{ err error }

func (tracker *meshProtocolErrorTracker) SubmitError(err error) { tracker.err = err }

func meshProtocolAssertUDPRefusal(t *testing.T, entry *Plane, inbound configstore.InboundConfig, target string) {
	t.Helper()
	destination, err := xnet.ParseDestination("udp:" + target)
	if err != nil {
		t.Fatal(err)
	}
	tracker := new(meshProtocolErrorTracker)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: configstore.InboundRuntimeTag(inbound)})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: destination}})
	ctx = session.TrackedConnectionError(ctx, tracker)
	entry.bridge.Dispatch(ctx, &transport.Link{Reader: buf.NewReader(bytes.NewReader([]byte("packet"))), Writer: buf.Discard})
	if tracker.err == nil {
		t.Fatal("applied native mesh route did not reject UDP without its own grant")
	}
}

// Each row creates two same-protocol listeners, uses real wire clients, and
// counts the Rendr sessions at both ends. No terminal resolver/dialer is mocked.
// Origin sockets use this machine's non-loopback IPv4; no other host is used.
func TestSocketProtocolsThroughRendrMatrix(t *testing.T) {
	var protocols []string
	for _, protocol := range xraynative.Protocols() {
		if protocol.ListenRequired {
			protocols = append(protocols, protocol.Name)
		}
	}
	if len(protocols) != 11 {
		t.Fatalf("socket protocol coverage changed: %d", len(protocols))
	}
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			origin, directPackets := startMeshProtocolOrigins(t)
			var terminal *Plane
			carrierAddresses, err := installMeshProtocolListeners(t, 1, func(addresses []string) error {
				var err error
				terminal, err = Start(context.Background(), terminalConfig(addresses[0]))
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			carrier := carrierAddresses[0]
			t.Cleanup(func() { closePlane(t, terminal) })
			record := newTLSRecord(t, "mesh-matrix")
			certificates := tlsTestSource{"mesh-matrix": record}
			// Generate credentials once. A listener bind collision changes only
			// its reserved endpoints, never replays the row's traffic checks.
			first := meshProtocolConfig(t, protocol, "first", "127.0.0.1:1", origin, []byte(record.CertificatePEM))
			second := meshProtocolConfig(t, protocol, "second", "127.0.0.1:1", origin, []byte(record.CertificatePEM))
			cfg := entryConfig("127.0.0.1:1", carrier)
			var entry *Plane
			_, err = installMeshProtocolListeners(t, 2, func(addresses []string) error {
				first.inbound.Listen, second.inbound.Listen = addresses[0], addresses[1]
				cfg.NodeInbound = []configstore.InboundConfig{first.inbound, second.inbound}
				var err error
				entry, err = StartWithCertificates(context.Background(), cfg, certificates)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := entry.Close(); err != nil {
					var dump bytes.Buffer
					_ = pprof.Lookup("goroutine").WriteTo(&dump, 2)
					t.Errorf("Close: %v; manager=%+v\n%s", err, entry.xray.Status(), dump.String())
				}
			})
			payload := make([]byte, 128<<10)
			for i := range payload {
				payload[i] = byte(i*31 + 17)
			}
			check := func(fixture meshProtocolFixture, stage string, wrongAuth, success bool) {
				t.Helper()
				beforeA, beforeB := entry.Status().Rendr.TotalClient, terminal.Status().Rendr.TotalAccepted
				timeout := 8 * time.Second
				if !success {
					timeout = 1200 * time.Millisecond
				}
				err := meshProtocolExchange(t, fixture, "tcp", origin, wrongAuth, timeout, payload)
				if success && err != nil {
					t.Fatalf("%s: real protocol/Rendr checksum exchange failed: %v", stage, err)
				}
				if !success && err == nil {
					t.Fatalf("%s: rejected connection carried payload", stage)
				}
				afterA, afterB := entry.Status().Rendr.TotalClient, terminal.Status().Rendr.TotalAccepted
				if success && (afterA != beforeA+1 || afterB != beforeB+1) {
					t.Fatalf("%s: missing exact Rendr hop evidence client=%d->%d accepted=%d->%d", stage, beforeA, afterA, beforeB, afterB)
				}
				if !success && (afterA != beforeA || afterB != beforeB) {
					t.Fatalf("%s: rejection entered Rendr client=%d->%d accepted=%d->%d", stage, beforeA, afterA, beforeB, afterB)
				}
			}
			check(first, "first listener", false, true)
			check(second, "second listener", false, true)
			if protocol != "tunnel" && protocol != "dokodemo-door" {
				check(first, "wrong authentication", true, false)
			}
			cfg.Revision++
			cfg.NodeInbound[0].Enabled = false
			if err := entry.Apply(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			check(first, "disabled listener", false, false)
			check(second, "unrelated listener while first disabled", false, true)
			oldFirst := first
			cfg.Revision++
			_, err = installMeshProtocolListeners(t, 1, func(addresses []string) error {
				first.inbound.Listen = addresses[0]
				cfg.NodeInbound[0] = first.inbound
				return entry.Apply(context.Background(), cfg)
			})
			if err != nil {
				t.Fatal(err)
			}
			check(oldFirst, "old listen address", false, false)
			check(first, "restored at new listen address", false, true)
			check(second, "unrelated listener after restoration", false, true)
			beforeA, beforeB := entry.Status().Rendr.TotalClient, terminal.Status().Rendr.TotalAccepted
			meshProtocolAssertUDPRefusal(t, entry, first.inbound, origin)
			if err := meshProtocolExchange(t, first, "udp", origin, false, 900*time.Millisecond, []byte("udp-requires-an-independent-grant")); err == nil {
				t.Fatal("UDP was incorrectly authorized by a TCP grant")
			}
			if entry.Status().Rendr.TotalClient != beforeA || terminal.Status().Rendr.TotalAccepted <= beforeB {
				t.Fatal("missing denied UDP OPEN evidence or unauthorized client session admitted")
			}
			if directPackets.Load() != 0 {
				t.Fatal("rejected mesh UDP fell back to a direct origin socket")
			}
			t.Logf("%s: five 128-KiB checksum exchanges crossed real Rendr; auth/lifecycle/UDP boundaries verified", protocol)
		})
	}
}
