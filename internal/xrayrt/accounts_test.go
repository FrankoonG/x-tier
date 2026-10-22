package xrayrt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featureinbound "github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/transport"

	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
)

const (
	testUserEmail = "xtier-user-synthetic"
	testUserID    = "11111111-1111-4111-8111-111111111111"
	oldNodeEmail  = "r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:1"
	oldNodeID     = "22222222-2222-8222-8222-222222222222"
	newNodeEmail  = "r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:2"
	newNodeID     = "33333333-3333-8333-8333-333333333333"
)

type testAccount struct{ email, secret string }

// emailEcho is a default outbound that answers every connection with the
// email Xray authenticated it as, then echoes. It shows which account an
// inbound accepted and whether an established connection is still alive.
type emailEcho struct{}

func (emailEcho) Start() error                         { return nil }
func (emailEcho) Close() error                         { return nil }
func (emailEcho) Tag() string                          { return "email-echo" }
func (emailEcho) SenderSettings() *serial.TypedMessage { return nil }
func (emailEcho) ProxySettings() *serial.TypedMessage  { return nil }
func (emailEcho) Dispatch(ctx context.Context, link *transport.Link) {
	email := ""
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.User != nil {
		email = inbound.User.Email
	}
	line := buf.New()
	_, _ = line.WriteString(email + "\n")
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{line}); err != nil {
		common.Interrupt(link.Reader)
		return
	}
	_ = buf.Copy(link.Reader, link.Writer)
	common.Close(link.Writer)
}

func accountInbound(t *testing.T, protocol, tag, listen string, accounts ...testAccount) *core.InboundHandlerConfig {
	t.Helper()
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	var list []map[string]any
	for _, account := range accounts {
		entry := map[string]any{"email": account.email, "level": 0}
		switch protocol {
		case "vless", "vmess":
			entry["id"] = account.secret
		case "trojan":
			entry["password"] = account.secret
		case "hysteria":
			entry["auth"] = account.secret
		}
		list = append(list, entry)
	}
	settings := map[string]any{"clients": list}
	stream := json.RawMessage(`{"network":"tcp","security":"none"}`)
	switch protocol {
	case "vless":
		settings["decryption"] = "none"
	case "hysteria":
		settings = map[string]any{"version": 2, "users": list}
		certificate, key := testServerCertificate(t)
		stream, _ = json.Marshal(map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 2},
			"tlsSettings": map[string]any{"alpn": []string{"h3"}, "certificates": []map[string]any{{"certificate": strings.Split(string(certificate), "\n"), "key": strings.Split(string(key), "\n")}}}})
	}
	rawSettings, _ := json.Marshal(settings)
	var streamConfig conf.StreamConfig
	if err := json.Unmarshal(stream, &streamConfig); err != nil {
		t.Fatal(err)
	}
	address := &conf.Address{}
	hostJSON, _ := json.Marshal(host)
	if err := address.UnmarshalJSON(hostJSON); err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(rawSettings)
	detour := conf.InboundDetourConfig{Tag: tag, Protocol: protocol, ListenOn: address, PortList: &conf.PortList{Range: []conf.PortRange{{From: uint32(port), To: uint32(port)}}}, Settings: &raw, StreamSetting: &streamConfig}
	built, err := detour.Build()
	if err != nil {
		t.Fatal(err)
	}
	return built
}

var serverCertificate struct {
	once             sync.Once
	certificate, key []byte
}

// testServerCertificate returns one certificate for the whole test binary, so
// two builds of a listener differ only where a test changes them.
func testServerCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	serverCertificate.once.Do(func() {
		serverCertificate.certificate, serverCertificate.key = newServerCertificate(t)
	})
	return serverCertificate.certificate, serverCertificate.key
}

func newServerCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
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

// dialVLESS opens a VLESS connection to address as id through a separate Xray
// client instance and returns it with the server's first line, the email the
// server authenticated, or an error when the server refused the account.
func dialVLESS(t *testing.T, address, id string) (net.Conn, *bufio.Reader, string, error) {
	t.Helper()
	host, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	settings, _ := json.Marshal(map[string]any{"address": host, "port": port, "id": id, "encryption": "none"})
	raw := json.RawMessage(settings)
	outbound, err := (&conf.OutboundDetourConfig{Tag: "client", Protocol: "vless", Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{outbound},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	// The dial context bounds the connection's whole life, not just setup.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 9))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		return conn, nil, "", err
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return conn, reader, "", err
	}
	echo, err := reader.ReadString('\n')
	if err != nil || echo != "hello\n" {
		return conn, reader, "", errors.New("no echo")
	}
	return conn, reader, strings.TrimSuffix(line, "\n"), nil
}

func roundTrip(conn net.Conn, reader *bufio.Reader, payload string) error {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(payload + "\n")); err != nil {
		return err
	}
	got, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if got != payload+"\n" {
		return errors.New("wrong echo")
	}
	return nil
}

func startAccountRuntime(t *testing.T, inbounds ...*core.InboundHandlerConfig) *Runtime {
	t.Helper()
	runtime, err := StartRuntime(context.Background(), StartOptions{DefaultOutbound: emailEcho{}, Inbounds: inbounds})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	return runtime
}

func TestNodeAccountRotationSwapsInPlaceAndKeepsUserConnections(t *testing.T) {
	address := reserveDistinctRuntimeAddresses(t, 1)[0]
	tag := "xtier-inbound/both/b1"
	user := testAccount{testUserEmail, testUserID}
	previous := []*core.InboundHandlerConfig{accountInbound(t, "vless", tag, address, user, testAccount{oldNodeEmail, oldNodeID})}
	runtime := startAccountRuntime(t, previous...)
	before, err := runtime.inbound.GetHandler(context.Background(), tag)
	if err != nil {
		t.Fatal(err)
	}

	userConn, userReader, email, err := dialVLESS(t, address, testUserID)
	if err != nil || email != testUserEmail {
		t.Fatalf("user connection: email %q, %v", email, err)
	}
	nodeConn, nodeReader, email, err := dialVLESS(t, address, oldNodeID)
	if err != nil || email != oldNodeEmail {
		t.Fatalf("old node connection: email %q, %v", email, err)
	}

	next := []*core.InboundHandlerConfig{accountInbound(t, "vless", tag, address, user, testAccount{newNodeEmail, newNodeID})}
	if equivalent, err := EquivalentInbounds(previous, next); err != nil || equivalent {
		t.Fatal("a node account change must still reach ReplaceInbounds")
	}
	retained := RetainedInbounds(previous, next)
	if len(retained) != 1 {
		t.Fatal("a node account change was not retained")
	}
	if err := runtime.ReplaceInbounds(context.Background(), retained); err != nil {
		t.Fatal(err)
	}
	if err := runtime.ReplaceInbounds(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	after, err := runtime.inbound.GetHandler(context.Background(), tag)
	if err != nil || after != before {
		t.Fatal("rotation restarted the listener")
	}

	if err := roundTrip(userConn, userReader, "still-here"); err != nil {
		t.Fatalf("user connection dropped by rotation: %v", err)
	}
	if _, _, _, err := dialVLESS(t, address, oldNodeID); err == nil {
		t.Fatal("old node account still accepted")
	}
	if _, _, email, err := dialVLESS(t, address, newNodeID); err != nil || email != newNodeEmail {
		t.Fatalf("new node account: email %q, %v", email, err)
	}
	if _, _, email, err := dialVLESS(t, address, testUserID); err != nil || email != testUserEmail {
		t.Fatalf("user account after rotation: email %q, %v", email, err)
	}
	// Xray does not re-authenticate an established connection: closing the
	// superseded handle's connections is the data plane's job (12 §12.2).
	if err := roundTrip(nodeConn, nodeReader, "old-session"); err != nil {
		t.Logf("old node connection ended with the swap: %v", err)
	}
	if !bytes.Equal(runtime.inboundWire, mustWire(t, next)) {
		t.Fatal("runtime did not record the new configuration")
	}
}

func mustWire(t *testing.T, configs []*core.InboundHandlerConfig) []byte {
	t.Helper()
	wire, err := canonicalInboundWire(configs)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestAccountSwapCoversEveryNodeProtocol(t *testing.T) {
	for _, protocol := range []string{"vless", "vmess", "trojan", "hysteria"} {
		t.Run(protocol, func(t *testing.T) {
			address := reserveDistinctRuntimeAddresses(t, 1)[0]
			tag := "xtier-inbound/node/" + protocol
			oldNode, newNode := testAccount{oldNodeEmail, oldNodeID}, testAccount{newNodeEmail, newNodeID}
			user := testAccount{testUserEmail, testUserID}
			if protocol == "trojan" || protocol == "hysteria" {
				oldNode.secret, newNode.secret, user.secret = "old-node-password-0123456789", "new-node-password-0123456789", "user-password-0123456789"
			}
			previous := accountInbound(t, protocol, tag, address, user, oldNode)
			next := accountInbound(t, protocol, tag, address, user, newNode)
			if !AccountsInPlace(next) {
				t.Fatal("node protocol not swappable")
			}
			runtime := startAccountRuntime(t, previous)
			before, _ := runtime.inbound.GetHandler(context.Background(), tag)
			if err := runtime.ReplaceInbounds(context.Background(), []*core.InboundHandlerConfig{next}); err != nil {
				t.Fatal(err)
			}
			after, _ := runtime.inbound.GetHandler(context.Background(), tag)
			if after != before {
				t.Fatal("listener restarted")
			}
			manager := after.(proxy.GetInbound).GetInbound().(proxy.UserManager)
			ctx := context.Background()
			if manager.GetUser(ctx, oldNodeEmail) != nil || manager.GetUser(ctx, newNodeEmail) == nil || manager.GetUser(ctx, testUserEmail) == nil {
				t.Fatal("wrong accounts after the swap")
			}
			if protocol == "hysteria" {
				// QUIC authentication reads the proxy's validator itself.
				validator := after.(proxy.GetInbound).GetInbound().(*hysteria.Server).HysteriaInboundValidator()
				if validator.Get(oldNode.secret) != nil || validator.Get(newNode.secret) == nil {
					t.Fatal("transport validator kept the old account")
				}
			}
		})
	}
}

func TestRetainedInboundsSwapsOnlyNodeAccounts(t *testing.T) {
	address := reserveDistinctRuntimeAddresses(t, 2)
	tag := "xtier-inbound/both/b1"
	user := testAccount{testUserEmail, testUserID}
	previous := accountInbound(t, "vless", tag, address[0], user, testAccount{oldNodeEmail, oldNodeID})
	cases := map[string]struct {
		next *core.InboundHandlerConfig
		want bool
	}{
		"node account rotated": {accountInbound(t, "vless", tag, address[0], user, testAccount{newNodeEmail, newNodeID}), true},
		// The key of an epoch was replaced (11 §10.5 rule 6): the listener
		// must stop before the data plane publishes the new table.
		"node account rekeyed": {accountInbound(t, "vless", tag, address[0], user, testAccount{oldNodeEmail, newNodeID}), false},
		"node account added":   {accountInbound(t, "vless", tag, address[0], user, testAccount{oldNodeEmail, oldNodeID}, testAccount{newNodeEmail, newNodeID}), true},
		"user account changed": {accountInbound(t, "vless", tag, address[0], testAccount{testUserEmail, newNodeID}, testAccount{oldNodeEmail, oldNodeID}), false},
		"user account removed": {accountInbound(t, "vless", tag, address[0], testAccount{oldNodeEmail, oldNodeID}), false},
		"listener moved":       {accountInbound(t, "vless", tag, address[1], user, testAccount{newNodeEmail, newNodeID}), false},
		"protocol changed":     {accountInbound(t, "vmess", tag, address[0], user, testAccount{newNodeEmail, newNodeID}), false},
	}
	for name, test := range cases {
		retained := RetainedInbounds([]*core.InboundHandlerConfig{previous}, []*core.InboundHandlerConfig{test.next})
		if (len(retained) == 1) != test.want {
			t.Errorf("%s: retained = %v, want %v", name, len(retained) == 1, test.want)
		}
	}
	if AccountsInPlace(testSOCKSInbound("socks", address[0])) {
		t.Error("SOCKS reported as swappable")
	}
}

// noProxyInboundManager hides the proxy of one handler, so an in-place swap
// cannot reach Xray's account manager and must fall back.
type noProxyInboundManager struct {
	featureinbound.Manager
	tag string
}

type opaqueHandler struct{ featureinbound.Handler }

func (m *noProxyInboundManager) GetHandler(ctx context.Context, tag string) (featureinbound.Handler, error) {
	handler, err := m.Manager.GetHandler(ctx, tag)
	if err == nil && tag == m.tag {
		return opaqueHandler{handler}, nil
	}
	return handler, err
}

func TestFailedAccountSwapRebuildsTheListener(t *testing.T) {
	address := reserveDistinctRuntimeAddresses(t, 1)[0]
	tag := "xtier-inbound/node/n1"
	previous := accountInbound(t, "vless", tag, address, testAccount{oldNodeEmail, oldNodeID})
	runtime := startAccountRuntime(t, previous)
	before, _ := runtime.inbound.GetHandler(context.Background(), tag)
	real := runtime.inbound
	runtime.inbound = &noProxyInboundManager{Manager: real, tag: tag}
	next := accountInbound(t, "vless", tag, address, testAccount{newNodeEmail, newNodeID})
	if err := runtime.ReplaceInbounds(context.Background(), []*core.InboundHandlerConfig{next}); err != nil {
		t.Fatal(err)
	}
	runtime.inbound = real
	after, _ := runtime.inbound.GetHandler(context.Background(), tag)
	if after == before {
		t.Fatal("failed swap kept the old handler")
	}
	if _, _, _, err := dialVLESS(t, address, oldNodeID); err == nil {
		t.Fatal("old node account accepted after the fallback")
	}
	if _, _, email, err := dialVLESS(t, address, newNodeID); err != nil || email != newNodeEmail {
		t.Fatalf("new node account after the fallback: email %q, %v", email, err)
	}
}
