package realmsync

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/proto"

	_ "github.com/xtls/xray-core/proxy/vless/inbound"
)

// testInbound is the inbound ID every test node publishes.
const testInbound = "node-in"

// targetEcho answers each connection with the account Xray authenticated
// and the target the client named, then echoes.
type targetEcho struct{}

func (targetEcho) Start() error                         { return nil }
func (targetEcho) Close() error                         { return nil }
func (targetEcho) Tag() string                          { return "target-echo" }
func (targetEcho) SenderSettings() *serial.TypedMessage { return nil }
func (targetEcho) ProxySettings() *serial.TypedMessage  { return nil }
func (targetEcho) Dispatch(ctx context.Context, link *transport.Link) {
	email, target := "", ""
	if inbound := xsession.InboundFromContext(ctx); inbound != nil && inbound.User != nil {
		email = inbound.User.Email
	}
	if outbounds := xsession.OutboundsFromContext(ctx); len(outbounds) > 0 {
		target = outbounds[len(outbounds)-1].Target.NetAddr()
	}
	line := buf.New()
	_, _ = line.WriteString(email + " " + target + "\n")
	if link.Writer.WriteMultiBuffer(buf.MultiBuffer{line}) != nil {
		common.Interrupt(link.Reader)
		return
	}
	_ = buf.Copy(link.Reader, link.Writer)
	common.Close(link.Writer)
}

func testIdentity(t *testing.T, name string) identity.NodeID {
	t.Helper()
	raw := sha256.Sum256([]byte("dial test " + name))
	seed, err := identity.NewNodeSeed(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return node.NodeID()
}

func testCredential(t *testing.T, node identity.NodeID) realmkey.InboundCredential {
	t.Helper()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	root, err := realmkey.DeriveRoot(key, id, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: testInbound, Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// TestXrayDialerNamesTheReservedTarget dials a real VLESS listener through
// the private instance: the server authenticates the derived account and
// sees the reserved sync target, and a later dial (a new generation) does
// not disturb a connection already open.
func TestXrayDialerNamesTheReservedTarget(t *testing.T) {
	node := testIdentity(t, "server")
	credential := testCredential(t, node)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	host, port, _ := net.SplitHostPort(address)
	var uuid string
	_ = credential.WithUUID(func(value string) error { uuid = value; return nil })
	settings, _ := json.Marshal(map[string]any{"clients": []map[string]any{{"id": uuid, "email": "r:test:m:1"}}, "decryption": "none"})
	raw := json.RawMessage(settings)
	portList := &conf.PortList{}
	if err := json.Unmarshal([]byte(port), portList); err != nil {
		t.Fatal(err)
	}
	listen := &conf.Address{}
	if err := json.Unmarshal([]byte(`"`+host+`"`), listen); err != nil {
		t.Fatal(err)
	}
	inbound, err := (&conf.InboundDetourConfig{Tag: "node-in", Protocol: "vless", ListenOn: listen, PortList: portList, Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := xrayrt.StartRuntime(context.Background(), xrayrt.StartOptions{DefaultOutbound: targetEcho{}, Inbounds: []*core.InboundHandlerConfig{proto.Clone(inbound).(*core.InboundHandlerConfig)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	dialer, err := NewXrayDialer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialer.Close() })
	locator := realmdir.InboundLocator{NodeID: node, InboundID: testInbound, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: address}}, Security: realmdir.LocatorSecurity{Kind: "none"}}
	target := Target{Node: node, Locator: locator, Address: address, Credential: credential}
	open := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := dialer.DialService(ctx, target, "sync")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping\n")); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) != "r:test:m:1 sync.xtier.invalid:1" {
			t.Fatalf("server saw %q", line)
		}
		return conn, reader
	}
	first, firstReader := open()
	open()
	if _, err := first.Write([]byte("again\n")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ping\n", "again\n"} {
		if got, err := firstReader.ReadString('\n'); err != nil || got != want {
			t.Fatalf("first connection after a second dial: %q, %v", got, err)
		}
	}
}

func TestDialRules(t *testing.T) {
	node := testIdentity(t, "server")
	credential := testCredential(t, node)
	tlsLocator := realmdir.InboundLocator{NodeID: node, InboundID: testInbound, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32)}}
	for _, tc := range []struct {
		address string
		kind    string
		ok      bool
	}{
		{"203.0.113.5:443", "tls", true},
		{"10.1.2.3:443", "tls", true},
		{"node.example.com:443", "tls", true},
		{"127.0.0.1:443", "tls", false},
		{"[::1]:443", "tls", false},
		{"169.254.1.1:443", "tls", false},
		{"0.0.0.0:443", "tls", false},
		{"224.0.0.1:443", "tls", false},
		{"127.0.0.1:443", "none", true},
	} {
		locator := tlsLocator
		locator.Security.Kind = tc.kind
		if tc.kind == "none" {
			locator.Security.TLSCertSHA256 = ""
		}
		locator.Locators = []realmdir.Locator{{Address: tc.address}}
		if err := dialableAddress(locator, tc.address); (err == nil) != tc.ok {
			t.Errorf("%s over %s: %v", tc.address, tc.kind, err)
		}
	}
	// An address the locator does not list is never dialled.
	tlsLocator.Locators = []realmdir.Locator{{Address: "203.0.113.5:443"}}
	if dialableAddress(tlsLocator, "203.0.113.6:443") == nil {
		t.Error("an unlisted address was accepted")
	}
	// The outbound pins the server and refuses a credential for another
	// inbound or node.
	built, err := buildPeerOutbound("t", Target{Node: node, Locator: tlsLocator, Address: "203.0.113.5:443", Credential: credential})
	if err != nil || built == nil {
		t.Fatalf("tls outbound: %v", err)
	}
	other := tlsLocator
	other.InboundID = "other-in"
	if _, err := buildPeerOutbound("t", Target{Node: node, Locator: other, Address: "203.0.113.5:443", Credential: credential}); !errors.Is(err, ErrDial) {
		t.Fatalf("credential for another inbound: %v", err)
	}
	plain := tlsLocator
	plain.Security = realmdir.LocatorSecurity{Kind: "none"}
	if _, err := buildPeerOutbound("t", Target{Node: node, Locator: plain, Address: "203.0.113.5:443", Credential: credential}); !errors.Is(err, ErrDial) {
		t.Fatalf("plaintext to a public address: %v", err)
	}
	broken := tlsLocator
	broken.Security.TLSCertSHA256 = ""
	if _, err := buildPeerOutbound("t", Target{Node: node, Locator: broken, Address: "203.0.113.5:443", Credential: credential}); !errors.Is(err, ErrDial) {
		t.Fatalf("tls without a pin: %v", err)
	}
	if ServiceTarget("sync") != "sync.xtier.invalid:1" {
		t.Fatal(ServiceTarget("sync"))
	}
}

// A dial to an address that takes no TCP connection fails at once instead of
// handing back a stream that fails at its first request, so a caller moves
// on to the peer's next address (15 fault/relay-kicked).
func TestXrayDialerRefusesAnAddressThatTakesNoConnection(t *testing.T) {
	node := testIdentity(t, "nobody")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	dialer, err := NewXrayDialer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialer.Close() })
	locator := realmdir.InboundLocator{NodeID: node, InboundID: testInbound, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: address}}, Security: realmdir.LocatorSecurity{Kind: "none"}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialer.DialService(ctx, Target{Node: node, Locator: locator, Address: address, Credential: testCredential(t, node)}, "sync")
	if err == nil {
		_ = conn.Close()
		t.Fatal("a dial to a closed port handed back a stream")
	}
	if !errors.Is(err, ErrDial) {
		t.Fatalf("err = %v, want ErrDial", err)
	}
}
