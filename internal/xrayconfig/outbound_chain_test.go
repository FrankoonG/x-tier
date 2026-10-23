package xrayconfig

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/transport"
)

// A hand-written path through a relay compiles to a chain: the relay's
// outbound dialled directly with this node's account for the relay, and
// the terminal's outbound nested inside it with this node's account for
// the terminal (13 §6.1).
func TestChainedPathNestsTheTerminalInsideTheRelay(t *testing.T) {
	f := newRouteFixture(t)
	f.setPaths([]identity.NodeID{f.c, f.b})
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || len(outbounds) != 2 || len(binding.Lanes) != 1 {
		t.Fatalf("binding=%+v outbounds=%d", binding, len(outbounds))
	}
	outer, inner := outbounds[0], outbounds[1]
	if outer.Tag != chainHopTag(binding.OutboundTag, 0) || inner.Tag != binding.OutboundTag || binding.Lanes[0].OutboundTag != inner.Tag ||
		binding.Lanes[0].EntryNodeID != f.c.String() {
		t.Fatalf("tags: outer %q inner %q lane %+v", outer.Tag, inner.Tag, binding.Lanes[0])
	}
	if xraycarrierprofile.DialerProxy(inner) != outer.Tag || xraycarrierprofile.DialerProxy(outer) != "" {
		t.Fatalf("dialer proxies: inner %q outer %q", xraycarrierprofile.DialerProxy(inner), xraycarrierprofile.DialerProxy(outer))
	}
	message, err := outer.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	account, err := message.(*trojan.ClientConfig).Server.User.Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if account.(*trojan.Account).Password != expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.c, InboundID: "edge", Protocol: realmkey.ProtocolTrojan}) {
		t.Fatal("the relay's outbound does not use this node's account for the relay")
	}
	address, port, id := vlessUser(t, inner)
	if address != "203.0.113.7" || port != 443 ||
		id != expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.b, InboundID: "node-main", Protocol: realmkey.ProtocolVLESS}) {
		t.Fatalf("the terminal's outbound dials %s:%d or with another account", address, port)
	}
	hops := binding.Plan.Paths[0].Hops
	if hops[0].Shape != route.ShapeDirect || hops[1].Shape != ShapeNested {
		t.Fatalf("shapes: %q %q", hops[0].Shape, hops[1].Shape)
	}
	encoded, err := json.Marshal(binding)
	if err != nil || !bytes.Contains(encoded, []byte(`"shape":"nested"`)) {
		t.Fatalf("explain does not show the nested hop: %s", encoded)
	}

	// A change to the relay's record retires the route's sessions too.
	f.members[2].Inbounds[0].Security.TLSCertSHA256 = strings.Repeat("cd", 32)
	_, repinned := f.compile(t)
	if repinned.State != RouteStateReady || repinned.SecurityDigest == binding.SecurityDigest {
		t.Fatal("a new pin on the relay kept the route's sessions")
	}
}

func TestChainOfThreeNestsEachHopInTheOneBefore(t *testing.T) {
	f := newRouteFixture(t)
	d := routeNode(t, 34)
	f.members = append(f.members, routeMember(d, f.realm, f.epoch, true, trojanLocator(d, "edge-d", "198.51.100.4:8443")))
	f.setPaths([]identity.NodeID{f.c, d, f.b})
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || len(outbounds) != 3 {
		t.Fatalf("binding=%+v", binding)
	}
	for index, outbound := range outbounds {
		want := ""
		if index > 0 {
			want = outbounds[index-1].Tag
		}
		if xraycarrierprofile.DialerProxy(outbound) != want {
			t.Fatalf("hop %d dials through %q, want %q", index, xraycarrierprofile.DialerProxy(outbound), want)
		}
	}
	if outbounds[2].Tag != binding.OutboundTag {
		t.Fatal("the lane does not dial the terminal's outbound")
	}
}

func TestNestedHopNeedsAPinnedTCPInbound(t *testing.T) {
	quic := func(node identity.NodeID, id string, addresses ...string) realmdir.InboundLocator {
		locator := trojanLocator(node, id, addresses...)
		locator.Protocol, locator.Transport = "hysteria2", realmdir.LocatorTransport{Type: "quic"}
		return locator
	}
	t.Run("only QUIC", func(t *testing.T) {
		f := newRouteFixture(t)
		f.members[1].Inbounds = []realmdir.InboundLocator{quic(f.b, "quic", "203.0.113.7:443")}
		f.setPaths([]identity.NodeID{f.c, f.b})
		outbounds, binding := f.compile(t)
		if binding.State != RouteStateUnavailable || binding.Error == nil || binding.Error.Code != route.CodeHopNoUsableInbound ||
			binding.Error.NodeID != f.b.String() || len(outbounds) != 1 {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("plaintext", func(t *testing.T) {
		f := newRouteFixture(t)
		plain := trojanLocator(f.b, "plain", "10.20.0.7:8443")
		plain.Security = realmdir.LocatorSecurity{Kind: "none"}
		f.members[1].Inbounds = []realmdir.InboundLocator{plain}
		f.setPaths([]identity.NodeID{f.c, f.b})
		_, binding := f.compile(t)
		if binding.State != RouteStateUnavailable || binding.Error == nil || binding.Error.Code != route.CodeHopNoUsableInbound {
			t.Fatalf("binding=%+v", binding)
		}
		// The same terminal straight away is usable: it is an isolated test
		// endpoint, and nothing relays it.
		f.setPaths([]identity.NodeID{f.b})
		if _, direct := f.compile(t); direct.State != RouteStateReady {
			t.Fatalf("direct binding=%+v", direct)
		}
	})
	t.Run("QUIC first, TLS beside it", func(t *testing.T) {
		f := newRouteFixture(t)
		// The planner prefers the public QUIC address; nesting moves the
		// hop to the private TLS inbound.
		f.members[1].Inbounds = []realmdir.InboundLocator{quic(f.b, "a-quic", "203.0.113.7:443"), trojanLocator(f.b, "z-tls", "10.0.0.7:8443")}
		f.setPaths([]identity.NodeID{f.c, f.b})
		_, binding := f.compile(t)
		if binding.State != RouteStateReady {
			t.Fatalf("binding=%+v", binding)
		}
		if hop := binding.Plan.Paths[0].Hops[1]; hop.InboundID != "z-tls" || hop.Address != "10.0.0.7:8443" || hop.Protocol != "trojan" {
			t.Fatalf("nested hop = %+v", hop)
		}
	})
}

// End to end on real Xray: this node's chain reaches the terminal through a
// relay that dials what the outer stream names, and the relay only ever
// sees the terminal's TLS.

type tlsMaterial struct {
	certificatePEM, keyPEM, pin string
}

func newTLSMaterial(t *testing.T) tlsMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "node.example"},
		DNSNames: []string{"node.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tlsMaterial{certificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})), pin: hex.EncodeToString(sum[:])}
}

// relayRecorder is a relay's dispatch for a nested dial: it dials the
// target the outer stream names and records that target and every byte it
// carries towards it.
type relayRecorder struct {
	mu      sync.Mutex
	targets []string
	carried bytes.Buffer
}

func (*relayRecorder) Start() error                         { return nil }
func (*relayRecorder) Close() error                         { return nil }
func (*relayRecorder) Tag() string                          { return "relay-recorder" }
func (*relayRecorder) SenderSettings() *serial.TypedMessage { return nil }
func (*relayRecorder) ProxySettings() *serial.TypedMessage  { return nil }
func (r *relayRecorder) Dispatch(ctx context.Context, link *transport.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	target := outbounds[len(outbounds)-1].Target
	r.mu.Lock()
	r.targets = append(r.targets, target.NetAddr())
	r.mu.Unlock()
	conn := cnc.NewConnection(cnc.ConnectionInputMulti(link.Writer), cnc.ConnectionOutputMulti(link.Reader))
	defer conn.Close()
	upstream, err := net.DialTimeout("tcp", target.NetAddr(), 3*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(conn, upstream)
		close(done)
	}()
	_, _ = io.Copy(upstream, io.TeeReader(conn, lockedWriter{r}))
	<-done
}

type lockedWriter struct{ r *relayRecorder }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.r.mu.Lock()
	defer w.r.mu.Unlock()
	return w.r.carried.Write(p)
}

func startNodeInbound(t *testing.T, address netip.AddrPort, account, email string, material tlsMaterial, handler featureoutbound.Handler) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"tag": "node", "protocol": "vless", "listen": address.Addr().String(), "port": address.Port(),
		"settings": map[string]any{"clients": []map[string]any{{"id": account, "email": email}}, "decryption": "none"},
		"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"minVersion": "1.3",
			"certificates": []map[string]any{{"certificate": strings.Split(strings.TrimSpace(material.certificatePEM), "\n"),
				"key": strings.Split(strings.TrimSpace(material.keyPEM), "\n")}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var detour conf.InboundDetourConfig
	if err := json.Unmarshal(raw, &detour); err != nil {
		t.Fatal(err)
	}
	built, err := detour.Build()
	if err != nil {
		t.Fatal(err)
	}
	options := xrayrt.StartOptions{Inbounds: []*core.InboundHandlerConfig{built}, DefaultOutbound: handler}
	runtime, err := xrayrt.StartRuntime(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
}

func chainHostAddress(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip("no interface addresses")
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			continue
		}
		if ip := prefix.Addr(); ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && ip.IsGlobalUnicast() {
			return ip
		}
	}
	t.Skip("this host has no non-loopback IPv4 address; published loopback addresses are never dialled")
	return netip.Addr{}
}

func chainFreePort(t *testing.T, ip netip.Addr) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %s", ip)
	}
	defer listener.Close()
	return netip.MustParseAddrPort(listener.Addr().String())
}

func vlessTLSLocator(node identity.NodeID, id string, address netip.AddrPort, pin string) realmdir.InboundLocator {
	return realmdir.InboundLocator{NodeID: node, InboundID: id, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: address.String()}},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: pin, TLSServerName: "node.example"}}
}

func TestChainedPathCarriesTheTerminalsTLSThroughTheRelay(t *testing.T) {
	ip := chainHostAddress(t)
	relayAddress, terminalAddress := chainFreePort(t, ip), chainFreePort(t, ip)
	f := newRouteFixture(t)
	relayTLS, terminalTLS := newTLSMaterial(t), newTLSMaterial(t)
	f.members[2].Inbounds = []realmdir.InboundLocator{vlessTLSLocator(f.c, "r-main", relayAddress, relayTLS.pin)}
	f.members[1].Inbounds = []realmdir.InboundLocator{vlessTLSLocator(f.b, "t-main", terminalAddress, terminalTLS.pin)}
	f.setPaths([]identity.NodeID{f.c, f.b})
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || len(outbounds) != 2 {
		t.Fatalf("binding=%+v", binding)
	}
	relay := &relayRecorder{}
	startNodeInbound(t, relayAddress, expectedAccount(t, f.key, f.realm, f.epoch,
		realmkey.InboundTarget{Node: f.c, InboundID: "r-main", Protocol: realmkey.ProtocolVLESS}), "outer@relay", relayTLS, relay)
	startNodeInbound(t, terminalAddress, expectedAccount(t, f.key, f.realm, f.epoch,
		realmkey.InboundTarget{Node: f.b, InboundID: "t-main", Protocol: realmkey.ProtocolVLESS}), "inner@terminal", terminalTLS, authenticatedEcho{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	runtime, err := xrayrt.StartRuntime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	generation, err := xrayrt.NewGenerationConfig(outbounds)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Apply(ctx, generation); err != nil {
		t.Fatal(err)
	}
	conn, err := runtime.Dial(ctx, binding.OutboundTag, "carrier.xtier.invalid:1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	const secret = "inner-plaintext-7f3a9c"
	if _, err := conn.Write([]byte(secret + "\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	email, err := reader.ReadString('\n')
	if err != nil || email != "inner@terminal\n" {
		t.Fatalf("the terminal authenticated %q (%v), want this node's account for it", email, err)
	}
	if echo, err := reader.ReadString('\n'); err != nil || echo != secret+"\n" {
		t.Fatalf("echo %q %v", echo, err)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if len(relay.targets) != 1 || relay.targets[0] != terminalAddress.String() {
		t.Fatalf("the relay dialled %v, want only the terminal's inbound %s", relay.targets, terminalAddress)
	}
	if relay.carried.Len() == 0 || bytes.Contains(relay.carried.Bytes(), []byte(secret)) ||
		bytes.Contains(relay.carried.Bytes(), []byte("carrier.xtier.invalid")) {
		t.Fatal("the relay saw the inner stream in plaintext")
	}
}
