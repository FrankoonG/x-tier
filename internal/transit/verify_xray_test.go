package transit_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport"

	_ "github.com/xtls/xray-core/proxy/vless/inbound"
)

// syncAnswer stands in for a node's realm service: it answers the first
// request of every authenticated stream with the answer the sync service
// gives a probe, and counts the streams that reached it.
type syncAnswer struct{ reached *atomic.Int32 }

func (syncAnswer) Start() error                         { return nil }
func (syncAnswer) Close() error                         { return nil }
func (syncAnswer) Tag() string                          { return "sync-answer" }
func (syncAnswer) SenderSettings() *serial.TypedMessage { return nil }
func (syncAnswer) ProxySettings() *serial.TypedMessage  { return nil }
func (a syncAnswer) Dispatch(_ context.Context, link *transport.Link) {
	a.reached.Add(1)
	if _, err := link.Reader.ReadMultiBuffer(); err != nil {
		common.Interrupt(link.Writer)
		return
	}
	answer := buf.New()
	_, _ = answer.WriteString("HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n" + transit.ProbeAnswerBody)
	_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{answer})
	common.Close(link.Writer)
	common.Interrupt(link.Reader)
}

func nodeID(t *testing.T, tag byte) identity.NodeID {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{tag}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.NodeID()
}

// hostAddress is a non-loopback address of this host: the relay rule never
// dials loopback, and the realm dialer refuses it for pinned inbounds.
func hostAddress(t *testing.T) netip.Addr {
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
		ip := prefix.Addr()
		if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && (ip.IsPrivate() || ip.IsGlobalUnicast()) {
			return ip
		}
	}
	t.Skip("this host has no non-loopback IPv4 address")
	return netip.Addr{}
}

func selfSigned(t *testing.T) (certificatePEM, keyPEM, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t.xtier.test"}, DNSNames: []string{"t.xtier.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: rawKey})), hex.EncodeToString(sum[:])
}

// startTarget runs t's node inbound: VLESS over TLS 1.3 with the given
// certificate, accepting only account.
func startTarget(t *testing.T, address netip.AddrPort, account, certificatePEM, keyPEM string, reached *atomic.Int32) {
	t.Helper()
	inbound, err := json.Marshal(map[string]any{
		"tag": "node", "protocol": "vless", "listen": address.Addr().String(), "port": address.Port(),
		"settings": map[string]any{"clients": []map[string]any{{"id": account, "email": "r:probe"}}, "decryption": "none"},
		"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"minVersion": "1.3",
			"certificates": []map[string]any{{"certificate": strings.Split(strings.TrimSpace(certificatePEM), "\n"),
				"key": strings.Split(strings.TrimSpace(keyPEM), "\n")}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var detour conf.InboundDetourConfig
	if err := json.Unmarshal(inbound, &detour); err != nil {
		t.Fatal(err)
	}
	built, err := detour.Build()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := xrayrt.StartRuntime(context.Background(), xrayrt.StartOptions{DefaultOutbound: syncAnswer{reached: reached}, Inbounds: []*core.InboundHandlerConfig{built}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
}

func freePort(t *testing.T, ip netip.Addr) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %s", ip)
	}
	defer listener.Close()
	return netip.MustParseAddrPort(listener.Addr().String())
}

// The relay's proof on real Xray (13 §5.4 rule 3): its own credential and
// the target's pinned certificate make the probe; a wrong pin or an
// account the target does not hold leaves the address unverified.
func TestVerifierProvesATargetOverRealXray(t *testing.T) {
	ip := hostAddress(t)
	address := freePort(t, ip)
	relay, target := nodeID(t, 41), nodeID(t, 42)
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := realmkey.NewKeyRing()
	if err := keys.Install(id, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	root, err := realmkey.DeriveRoot(key, id, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: target, InboundID: "t-main", Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	var account string
	_ = credential.WithAccount(func(text string) error { account = text; return nil })
	certificatePEM, keyPEM, pin := selfSigned(t)
	var reached atomic.Int32
	startTarget(t, address, account, certificatePEM, keyPEM, &reached)

	dialer, err := realmsync.NewXrayDialer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialer.Close() })
	probe := transit.ChannelProber(func(ctx context.Context, probe transit.Probe, service string) (net.Conn, error) {
		return dialer.DialService(ctx, realmsync.Target{Node: probe.Node, Locator: probe.Locator, Address: probe.Address, Credential: probe.Credential}, service)
	})
	locator := func(pin string) realmdir.InboundLocator {
		return realmdir.InboundLocator{NodeID: target, InboundID: "t-main", Purpose: "node", Protocol: "vless",
			Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
			Locators: []realmdir.Locator{{Address: address.String()}},
			Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: pin, TLSServerName: "t.xtier.test"}}
	}
	var snapshot atomic.Pointer[transit.Snapshot]
	publish := func(inbound realmdir.InboundLocator) {
		members := []realmdir.Member{}
		for _, node := range []identity.NodeID{relay, target} {
			m := realmdir.Member{Node: node, Realm: id, ProfileEpoch: realm.FirstEpoch,
				Profile: &realmdir.MemberProfile{NodeID: node, DisplayName: "n", Software: realmdir.Software{Rendr: "2.0.0"}}}
			if node == target {
				m.Inbounds = []realmdir.InboundLocator{inbound}
			}
			members = append(members, m)
		}
		view := realmdir.View{Self: id, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id),
			Realms: []realm.TreeRealm{{ID: id, Epoch: realm.FirstEpoch, Members: []identity.NodeID{relay, target}}}},
			Realms: []realmdir.RealmView{{ID: id, Epoch: realm.FirstEpoch, Held: true, Members: members}}}
		snapshot.Store(&transit.Snapshot{Self: relay, Trees: []realmdir.View{view}, Keys: keys})
	}
	verifier, err := transit.NewVerifier(transit.Config{Snapshot: snapshot.Load, Probe: probe,
		// The target runs on this host; only for this test is that not the relay's own address.
		LocalAddresses: func() []netip.Addr { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	principal := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	ctx := context.Background()

	publish(locator(strings.Repeat("00", 32)))
	if _, err := verifier.VerifyAddress(ctx, principal, ip.String(), address.Port(), transit.NetworkTCP); !errors.Is(err, transit.ErrTargetUnverified) {
		t.Fatalf("wrong pin: %v", err)
	}
	if reached.Load() != 0 {
		t.Fatal("a probe with the wrong pin reached the target's service")
	}

	publish(locator(pin))
	verified, err := verifier.VerifyAddress(ctx, principal, ip.String(), address.Port(), transit.NetworkTCP)
	if err != nil {
		t.Fatalf("right pin and account: %v", err)
	}
	if verified.Dial != address || reached.Load() != 1 {
		t.Fatalf("verified %+v, streams reached %d", verified, reached.Load())
	}

	// The same inbound under another node's name: the relay's account for
	// that node is not one the inbound holds.
	impostor := nodeID(t, 43)
	forged := locator(pin)
	forged.NodeID = impostor
	members := snapshot.Load().Trees[0]
	members.Realms[0].Members = append(members.Realms[0].Members, realmdir.Member{Node: impostor, Realm: id, ProfileEpoch: realm.FirstEpoch,
		Profile: &realmdir.MemberProfile{NodeID: impostor, DisplayName: "i", Software: realmdir.Software{Rendr: "2.0.0"}}, Inbounds: []realmdir.InboundLocator{forged}})
	members.Realms[0].Members[1].Inbounds = nil
	members.Tree.Realms[0].Members = append(members.Tree.Realms[0].Members, impostor)
	snapshot.Store(&transit.Snapshot{Self: relay, Trees: []realmdir.View{members}, Keys: keys})
	if _, err := verifier.VerifyLocator(ctx, principal, transit.Target{Node: impostor, InboundID: "t-main", Address: address.String()}, transit.NetworkTCP); !errors.Is(err, transit.ErrTargetUnverified) {
		t.Fatalf("an inbound claimed by another node: %v", err)
	}
	if reached.Load() != 1 {
		t.Fatalf("a probe with an account the inbound does not hold reached its service (%d)", reached.Load())
	}
}

// An ordinary HTTPS server is not a node inbound, even when the record
// pins its certificate (13 §5.4 rule 3). Trojan has no answer of its own, so
// whatever the server says reaches the probe: a server that answers the
// probe's bytes with any HTTP error must not count as the target's realm
// service. Otherwise a member that knows the certificate hash of a service
// in the relay's network publishes that address as its inbound and the
// relay forwards into its network.
func TestVerifierRefusesAPlainHTTPSServerPinnedAsATrojanInbound(t *testing.T) {
	ip := hostAddress(t)
	relay, target := nodeID(t, 51), nodeID(t, 52)
	certificatePEM, keyPEM, pin := selfSigned(t)
	certificate, err := tls.X509KeyPair([]byte(certificatePEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp4", net.JoinHostPort(ip.String(), "0"), &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Skipf("cannot listen on %s", ip)
	}
	var served atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		http.Error(w, "internal service", http.StatusForbidden)
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	address := netip.MustParseAddrPort(listener.Addr().String())

	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := realmkey.NewKeyRing()
	if err := keys.Install(id, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	dialer, err := realmsync.NewXrayDialer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialer.Close() })
	probe := transit.ChannelProber(func(ctx context.Context, probe transit.Probe, service string) (net.Conn, error) {
		return dialer.DialService(ctx, realmsync.Target{Node: probe.Node, Locator: probe.Locator, Address: probe.Address, Credential: probe.Credential}, service)
	})
	inbound := realmdir.InboundLocator{NodeID: target, InboundID: "t-main", Purpose: "node", Protocol: "trojan",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: address.String()}},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: pin, TLSServerName: "t.xtier.test"}}
	members := []realmdir.Member{}
	for _, node := range []identity.NodeID{relay, target} {
		m := realmdir.Member{Node: node, Realm: id, ProfileEpoch: realm.FirstEpoch,
			Profile: &realmdir.MemberProfile{NodeID: node, DisplayName: "n", Software: realmdir.Software{Rendr: "2.0.0"}}}
		if node == target {
			m.Inbounds = []realmdir.InboundLocator{inbound}
		}
		members = append(members, m)
	}
	view := realmdir.View{Self: id, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id),
		Realms: []realm.TreeRealm{{ID: id, Epoch: realm.FirstEpoch, Members: []identity.NodeID{relay, target}}}},
		Realms: []realmdir.RealmView{{ID: id, Epoch: realm.FirstEpoch, Held: true, Members: members}}}
	snapshot := &transit.Snapshot{Self: relay, Trees: []realmdir.View{view}, Keys: keys}
	verifier, err := transit.NewVerifier(transit.Config{Snapshot: func() *transit.Snapshot { return snapshot },
		Probe: probe, LocalAddresses: func() []netip.Addr { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	principal := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	if _, err := verifier.VerifyAddress(context.Background(), principal, ip.String(), address.Port(), transit.NetworkTCP); !errors.Is(err, transit.ErrTargetUnverified) {
		t.Fatalf("an HTTPS server pinned as a Trojan inbound: %v (requests served %d)", err, served.Load())
	}
}
