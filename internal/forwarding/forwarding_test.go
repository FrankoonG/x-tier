package forwarding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

type memoryJournal struct {
	mu   sync.Mutex
	raw  []byte
	fail bool
}

func (m *memoryJournal) Load(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.raw), nil
}
func (m *memoryJournal) Save(_ context.Context, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return ErrJournal
	}
	m.raw = bytes.Clone(raw)
	return nil
}

// testRealm is a fixed canonical realm ID.
const testRealm realm.RealmID = "realm-aaaaaaaaaaaaaaaaaaaaaaaaaa"

func testPrincipal() realm.Principal {
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(testRealm), Realm: testRealm, Epoch: 3, Tier: realm.TierFullControl}
}

func testSpec(t *testing.T, protocol Protocol) Spec {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{ID: "lease-one", RealmID: testRealm, Principal: testPrincipal(), Epoch: 3, TargetNode: root.NodeID(), TargetInboundID: "node-entry", Protocol: protocol, Listen: netip.MustParseAddrPort("127.0.0.1:34101"), SourceIP: netip.MustParseAddr("127.0.0.1"), Ingress: IngressFilter{Prefix: netip.MustParsePrefix("127.0.0.1/32")}, ExpiresAt: time.Now().UTC().Add(time.Minute), Limits: Limits{MaxBytes: 1 << 20, ByteRate: 1 << 20, PacketRate: 1000, OpenRate: 10, MaxFlows: 4, IdleTimeout: MinIdleTimeout, MaxDatagram: 1200, AmplificationFactor: 1}}
	setTarget(&spec, netip.MustParseAddrPort("127.0.0.1:34102"))
	return spec
}

// setTarget points a spec at target, as published.
func setTarget(spec *Spec, target netip.AddrPort) {
	spec.Target, spec.TargetLocatorID = target, target.String()
}
func testAuthority(revocation context.Context) Authorizer {
	return func(ctx context.Context, s Spec, _ Phase) (Evidence, error) {
		if ctx.Err() != nil {
			return Evidence{}, ctx.Err()
		}
		return Evidence{ScopeDigest: ScopeDigest(s), Generation: "trusted-generation", Binding: SourcePrefix, ValidUntil: time.Now().Add(MaxLeaseLifetime), Revocation: revocation}, nil
	}
}
func testOwner(t *testing.T, store *memoryJournal, authority Authorizer, kernel KernelDriver) *Owner {
	t.Helper()
	o, err := New(context.Background(), Options{Store: store, Authorize: authority, Kernel: kernel})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = o.Close(ctx)
	})
	return o
}
func reserveTestPort(t *testing.T, protocol Protocol) netip.AddrPort {
	t.Helper()
	if protocol == TCP {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().(*net.TCPAddr).AddrPort()
		_ = listener.Close()
		return address
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = socket.Close()
	return address
}

func TestTCPForwardCarriesOpaqueBytesFencesRenewAndJoinsRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	revocation, revoke := context.WithCancel(context.Background())
	defer revoke()
	o := testOwner(t, &memoryJournal{}, testAuthority(revocation), nil)
	spec := testSpec(t, TCP)
	spec.Listen = reserveTestPort(t, TCP)
	setTarget(&spec, target.Addr().(*net.TCPAddr).AddrPort())
	spec.Preference = []Backend{UserspaceStream}
	view, err := o.Create(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if view.Semantics != StreamSplit || view.PacketRateEnforced || view.PeerVerified {
		t.Fatal("Go TCP overstated kernel/packet/identity evidence")
	}
	conn, err := net.DialTimeout("tcp4", view.Spec.Listen.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte{0, 255, 1, 13, 10, 0, 8, 99}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatal("opaque payload changed", err)
	}
	renewed, err := o.Renew(ctx, view.Handle, time.Now().Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Revoke(ctx, view.Handle); !errors.Is(err, ErrStale) {
		t.Fatal("old fence revoked renewed lease", err)
	}
	revoke()
	select {
	case <-echoDone:
	case <-ctx.Done():
		t.Fatal("authority revocation did not join TCP flow")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		views, err := o.Status(ctx)
		if err == nil && len(views) == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("revoked TCP lease retained ownership", renewed.Handle)
}

func TestUDPForwardPreservesDatagramsFiltersSourceAndBoundsAmplification(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, peer, err := target.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = target.WriteToUDP(buffer[:n], peer)
			_, _ = target.WriteToUDP(buffer[:n], peer)
		}
	}()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), nil)
	spec := testSpec(t, UDP)
	spec.Listen = reserveTestPort(t, UDP)
	setTarget(&spec, target.LocalAddr().(*net.UDPAddr).AddrPort())
	spec.Preference = []Backend{UserspacePacket}
	spec.Ingress.SourcePort = client.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	view, err := o.Create(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if view.Semantics != PacketEndToEnd || !view.AmplificationCreditEnforced {
		t.Fatal("packet semantics missing")
	}
	payload := []byte("one-complete-datagram")
	if _, err := client.WriteToUDPAddrPort(payload, view.Spec.Listen); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := client.ReadFromUDP(buffer)
	if err != nil || !bytes.Equal(buffer[:n], payload) {
		t.Fatal("datagram framing changed", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := client.ReadFromUDP(buffer); err == nil {
		t.Fatal("uncredited amplification escaped")
	}
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, _ = other.WriteToUDPAddrPort(payload, view.Spec.Listen)
	_ = other.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := other.ReadFromUDP(buffer); err == nil {
		t.Fatal("source-port rebind silently widened filter")
	}
	if err := o.Revoke(ctx, view.Handle); err != nil {
		t.Fatal(err)
	}
}

func TestJournalFailureCannotStartForwardingAndUnknownBindingIsDenied(t *testing.T) {
	store := &memoryJournal{}
	o := testOwner(t, store, testAuthority(context.Background()), nil)
	store.fail = true
	spec := testSpec(t, TCP)
	spec.Preference = []Backend{UserspaceStream}
	if _, err := o.Create(context.Background(), spec); !errors.Is(err, ErrJournal) {
		t.Fatal("journal failure ignored", err)
	}
	store = &memoryJournal{}
	authority := func(ctx context.Context, s Spec, phase Phase) (Evidence, error) {
		e, _ := testAuthority(context.Background())(ctx, s, phase)
		// An exact source tuple needed a proof from the removed node
		// session layer; no authorizer can claim it any more.
		e.Binding = "exact_tuple"
		return e, nil
	}
	o = testOwner(t, store, authority, nil)
	if _, err := o.Create(context.Background(), spec); !errors.Is(err, ErrDenied) {
		t.Fatal("a binding other than source prefix was accepted", err)
	}
}

func TestFallbackHonorsTransportConstraintsAndNeverEscapesOrderedPolicy(t *testing.T) {
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), nil)
	spec := testSpec(t, TCP)
	spec.RequireEndToEndTCP = true
	view, err := o.Create(context.Background(), spec)
	if !errors.Is(err, ErrNoBackend) || len(view.Attempts) != 2 {
		t.Fatal("auto silently split required end-to-end TCP", err, view.Attempts)
	}
	spec.RequireEndToEndTCP = false
	spec.Preference = []Backend{KernelNFT}
	view, err = o.Create(context.Background(), spec)
	if !errors.Is(err, ErrNoBackend) || len(view.Attempts) != 1 || view.Attempts[0].Backend != KernelNFT {
		t.Fatal("ordered kernel-only policy fell through to userspace", err)
	}
}

func TestScopeAndJournalBindEveryImmutableEndpointAndQuota(t *testing.T) {
	spec := testSpec(t, UDP)
	scope := ScopeDigest(spec)
	later := cloneSpec(spec)
	later.ExpiresAt = later.ExpiresAt.Add(time.Minute)
	if ScopeDigest(later) != scope {
		t.Fatal("renewable expiry changed immutable scope")
	}
	for _, mutate := range []func(*Spec){func(s *Spec) { s.Target = netip.MustParseAddrPort("127.0.0.1:34567") }, func(s *Spec) { s.Limits.MaxFlows++ }, func(s *Spec) { s.Principal.Epoch++ }, func(s *Spec) { s.Ingress.SourcePort = 34567 }, func(s *Spec) { s.TargetInboundID = "other-entry" }, func(s *Spec) { s.Principal.Class, s.Principal.Tier = realm.ClassStale, "" }} {
		changed := cloneSpec(spec)
		mutate(&changed)
		if ScopeDigest(changed) == scope {
			t.Fatal("immutable authorization scope omitted a field")
		}
	}
	generation := strings.Repeat("d", 32)
	r := record{View: View{Handle: Handle{ID: spec.ID, OwnerGeneration: generation, Generation: generation, Fence: 1}, Spec: spec, Backend: UserspacePacket, Binding: SourcePrefix, State: "active"}, ScopeDigest: scope, AuthorityGeneration: "fixture"}
	raw, _ := json.Marshal(journal{Version: JournalVersion, Records: []record{r}})
	if err := ValidateJournal(raw); err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1)
	if !errors.Is(ValidateJournal(bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":1`), 1)), ErrJournal) {
		t.Fatal("a version 1 journal was loaded as current")
	}
	if !errors.Is(ValidateJournal(duplicate), ErrJournal) {
		t.Fatal("duplicate journal fields accepted")
	}
	store := &memoryJournal{raw: raw}
	o := testOwner(t, store, testAuthority(context.Background()), nil)
	views, err := o.Status(context.Background())
	if err != nil || len(views) != 1 || views[0].State != "recovery_required" {
		t.Fatal("restart restored active forwarding", views, err)
	}
	if err := o.Recover(context.Background(), r.View.Handle); !errors.Is(err, ErrStale) {
		t.Fatal("old owner generation reused")
	}
	if err := o.Recover(context.Background(), views[0].Handle); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseIDReuseCannotReplayOldGenerationHandle(t *testing.T) {
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), nil)
	spec := testSpec(t, TCP)
	spec.Preference = []Backend{UserspaceStream}
	spec.Listen = reserveTestPort(t, TCP)
	first, err := o.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Revoke(context.Background(), first.Handle); err != nil {
		t.Fatal(err)
	}
	second, err := o.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if first.Handle.Generation == second.Handle.Generation {
		t.Fatal("lease recreation reused generation")
	}
	if err := o.Revoke(context.Background(), first.Handle); !errors.Is(err, ErrStale) {
		t.Fatal("old handle revoked recreated ID", err)
	}
}

type uncertainKernel struct {
	installed int
	removed   int
}

func (*uncertainKernel) Check(context.Context, KernelLease) error { return nil }
func (k *uncertainKernel) Install(context.Context, KernelLease) error {
	k.installed++
	return ErrUncertain
}
func (*uncertainKernel) Renew(context.Context, KernelLease) error { return nil }
func (k *uncertainKernel) Remove(context.Context, KernelLease) error {
	k.removed++
	return ErrUncertain
}

func TestUncertainKernelInstallRetainsOwnerAndNeverFallsBack(t *testing.T) {
	driver := &uncertainKernel{}
	o := testOwner(t, &memoryJournal{}, testAuthority(context.Background()), driver)
	spec := testSpec(t, TCP)
	spec.Listen = reserveTestPort(t, TCP)
	port := reserveTestPort(t, TCP).Port()
	spec.Limits.MaxFlows = 1
	spec.Kernel = &KernelSpec{IngressInterface: "eth0", EgressInterface: "eth1", ConntrackZone: 31001, FlowMark: 17, EgressPorts: PortRange{First: port, Last: port}}
	view, err := o.Create(context.Background(), spec)
	if !errors.Is(err, ErrUncertain) || view.Backend != KernelNFT || view.State != "uncertain" || driver.installed != 1 || driver.removed != 1 {
		t.Fatal("uncertain kernel installation became a userspace success", view.State, err)
	}
	views, err := o.Status(context.Background())
	if err != nil || len(views) != 1 || views[0].State != "uncertain" {
		t.Fatal("uncertain kernel ownership was forgotten", err)
	}
	// Retain the uncertain journal, but release the test's socket reservations
	// explicitly after inspection so a synthetic perpetual cleanup failure does
	// not leak real test-owned descriptors into unrelated tests.
	o.mu.Lock()
	entry := o.entries[spec.ID]
	o.mu.Unlock()
	if resource, ok := entry.runtime.(*kernelResource); ok {
		for _, pin := range resource.pins {
			_ = pin.Close()
		}
		resource.pins = nil
	}
}
