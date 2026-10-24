package realmsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// The transit harness adds the transit service to the realm harness: a dial
// naming the transit service reaches the node's Transit, presenting the
// caller's source address. The target verifier stands in for the one
// protocol nesting uses (internal/transit): it finds the target in the
// transit node's directory and "probes" it by having the target accept the
// transit node's own credential, without that verifier's address class
// rule, which refuses loopback. The target node publishes the address of a
// local echo server, so the lease forwards to a real listener.

type memoryJournal struct {
	mu  sync.Mutex
	raw []byte
}

func (m *memoryJournal) Load(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.raw), nil
}

func (m *memoryJournal) Save(_ context.Context, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.raw = bytes.Clone(raw)
	return nil
}

func (m *memoryJournal) snapshot() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.raw)
}

type transitNet struct {
	*network
	mu       sync.Mutex
	transits map[string]*Transit
	sources  map[*testNode]netip.Addr
}

func newTransitNet(t *testing.T) *transitNet {
	return &transitNet{network: newNetwork(t), transits: map[string]*Transit{}, sources: map[*testNode]netip.Addr{}}
}

// harnessVerifier is the target verifier of one transit node.
type harnessVerifier struct {
	net    *transitNet
	node   *testNode
	mu     sync.Mutex
	refs   []forwarding.TargetRef
	probed int
}

// harnessTarget is a published inbound address found in a view.
type harnessTarget struct {
	node     identity.NodeID
	realm    realm.RealmID
	decision realm.Decision
	locator  realmdir.InboundLocator
	version  string
}

// find looks ref up in the transit node's directory of the principal's tree.
func (v *harnessVerifier) find(ref forwarding.TargetRef) (realmdir.View, harnessTarget, error) {
	view, ok := v.node.svc.transitView(ref.Principal)
	if !ok {
		return realmdir.View{}, harnessTarget{}, forwarding.ErrDenied
	}
	for _, rv := range view.Realms {
		for _, m := range rv.Members {
			if m.Node == v.node.id() || m.Node != ref.Node || m.Behind {
				continue
			}
			for _, inbound := range m.Inbounds {
				carries := ref.Protocol == forwarding.TCP && inbound.Network.Stream || ref.Protocol == forwarding.UDP && inbound.Network.Packet
				if inbound.InboundID != ref.InboundID || !carries || !slices.ContainsFunc(inbound.Locators, func(l realmdir.Locator) bool { return l.Address == ref.Address }) {
					continue
				}
				inbound.NodeID = m.Node
				version, _ := json.Marshal(inbound)
				return view, harnessTarget{node: m.Node, realm: rv.ID, decision: realm.Evaluate(view.Self, rv.ID, view.Tree), locator: inbound, version: string(version)}, nil
			}
		}
	}
	return realmdir.View{}, harnessTarget{}, forwarding.ErrTargetUnknown
}

func (v *harnessVerifier) VerifyTarget(_ context.Context, ref forwarding.TargetRef) (forwarding.VerifiedTarget, error) {
	v.mu.Lock()
	v.refs = append(v.refs, ref)
	v.mu.Unlock()
	address, err := netip.ParseAddrPort(ref.Address)
	if err != nil {
		return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
	}
	view, found, err := v.find(ref)
	if err != nil {
		return forwarding.VerifiedTarget{}, err
	}
	credential, ok := v.node.svc.targetCredential(view, found.realm, found.decision, found.node, found.locator)
	if !usable(found.decision) || !ok {
		return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
	}
	v.net.mu.Lock()
	server := v.net.nodes[ref.Address]
	v.net.mu.Unlock()
	if server == nil || server.offline.Load() || server.id() != found.node {
		return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
	}
	if _, ok := server.account(credential); !ok {
		return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
	}
	v.mu.Lock()
	v.probed++
	v.mu.Unlock()
	return forwarding.VerifiedTarget{Node: found.node, InboundID: ref.InboundID, Locator: ref.Address, Address: address, Protocol: ref.Protocol, Version: found.version}, nil
}

func (v *harnessVerifier) StillVerified(p realm.Principal, target forwarding.VerifiedTarget) bool {
	_, found, err := v.find(forwarding.TargetRef{Principal: p, Node: target.Node, InboundID: target.InboundID, Address: target.Locator, Protocol: target.Protocol})
	return err == nil && usable(found.decision) && found.version == target.Version
}

// transitNode is a harness node with a transit service.
func (tn *transitNet) transitNode(t *testing.T, name string, address netip.AddrPort) (*testNode, *Transit, *memoryJournal, *harnessVerifier) {
	t.Helper()
	node := tn.node(name)
	if address.IsValid() {
		// Publish a real listener instead of the harness address.
		tn.mu.Lock()
		delete(tn.nodes, node.address)
		node.address = address.String()
		tn.nodes[node.address] = node
		tn.mu.Unlock()
		node.svc.SetLocal(node.local())
	}
	node.svc.dialer = &transitDialer{net: tn, from: node}
	journal := &memoryJournal{}
	transit, err := NewTransit(context.Background(), TransitOptions{Store: journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = transit.Close(ctx)
	})
	transit.listenOn = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} }
	verifier := &harnessVerifier{net: tn, node: node}
	transit.Attach(node.svc, verifier)
	transit.SetSettings(TransitSettings{Serve: true, PortMapping: true})
	tn.mu.Lock()
	tn.transits[node.address] = transit
	tn.sources[node] = netip.MustParseAddr("127.0.0.1")
	tn.mu.Unlock()
	return node, transit, journal, verifier
}

func (tn *transitNet) setSource(node *testNode, source netip.Addr) {
	tn.mu.Lock()
	tn.sources[node] = source
	tn.mu.Unlock()
}

type transitDialer struct {
	net  *transitNet
	from *testNode
}

// transitConn presents the caller's source address.
type transitConn struct {
	fakeConn
	source netip.Addr
}

func (c *transitConn) Source() netip.Addr { return c.source }

func (d *transitDialer) DialService(ctx context.Context, target Target, service string) (net.Conn, error) {
	if service != xraybridge.ServiceTransit {
		return d.net.DialService(ctx, target, service)
	}
	d.net.mu.Lock()
	server := d.net.nodes[target.Address]
	transit := d.net.transits[target.Address]
	source := d.net.sources[d.from]
	d.net.mu.Unlock()
	if server == nil || transit == nil || server.offline.Load() || server.id() != target.Node {
		return nil, errOffline
	}
	if _, ok := server.account(target.Credential); !ok {
		return nil, errOffline
	}
	client, peer := net.Pipe()
	conn := &transitConn{fakeConn: fakeConn{Conn: peer, service: service, server: server, credential: target.Credential}, source: source}
	go func() { _ = transit.ServeConn(context.Background(), conn) }()
	return client, nil
}

// echoServer echoes TCP streams on loopback.
func echoServer(t *testing.T) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

// transitRealm builds a realm of a, r and tgt: r is the transit node, tgt
// the target whose inbound, published at address, is mapped.
func transitRealm(t *testing.T, address netip.AddrPort) (tn *transitNet, a, r, tgt *testNode, transit *Transit, journal *memoryJournal, verifier *harnessVerifier, id realm.RealmID) {
	t.Helper()
	tn = newTransitNet(t)
	a, _, _, _ = tn.transitNode(t, "a", netip.AddrPort{})
	r, transit, journal, verifier = tn.transitNode(t, "r", netip.AddrPort{})
	tgt, _, _, _ = tn.transitNode(t, "t", address)
	created, err := r.svc.Create("transit")
	if err != nil {
		t.Fatal(err)
	}
	join(t, r, a, created.ID)
	join(t, r, tgt, created.ID)
	tn.syncAll(a, r, tgt)
	return tn, a, r, tgt, transit, journal, verifier, created.ID
}

func mapRequest(tgt *testNode) MapRequest {
	return MapRequest{TargetNode: tgt.id(), TargetInboundID: testInbound, TargetLocator: tgt.address, Protocol: forwarding.TCP}
}

func leases(t *testing.T, transit *Transit) []TransitLease {
	t.Helper()
	status, err := transit.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return status.Leases
}

// A member asks the transit node for a mapping to another member's inbound;
// the transit node proves the target with its own credential, grants a lease
// bound to the requester's source and principal, and the mapped port carries
// opaque bytes. A repeated call returns the same lease (13 §5.2).
func TestTransitMapsAVerifiedTargetAndCarriesBytes(t *testing.T) {
	echo := echoServer(t)
	_, a, r, tgt, transit, _, verifier, id := transitRealm(t, echo)
	ctx := context.Background()
	response, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt))
	if err != nil {
		t.Fatal(err)
	}
	if response.IdleTimeoutS != 120 || response.LeaseID == "" {
		t.Fatalf("response = %+v", response)
	}
	verifier.mu.Lock()
	refs, probed := verifier.refs, verifier.probed
	verifier.mu.Unlock()
	if len(refs) != 1 || probed != 1 || refs[0].Node != tgt.id() || refs[0].Address != tgt.address || refs[0].Principal.Class != realm.ClassRealm || refs[0].Principal.Realm != id {
		t.Fatalf("target check refs %+v, probed %d", refs, probed)
	}
	conn, err := net.DialTimeout("tcp4", response.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	payload := []byte("opaque \x00\xff bytes")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("mapped bytes = %q, %v", reply, err)
	}
	got := leases(t, transit)
	if len(got) != 1 || got[0].ID != response.LeaseID || got[0].Principal.Class != realm.ClassRealm || got[0].Principal.Realm != id ||
		got[0].Target != tgt.address || got[0].Backend != forwarding.UserspaceStream || got[0].TargetNode != tgt.id() {
		t.Fatalf("leases = %+v", got)
	}
	again, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt))
	if err != nil || again != response {
		t.Fatalf("repeated call = %+v, %v; want %+v", again, err, response)
	}
	if n := len(leases(t, transit)); n != 1 {
		t.Fatalf("a repeated call made %d leases", n)
	}
	if transit.Capacity() != forwarding.MaxLeases-1 {
		t.Fatalf("capacity = %d", transit.Capacity())
	}
}

// A transit node that does not serve, or does not map, refuses; so does
// one asked for a target its tree does not name or a node it cannot
// authenticate to.
func TestTransitRefusals(t *testing.T) {
	echo := echoServer(t)
	tn, a, r, tgt, transit, _, _, id := transitRealm(t, echo)
	ctx := context.Background()
	tree := realm.TreeOf(id)
	for _, settings := range []TransitSettings{{Serve: false, PortMapping: true}, {Serve: true, PortMapping: false}} {
		transit.SetSettings(settings)
		if _, err := a.svc.RequestMapping(ctx, tree, r.id(), mapRequest(tgt)); !IsTransitCode(err, CodeTransitDisabled) {
			t.Fatalf("settings %+v: %v, want transit.disabled", settings, err)
		}
	}
	transit.SetSettings(TransitSettings{Serve: true, PortMapping: true})
	stranger := tn.node("stranger")
	unknown := map[string]MapRequest{
		"unknown node":      {TargetNode: stranger.id(), TargetInboundID: testInbound, TargetLocator: tgt.address, Protocol: forwarding.TCP},
		"unpublished port":  {TargetNode: tgt.id(), TargetInboundID: testInbound, TargetLocator: "127.0.0.1:22", Protocol: forwarding.TCP},
		"relay's LAN host":  {TargetNode: tgt.id(), TargetInboundID: testInbound, TargetLocator: "10.0.0.99:22", Protocol: forwarding.TCP},
		"unknown inbound":   {TargetNode: tgt.id(), TargetInboundID: "other", TargetLocator: tgt.address, Protocol: forwarding.TCP},
		"no packet inbound": {TargetNode: tgt.id(), TargetInboundID: testInbound, TargetLocator: tgt.address, Protocol: forwarding.UDP},
	}
	for name, request := range unknown {
		if _, err := a.svc.RequestMapping(ctx, tree, r.id(), request); !IsTransitCode(err, CodeTransitTargetUnknown) {
			t.Errorf("%s: %v, want transit.target_unknown", name, err)
		}
	}
	if _, err := a.svc.RequestMapping(ctx, tree, r.id(), MapRequest{TargetNode: tgt.id(), TargetInboundID: testInbound, TargetLocator: tgt.address, Protocol: "sctp"}); !IsTransitCode(err, CodeBadRequest) {
		t.Errorf("unknown protocol: %v", err)
	}
	// The relay itself as target: the requester does not even ask, and the
	// relay refuses a principal that does.
	if _, err := a.svc.RequestMapping(ctx, tree, r.id(), MapRequest{TargetNode: r.id(), TargetInboundID: testInbound, TargetLocator: r.address, Protocol: forwarding.TCP}); !errors.Is(err, ErrNoTransitRelay) {
		t.Errorf("relay as target, requester side: %v", err)
	}
	// The target is offline: the transit node cannot prove its inbound.
	tgt.offline.Store(true)
	if _, err := a.svc.RequestMapping(ctx, tree, r.id(), mapRequest(tgt)); !IsTransitCode(err, CodeTransitTargetUnverified) {
		t.Errorf("unreachable target: %v, want transit.target_unverified", err)
	}
	tgt.offline.Store(false)
	if n := len(leases(t, transit)); n != 0 {
		t.Fatalf("refusals left %d leases", n)
	}
}

// Only a current realm or grant principal may map: a stale account, a user
// account or an unknown realm is refused, and a principal of the epoch the
// relay has left is refused even before the data plane demotes it.
func TestTransitRefusesPrincipalsThatMayNotMap(t *testing.T) {
	echo := echoServer(t)
	_, _, r, tgt, transit, _, _, id := transitRealm(t, echo)
	ctx := context.Background()
	source := netip.MustParseAddr("127.0.0.1")
	current := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	if _, err := transit.Map(ctx, current, source, mapRequest(tgt)); err != nil {
		t.Fatalf("current principal: %v", err)
	}
	stale := current
	stale.Class, stale.Tier = realm.ClassStale, ""
	other := current
	other.Realm, other.Tree = "realm-ddddddddddddddddddddddddda", "realm-ddddddddddddddddddddddddda"
	future := current
	future.Epoch++
	for name, p := range map[string]realm.Principal{"stale": stale, "user": {Class: realm.ClassUser}, "other realm": other, "other epoch": future} {
		_, err := transit.Map(ctx, p, source, mapRequest(tgt))
		var refusal *mapError
		if !errors.As(err, &refusal) || refusal.code != CodeForbidden {
			t.Errorf("%s: %v, want forbidden", name, err)
		}
	}
	if _, err := r.svc.Rotate(id); err != nil {
		t.Fatal(err)
	}
	_, err := transit.Map(ctx, current, source, mapRequest(tgt))
	var refusal *mapError
	if !errors.As(err, &refusal) || refusal.code != CodeForbidden {
		t.Fatalf("a principal of the left epoch: %v, want forbidden", err)
	}
}

// Leases are revoked when the requester's epoch changes, when the target's
// record changes and when the node stops mapping; an idle lease is
// reclaimed (13 §5.5).
func TestTransitRevokesLeases(t *testing.T) {
	echo := echoServer(t)
	ctx := context.Background()
	for _, cause := range []string{revokePrincipal, revokeTarget, revokeDisabled, revokeIdle, "kicked"} {
		t.Run(cause, func(t *testing.T) {
			tn, a, r, tgt, transit, _, _, id := transitRealm(t, echo)
			if _, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt)); err != nil {
				t.Fatal(err)
			}
			transit.check(ctx)
			if n := len(leases(t, transit)); n != 1 {
				t.Fatalf("an unchanged lease was revoked: %d left", n)
			}
			switch cause {
			case revokePrincipal:
				if _, err := r.svc.Rotate(id); err != nil {
					t.Fatal(err)
				}
			case revokeTarget:
				local := tgt.local()
				local.Inbounds[0].Locators = append(local.Inbounds[0].Locators, realmdir.Locator{Address: "10.0.0.250:443"})
				tgt.svc.SetLocal(local)
				tn.syncAll(tgt, r)
			case revokeDisabled:
				transit.mu.Lock()
				transit.settings.PortMapping = false
				transit.mu.Unlock()
			case revokeIdle:
				transit.mu.Lock()
				transit.idleReclaim = time.Millisecond
				transit.mu.Unlock()
				time.Sleep(5 * time.Millisecond)
			case "kicked":
				// The target kicks the relay (15 fault/relay-kicked): the
				// relay, told at once, revokes what it granted in the realm.
				if _, err := tgt.svc.Kick(id, []identity.NodeID{r.id()}); err != nil {
					t.Fatal(err)
				}
				tgt.wait()
				r.wait()
				cause = revokePrincipal
			}
			transit.check(ctx)
			deadline := time.Now().Add(3 * time.Second)
			for len(leases(t, transit)) != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if n := len(leases(t, transit)); n != 0 {
				t.Fatalf("%s left %d leases", cause, n)
			}
			status, _ := transit.Status(ctx)
			if status.Revoked[cause] != 1 {
				t.Fatalf("revoked = %v, want one %s", status.Revoked, cause)
			}
		})
	}
}

// A transit node that crashed with leases in its journal reclaims them when
// it starts again (13 §5.5; acceptance "R crash restart").
func TestTransitReclaimsLeasesAfterARestart(t *testing.T) {
	echo := echoServer(t)
	_, a, r, tgt, transit, journal, _, id := transitRealm(t, echo)
	ctx := context.Background()
	if _, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt)); err != nil {
		t.Fatal(err)
	}
	crashed := journal.snapshot()
	if !bytes.Contains(crashed, []byte(`"state":"active"`)) {
		t.Fatalf("journal holds no active lease: %s", crashed)
	}
	closing, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := transit.Close(closing); err != nil {
		t.Fatal(err)
	}
	restarted := &memoryJournal{raw: crashed}
	again, err := NewTransit(ctx, TransitOptions{Store: restarted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close(closing) }()
	if n := len(leases(t, again)); n != 0 {
		t.Fatalf("a restarted transit node kept %d leases", n)
	}
	if raw := restarted.snapshot(); !bytes.Equal(raw, []byte(`{"version":2,"records":[]}`)) {
		t.Fatalf("journal after restart = %s", raw)
	}
}

// A principal holds at most 16 leases (13 §5.6).
func TestTransitLimitsLeasesPerPrincipal(t *testing.T) {
	echo := echoServer(t)
	tn, a, r, tgt, transit, _, _, id := transitRealm(t, echo)
	ctx := context.Background()
	for i := range TransitLeasesPerPrincipal + 1 {
		tn.setSource(a, netip.MustParseAddr("127.0.0."+strconv.Itoa(i+1)))
		_, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt))
		if i < TransitLeasesPerPrincipal && err != nil {
			t.Fatalf("lease %d: %v", i, err)
		}
		if i == TransitLeasesPerPrincipal && !IsTransitCode(err, CodeTransitCapacity) {
			t.Fatalf("lease past the budget: %v, want transit.capacity", err)
		}
	}
	if n := len(leases(t, transit)); n != TransitLeasesPerPrincipal {
		t.Fatalf("%d leases", n)
	}
}

func TestChooseListenMatchesTheRequesterScope(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("10.1.0.2"), netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("fd00::2")}
	for source, want := range map[string]string{
		"198.51.100.7": "203.0.113.9",
		"192.168.1.5":  "10.1.0.2",
		"100.64.3.3":   "10.1.0.2",
		"2001:db8:1::": "2001:db8::9",
		"fd00::7":      "fd00::2",
		"127.0.0.1":    "",
		"169.254.0.1":  "",
	} {
		got, ok := chooseListen(own, netip.MustParseAddr(source))
		if want == "" {
			if ok {
				t.Errorf("%s: listen %s, want none", source, got)
			}
			continue
		}
		if !ok || got != netip.MustParseAddr(want) {
			t.Errorf("%s: listen %s, want %s", source, got, want)
		}
	}
	if _, ok := chooseListen([]netip.Addr{netip.MustParseAddr("10.1.0.2")}, netip.MustParseAddr("198.51.100.7")); ok {
		t.Error("a public requester was offered a private listen address")
	}
}

// A UDP mapping runs in userspace and forwards only datagrams from the
// requester's source address (13 §5.1, §5.4 rule 4).
func TestTransitUDPMappingForwardsOnlyTheRequestersSource(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, peer, err := echo.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buffer[:n], peer)
		}
	}()
	address := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	_, a, r, tgt, transit, _, _, id := transitRealm(t, address)
	local := tgt.local()
	local.Inbounds[0].Network.Packet = true
	tgt.svc.SetLocal(local)
	tgt.net.syncAll(tgt, r, a)
	request := mapRequest(tgt)
	request.Protocol = forwarding.UDP
	response, err := a.svc.RequestMapping(context.Background(), realm.TreeOf(id), r.id(), request)
	if err != nil {
		t.Fatal(err)
	}
	if got := leases(t, transit); len(got) != 1 || got[0].Backend != forwarding.UserspacePacket || got[0].Protocol != forwarding.UDP {
		t.Fatalf("leases = %+v", got)
	}
	listen := netip.MustParseAddrPort(response.Listen)
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	payload := []byte("one datagram")
	buffer := make([]byte, 64)
	if _, err := client.WriteToUDPAddrPort(payload, listen); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := client.ReadFromUDP(buffer); err != nil || !bytes.Equal(buffer[:n], payload) {
		t.Fatalf("requester's datagram: %q, %v", buffer[:n], err)
	}
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skipf("no second loopback address on this host: %v", err)
	}
	defer stranger.Close()
	if _, err := stranger.WriteToUDPAddrPort(payload, listen); err != nil {
		t.Fatal(err)
	}
	_ = stranger.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := stranger.ReadFromUDP(buffer); err == nil {
		t.Fatal("a datagram from another source was forwarded")
	}
}

// Without a target verifier the node grants no mapping and advertises no
// capacity: a target it cannot prove is a target it does not forward to.
func TestTransitWithoutAVerifierGrantsNothing(t *testing.T) {
	echo := echoServer(t)
	_, a, r, tgt, transit, _, _, id := transitRealm(t, echo)
	if transit.Capacity() == 0 {
		t.Fatal("a transit node with a verifier advertises no capacity")
	}
	transit.Attach(r.svc, nil)
	transit.capacityChanged()
	if transit.Capacity() != 0 {
		t.Fatalf("capacity without a verifier = %d", transit.Capacity())
	}
	if _, err := a.svc.RequestMapping(context.Background(), realm.TreeOf(id), r.id(), mapRequest(tgt)); !IsTransitCode(err, CodeUnavailable) {
		t.Fatalf("map without a verifier = %v, want unavailable", err)
	}
}
