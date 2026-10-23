package dataplane

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// multiTree is node M of 10 §3.6 on a real data plane: a member of realm X
// in tree 1 and of realm Y in tree 2, two unrelated trees, with one node
// listener for both (10 T6). x2 is the other member of X, y2 of Y. The
// rendr runtime is a fake that accepts carriers; the realm handler answers
// "<handle> <class> <tree>".
type multiTree struct {
	plane              *Plane
	runtime            *fakeRendrRuntime
	cfg                configstore.Config
	self, x2, y2       identity.NodeID
	x, y               realm.RealmID
	ring               *realmkey.KeyRing
	address, tag       string
	inboundID          string
	member             map[realm.RealmID]bool
	published          map[identity.NodeID][]realmdir.InboundLocator
	generation         uint64
	transitProbes      atomic.Int32
	transitConfigured  bool
	transitSnapshotPtr atomic.Pointer[transit.Snapshot]
}

func multiTreeNode(t *testing.T, tag byte) identity.NodeID {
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

func newMultiTree(t *testing.T) *multiTree {
	t.Helper()
	fixture := realmtest.New(t, realmtest.At(time.Now().UTC()))
	fixture.Realm("M", 1)
	node := fixture.NodeConfig("m1")
	m := &multiTree{cfg: node.Config, self: node.NodeID, x2: multiTreeNode(t, 41), y2: multiTreeNode(t, 42),
		ring: realmkey.NewKeyRing(), address: reserveAddress(t), member: map[realm.RealmID]bool{},
		published: map[identity.NodeID][]realmdir.InboundLocator{}}
	m.cfg.Revision = 1
	m.cfg.Inbounds[0].Listen = m.address
	m.tag = configstore.InboundRuntimeTag(m.cfg.Inbounds[0])
	m.inboundID = configstore.EffectiveInboundID(m.cfg.Inbounds[0])
	for _, id := range []*realm.RealmID{&m.x, &m.y} {
		var err error
		if *id, err = realm.NewRealmID(); err != nil {
			t.Fatal(err)
		}
		m.rotate(t, *id)
		m.member[*id] = true
	}

	plane, err := Start(context.Background(), m.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	if err := closeRendrRuntime(plane.currentRendr()); err != nil {
		t.Fatal(err)
	}
	m.runtime = newCarrierFakeRuntime()
	plane.lifecycleMu.Lock()
	plane.rendr = m.runtime
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return newCarrierFakeRuntime(), nil }
	plane.lifecycleMu.Unlock()
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		principal, ok := conn.Principal()
		if !ok {
			return nil
		}
		_, err := conn.Write([]byte(conn.Handle() + " " + string(principal.Class) + " " + string(principal.Tree) + "\n"))
		return err
	})
	m.plane = plane
	return m
}

// rotate installs a fresh key for id at the next epoch.
func (m *multiTree) rotate(t *testing.T, id realm.RealmID) {
	t.Helper()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	epoch := realm.FirstEpoch
	if current, ok := m.ring.Current(id); ok {
		epoch = current.Epoch + 1
	}
	if err := m.ring.Install(id, epoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func (m *multiTree) epoch(id realm.RealmID) realm.Epoch {
	current, _ := m.ring.Current(id)
	return current.Epoch
}

func multiTreeMember(node identity.NodeID, home realm.RealmID, epoch realm.Epoch, inbounds []realmdir.InboundLocator) realmdir.Member {
	return realmdir.Member{Node: node, Realm: home, ProfileEpoch: epoch,
		Profile:  &realmdir.MemberProfile{NodeID: node, DisplayName: string(node)[:12], Software: realmdir.Software{Rendr: "2.0.0"}},
		Presence: &realmdir.MemberPresence{NodeID: node}, Inbounds: inbounds}
}

// view is the directory view of the tree of own as M sees it.
func (m *multiTree) view(own realm.RealmID, other identity.NodeID) realmdir.View {
	epoch := m.epoch(own)
	return realmdir.View{Self: own,
		Tree: realm.TreeSnapshot{Tree: realm.TreeOf(own), Realms: []realm.TreeRealm{{ID: own, Epoch: epoch, Members: []identity.NodeID{m.self, other}}}},
		Realms: []realmdir.RealmView{{ID: own, Epoch: epoch, Held: true, Members: []realmdir.Member{
			multiTreeMember(m.self, own, epoch, nil),
			multiTreeMember(other, own, epoch, m.published[other]),
		}}}}
}

// realms is the realm input of the current state: the trees M is a member
// of, with the inbounds x2 and y2 publish.
func (m *multiTree) realms() (*xrayconfig.NodeRealms, *xrayconfig.RouteRealms) {
	node := &xrayconfig.NodeRealms{Node: m.self, Keys: m.ring}
	routes := &xrayconfig.RouteRealms{Self: m.self, Keys: m.ring}
	for _, own := range []struct {
		id    realm.RealmID
		other identity.NodeID
	}{{m.x, m.x2}, {m.y, m.y2}} {
		if m.member[own.id] {
			node.Realms = append(node.Realms, own.id)
			routes.Trees = append(routes.Trees, m.view(own.id, own.other))
		}
	}
	return node, routes
}

// apply hands the current realm state to the plane as a new generation.
func (m *multiTree) apply(t *testing.T) {
	t.Helper()
	node, routes := m.realms()
	if m.transitConfigured {
		m.transitSnapshotPtr.Store(&transit.Snapshot{Self: routes.Self, Trees: routes.Trees, Keys: routes.Keys})
	}
	m.generation++
	if err := m.plane.ApplyRealms(context.Background(), m.cfg, node, routes, m.generation); err != nil {
		t.Fatalf("ApplyRealms: %v", err)
	}
}

// account is the VLESS account and handle of id's current key on M's
// listener.
func (m *multiTree) account(t *testing.T, id realm.RealmID) (account, handle string) {
	t.Helper()
	return derivedVLESSAccount(t, m.ring, id, m.self, m.inboundID, 0)
}

// claim is the origin claim the plane issues for a carrier of handle.
func (m *multiTree) claim(t *testing.T, handle string) rendradapter.OriginClaim {
	t.Helper()
	principal, fingerprint, ok := m.plane.routes.Load().nodeAccount(m.tag, handle)
	if !ok {
		t.Fatalf("handle %s is not in the principal table", handle)
	}
	return rendradapter.OriginClaim{Assurance: rendradapter.OriginAssuranceXrayBearer, Principal: principal,
		InboundTag: m.tag, PrincipalHandle: handle, KeyFingerprint: fingerprint}
}

func (m *multiTree) holdCarrier(t *testing.T, handle string) heldCarrier {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	done := make(chan error, 1)
	go func() {
		done <- m.plane.Handoff(context.Background(), xraybridge.CarrierRequest{InboundTag: m.tag, AuthenticatedUser: handle, Source: testSource}, left)
	}()
	select {
	case owned := <-m.runtime.injected:
		return heldCarrier{peer: right, owned: owned, claim: <-m.runtime.claims, done: done}
	case err := <-done:
		t.Fatalf("carrier %s refused: %v", handle, err)
	case <-time.After(5 * time.Second):
		t.Fatalf("carrier %s admission timed out", handle)
	}
	return heldCarrier{}
}

// 15 multi/shared-listener and multi/separate: one listener takes the
// accounts of both trees, each resolving to its own tree; a rotation in
// tree 1 demotes tree 1's account and ends what it carried while tree 2's
// account and carriers go on untouched, and leaving tree 1 does not touch
// tree 2 either.
func TestOneListenerServesTwoTreesApart(t *testing.T) {
	m := newMultiTree(t)
	m.apply(t)
	treeOf := map[realm.RealmID]string{m.x: string(realm.TreeOf(m.x)), m.y: string(realm.TreeOf(m.y))}
	accountX1, handleX1 := m.account(t, m.x)
	accountY, handleY := m.account(t, m.y)
	want := []string{handleX1, handleY}
	slices.Sort(want)
	if got := m.plane.current.NodeInbounds[m.tag].Accounts; !slices.Equal(got, want) {
		t.Fatalf("listener accounts = %v, want %v", got, want)
	}
	for _, c := range []struct {
		account, handle string
		id              realm.RealmID
	}{{accountX1, handleX1, m.x}, {accountY, handleY, m.y}} {
		line, err := dialRealmChannel(t, m.address, c.account, xraybridge.SyncTarget)
		if err != nil || line != c.handle+" realm "+treeOf[c.id] {
			t.Fatalf("account of %s on the shared listener = %q, %v", c.id, line, err)
		}
	}
	carrierX, carrierY := m.holdCarrier(t, handleX1), m.holdCarrier(t, handleY)
	if carrierX.claim.Principal.Tree != realm.TreeOf(m.x) || carrierY.claim.Principal.Tree != realm.TreeOf(m.y) {
		t.Fatalf("carrier claims name trees %s and %s", carrierX.claim.Principal.Tree, carrierY.claim.Principal.Tree)
	}
	principalY, _ := m.plane.routes.Load().nodePrincipal(m.tag, handleY)

	// A kick in tree 1 rotates X only.
	m.rotate(t, m.x)
	m.apply(t)
	if !carrierX.closed(5 * time.Second) {
		t.Fatal("tree 1's carrier survived tree 1's rotation")
	}
	if carrierY.closed(300 * time.Millisecond) {
		t.Fatal("tree 1's rotation ended tree 2's carrier")
	}
	if current, ok := m.plane.routes.Load().nodePrincipal(m.tag, handleY); !ok || current != principalY {
		t.Fatalf("tree 2's principal after tree 1's rotation = %+v, %v", current, ok)
	}
	if stale, ok := m.plane.routes.Load().nodePrincipal(m.tag, handleX1); !ok || stale.Class != realm.ClassStale {
		t.Fatalf("tree 1's old account = %+v, %v; want stale", stale, ok)
	}
	if line, err := dialRealmChannel(t, m.address, accountX1, xraybridge.ControlTarget); err == nil {
		t.Fatalf("tree 1's old account reached control: %q", line)
	}
	accountX2, handleX2 := m.account(t, m.x)
	if line, err := dialRealmChannel(t, m.address, accountX2, xraybridge.ControlTarget); err != nil || line != handleX2+" realm "+treeOf[m.x] {
		t.Fatalf("tree 1's new account = %q, %v", line, err)
	}
	if line, err := dialRealmChannel(t, m.address, accountY, xraybridge.ControlTarget); err != nil || line != handleY+" realm "+treeOf[m.y] {
		t.Fatalf("tree 2's account after tree 1's rotation = %q, %v", line, err)
	}

	// M leaves tree 1: its keys go, tree 2 carries on.
	m.member[m.x] = false
	m.ring.Forget(m.x)
	m.apply(t)
	if _, ok := m.plane.routes.Load().nodePrincipal(m.tag, handleX2); ok {
		t.Fatal("tree 1's account outlived leaving tree 1")
	}
	if line, err := dialRealmChannel(t, m.address, accountX2, xraybridge.SyncTarget); err == nil {
		t.Fatalf("tree 1's account was accepted after leaving: %q", line)
	}
	if carrierY.closed(300 * time.Millisecond) {
		t.Fatal("leaving tree 1 ended tree 2's carrier")
	}
	if line, err := dialRealmChannel(t, m.address, accountY, xraybridge.SyncTarget); err != nil || line != handleY+" realm "+treeOf[m.y] {
		t.Fatalf("tree 2's account after leaving tree 1 = %q, %v", line, err)
	}
}

// 10 §3.6, 12 §14.2: forwarded traffic that came in from one tree never
// leaves this node into the other. A carried flow of tree 1 is refused at
// egress to every host a node of tree 2 publishes, on any port, by address
// or by name and over TCP or UDP, while tree 2's own flows reach the same
// host; when the hosts swap trees the fence follows the new generation.
func TestCarriedFlowsStayInTheirTree(t *testing.T) {
	m := newMultiTree(t)
	origin, accepted, _ := startObservedEchoOrigin(t)
	host, portText, _ := net.SplitHostPort(origin)
	port, _ := strconv.Atoi(portText)
	originAddress := netip.MustParseAddr(host)
	ports := []egresspolicy.PortRange{{From: 1, To: 65535}}
	allow, err := egresspolicy.NewPolicy(nil, []netip.Prefix{netip.PrefixFrom(originAddress, 32)}, nil, ports)
	if err != nil {
		allow, err = egresspolicy.NewPolicy([]netip.Prefix{netip.PrefixFrom(originAddress, 32)}, nil, nil, ports)
	}
	if err != nil {
		t.Fatal(err)
	}
	m.plane.forwardEgressOverride = &allow
	lookups := atomic.Int32{}
	m.plane.egressLookup = func(_ context.Context, _ string, name string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{originAddress}, nil
	}
	// y2 publishes the origin's host on another port and by name; x2
	// publishes an unrelated address.
	m.published[m.y2] = []realmdir.InboundLocator{pinnedLocator(m.y2, "y-main", net.JoinHostPort(host, "443"), "Y-Node.Example.:8443")}
	m.published[m.x2] = []realmdir.InboundLocator{pinnedLocator(m.x2, "x-main", "10.250.0.2:443")}
	m.apply(t)
	_, handleX := m.account(t, m.x)
	_, handleY := m.account(t, m.y)
	claimX, claimY := m.claim(t, handleX), m.claim(t, handleY)
	request := func(claim rendradapter.OriginClaim, destination string) rendradapter.EgressRequest {
		return rendradapter.EgressRequest{
			Claim:       rendradapter.FlowClaim{Origin: claim, FlowID: [16]byte{1}, PeerInstanceID: rendradapter.PeerInstanceID{1}},
			Destination: rendradapter.Destination{Host: destination, Port: uint16(port)},
		}
	}
	refused := func(claim rendradapter.OriginClaim, destination string) {
		t.Helper()
		denials := m.plane.egressDenials.Load()
		if conn, err := m.plane.dialEgress(context.Background(), request(claim, destination)); err == nil || conn != nil || !errors.Is(err, egresspolicy.ErrAddressDenied) {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("%s flow to %s = %v, want refused", claim.Principal.Tree, destination, err)
		}
		if endpoint, err := m.plane.dialPacketEgress(context.Background(), request(claim, destination)); err == nil || endpoint != nil {
			if endpoint != nil {
				_ = endpoint.Close()
			}
			t.Fatalf("%s packet flow to %s was not refused", claim.Principal.Tree, destination)
		}
		if m.plane.egressDenials.Load() != denials+2 {
			t.Fatal("a refused flow was not counted")
		}
	}
	allowed := func(claim rendradapter.OriginClaim, destination string) {
		t.Helper()
		conn, err := m.plane.dialEgress(context.Background(), request(claim, destination))
		if err != nil {
			t.Fatalf("%s flow to %s: %v", claim.Principal.Tree, destination, err)
		}
		assertConnEcho(t, conn, []byte("same tree"))
		_ = conn.Close()
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("the origin saw no flow")
		}
		endpoint, err := m.plane.dialPacketEgress(context.Background(), request(claim, destination))
		if err != nil {
			t.Fatalf("%s packet flow to %s: %v", claim.Principal.Tree, destination, err)
		}
		_ = endpoint.Close()
	}

	refused(claimX, host)
	before := lookups.Load()
	refused(claimX, "y-node.example")
	if lookups.Load() != before {
		t.Fatal("a name tree 2 publishes was looked up for tree 1")
	}
	refused(claimX, "elsewhere.example") // resolves to tree 2's host
	allowed(claimY, host)
	allowed(claimY, "elsewhere.example")
	select {
	case <-accepted:
		t.Fatal("the origin saw a flow of tree 1")
	default:
	}

	// The hosts swap trees in the next generation.
	m.published[m.x2] = []realmdir.InboundLocator{pinnedLocator(m.x2, "x-main", net.JoinHostPort(host, "443"))}
	m.published[m.y2] = []realmdir.InboundLocator{pinnedLocator(m.y2, "y-main", "10.250.0.3:443")}
	m.apply(t)
	allowed(claimX, host)
	allowed(claimX, "y-node.example") // no longer published; resolves to tree 1's host
	refused(claimY, host)
	refused(claimY, "elsewhere.example")
}

// 15 multi/no-bridge for nesting, with the product's target verifier: a
// tree 1 account asking M to nest to y2, a node of tree 2, is refused
// before any probe, while tree 2's account reaches the same address.
func TestNestingNeverCrossesTrees(t *testing.T) {
	m := newMultiTree(t)
	origin, accepted, _ := startObservedEchoOrigin(t)
	m.published[m.y2] = []realmdir.InboundLocator{pinnedLocator(m.y2, "y-main", origin)}
	m.transitConfigured = true
	verifier, err := transit.NewVerifier(transit.Config{
		Snapshot: m.transitSnapshotPtr.Load,
		Probe: transit.ProberFunc(func(context.Context, transit.Probe) error {
			m.transitProbes.Add(1)
			return nil
		}),
		LocalAddresses: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()} },
	})
	if err != nil {
		t.Fatal(err)
	}
	m.plane.SetTransitTargets(verifier)
	m.apply(t)
	accountX, _ := m.account(t, m.x)
	accountY, _ := m.account(t, m.y)
	if line, err := dialRealmChannel(t, m.address, accountX, origin); err == nil {
		t.Fatalf("tree 1 nested into tree 2: %q", line)
	}
	if m.transitProbes.Load() != 0 {
		t.Fatalf("a cross-tree target was probed %d times", m.transitProbes.Load())
	}
	select {
	case <-accepted:
		t.Fatal("tree 2's node saw tree 1's nested dial")
	default:
	}
	if line, err := dialRealmChannel(t, m.address, accountY, origin); err != nil || line != "hello" {
		t.Fatalf("tree 2's nested dial = %q, %v", line, err)
	}
	if m.transitProbes.Load() != 1 {
		t.Fatalf("probes = %d, want 1", m.transitProbes.Load())
	}
}

func realityRouteLocator(t *testing.T, node identity.NodeID, inboundID, address string) realmdir.InboundLocator {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return realmdir.InboundLocator{NodeID: node, InboundID: inboundID, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true, Packet: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Security: realmdir.LocatorSecurity{Kind: "reality", RealityPublicKey: base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes()),
			RealityShortID: "0123abcd", RealityServerName: "www.example.com"},
		Flow:     "xtls-rprx-vision",
		Locators: []realmdir.Locator{{Address: address}}}
}

// 15 multi/own-users: M's own users may exit through either tree, because
// that is M's own right. A route to x2 and one to y2 compile ready on the
// same plane, each dialling with the credential of its own tree and never
// with the other's.
func TestOwnUsersExitThroughEitherTree(t *testing.T) {
	m := newMultiTree(t)
	m.published[m.x2] = []realmdir.InboundLocator{realityRouteLocator(t, m.x2, "x-main", "10.250.0.2:443")}
	m.published[m.y2] = []realmdir.InboundLocator{realityRouteLocator(t, m.y2, "y-main", "10.250.0.3:443")}
	m.cfg.Revision = 2
	m.cfg.RouteIntents = map[string]configstore.RouteIntent{}
	for _, exit := range []struct {
		id   string
		node identity.NodeID
	}{{"via-x", m.x2}, {"via-y", m.y2}} {
		m.cfg.RouteIntents[exit.id] = configstore.RouteIntent{ID: exit.id, Name: exit.id, Enabled: true, TerminalNodeID: exit.node.String(),
			Networks: []string{"tcp"}, Strategy: route.StrategySelector,
			Paths: []configstore.RoutePath{{ID: "auto", Hops: []configstore.RouteHop{{NodeID: exit.node.String()}}}}}
		settings, _ := json.Marshal(map[string]any{"auth": "password", "accounts": []map[string]string{{"user": "operator", "pass": "synthetic-" + exit.id}}})
		m.cfg.Inbounds = append(m.cfg.Inbounds, configstore.InboundConfig{ID: "user-" + exit.id, Protocol: "socks", Purpose: "user",
			Listen: reserveAddress(t), Enabled: true, RouteIntentID: exit.id, Native: &configstore.NativeInbound{Settings: settings}})
	}
	m.apply(t)
	for id, decision := range map[string]struct {
		node identity.NodeID
		tree realm.TreeID
	}{"via-x": {m.x2, realm.TreeOf(m.x)}, "via-y": {m.y2, realm.TreeOf(m.y)}} {
		binding := m.plane.current.RouteIntents[id]
		if binding.State != xrayconfig.RouteStateReady || len(binding.Plan.Paths) != 1 || len(binding.Plan.Paths[0].Hops) != 1 {
			t.Fatalf("route %s = %+v", id, binding)
		}
		path := binding.Plan.Paths[0]
		if hop := path.Hops[0]; hop.Node != route.NodeID(decision.node) || path.Tree != decision.tree || hop.Decision.Tier != realm.TierFullControl {
			t.Fatalf("route %s path = %+v, want %s in %s", id, path, decision.node, decision.tree)
		}
	}
	encoded, err := m.plane.current.Outbound.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expect := func(id realm.RealmID, node identity.NodeID, inboundID string) string {
		current, _ := m.ring.Current(id)
		root, err := realmkey.DeriveRoot(current.Key, id, current.Epoch)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: inboundID, Protocol: realmkey.ProtocolVLESS})
		if err != nil {
			t.Fatal(err)
		}
		var account string
		_ = credential.WithAccount(func(secret string) error { account = secret; return nil })
		return account
	}
	for _, c := range []struct {
		id       realm.RealmID
		node     identity.NodeID
		inbound  string
		included bool
	}{
		{m.x, m.x2, "x-main", true}, {m.y, m.y2, "y-main", true},
		{m.y, m.x2, "x-main", false}, {m.x, m.y2, "y-main", false},
	} {
		if bytes.Contains(encoded, []byte(expect(c.id, c.node, c.inbound))) != c.included {
			t.Fatalf("outbounds carry the credential of %s for %s: %v, want %v", c.id, c.node, !c.included, c.included)
		}
	}
}
