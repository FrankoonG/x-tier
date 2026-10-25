package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	xnet "github.com/xtls/xray-core/common/net"
)

// The example tree of 10 §4.4 on a real data plane, seen from one node:
// P > C[last] > D > E with S under P, and F, a second child of C, so that D
// has a realm under the last layer it does not reach. Every realm has its
// members; the plane under test is one of them (self).
var handoffRealms = []struct{ name, parent string }{
	{"P", ""}, {"S", "P"}, {"C", "P"}, {"D", "C"}, {"E", "D"}, {"F", "C"},
}

var handoffMembers = map[string][]string{
	"P": {"p1", "p2"}, "S": {"s1"}, "C": {"c1", "c2"}, "D": {"d1", "d2"}, "E": {"e1"}, "F": {"f1"},
}

// handoffPlane is the data plane of one member of the example tree: its
// keyring holds what that member holds (its realm's key, the keys of the
// realms it recognises and the grants of the ancestors that recognise it),
// its directory every realm in view with each member's published inbound.
// The rendr runtime records every onward session the plane starts.
type handoffPlane struct {
	plane      *Plane
	runtime    *handoffRuntime
	cfg        configstore.Config
	self       string
	ids        map[string]realm.RealmID
	nodes      map[string]identity.NodeID
	keys       map[string]realmkey.Key
	epochs     map[string]realm.Epoch
	ring       *realmkey.KeyRing
	snapshot   realm.TreeSnapshot
	tag        string
	generation uint64
	hooked     chan struct{}
}

func newHandoffPlane(t *testing.T, selfNode string) *handoffPlane {
	t.Helper()
	selfRealm := strings.ToUpper(selfNode[:1])
	fixture := realmtest.New(t, realmtest.At(time.Now().UTC()))
	fixture.Realm(selfRealm, 1)
	node := fixture.NodeConfig(strings.ToLower(selfRealm) + "1")
	h := &handoffPlane{cfg: node.Config, self: selfRealm, ids: map[string]realm.RealmID{}, nodes: map[string]identity.NodeID{},
		keys: map[string]realmkey.Key{}, epochs: map[string]realm.Epoch{}, hooked: make(chan struct{}, 16)}
	h.cfg.Revision = 1
	h.cfg.Inbounds[0].Listen = reserveAddress(t)
	h.tag = configstore.InboundRuntimeTag(h.cfg.Inbounds[0])
	seed := byte(60)
	for _, r := range handoffRealms {
		id, err := realm.NewRealmID()
		if err != nil {
			t.Fatal(err)
		}
		h.ids[r.name] = id
		h.epochs[r.name] = realm.FirstEpoch
		if h.keys[r.name], err = realmkey.GenerateKey(); err != nil {
			t.Fatal(err)
		}
		for _, member := range handoffMembers[r.name] {
			seed++
			h.nodes[member] = multiTreeNode(t, seed)
		}
	}
	h.nodes[selfNode] = node.NodeID
	h.rebuild(t)

	plane, err := Start(context.Background(), h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	if err := closeRendrRuntime(plane.currentRendr()); err != nil {
		t.Fatal(err)
	}
	h.runtime = &handoffRuntime{fakeRendrRuntime: newCarrierFakeRuntime(), onward: make(chan *onwardSession, 16)}
	plane.lifecycleMu.Lock()
	plane.rendr = h.runtime
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return h.runtime, nil }
	plane.lifecycleMu.Unlock()
	plane.SetHandoffHook(func() {
		select {
		case h.hooked <- struct{}{}:
		default:
		}
	})
	h.plane = plane
	return h
}

// rebuild derives the snapshot and the keyring of self from the keys and
// epochs of every realm, as the tree's members would hold them.
func (h *handoffPlane) rebuild(t *testing.T) {
	t.Helper()
	h.snapshot = realm.TreeSnapshot{Tree: realm.TreeOf(h.ids[h.self])}
	for _, r := range handoffRealms {
		entry := realm.TreeRealm{ID: h.ids[r.name], Epoch: h.epochs[r.name], LastLayer: r.name == "C"}
		if r.parent != "" {
			entry.Parent = h.ids[r.parent]
		}
		for _, member := range handoffMembers[r.name] {
			entry.Members = append(entry.Members, h.nodes[member])
		}
		h.snapshot.Realms = append(h.snapshot.Realms, entry)
	}
	h.ring = realmkey.NewKeyRing()
	self := h.ids[h.self]
	for _, r := range handoffRealms {
		holders, err := realm.KeyHolders(h.ids[r.name], h.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(holders, self) {
			if err := h.ring.Install(h.ids[r.name], h.epochs[r.name], h.keys[r.name], time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		if realm.Evaluate(self, h.ids[r.name], h.snapshot).Tier == realm.TierDirectForward {
			root, err := realmkey.DeriveRoot(h.keys[r.name], h.ids[r.name], h.epochs[r.name])
			if err != nil {
				t.Fatal(err)
			}
			grant, err := root.ForwardGrant(self, h.epochs[h.self])
			if err != nil {
				t.Fatal(err)
			}
			if err := h.ring.InstallGrant(grant); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// realms is the realm input of the current state.
func (h *handoffPlane) realms(t *testing.T) (*xrayconfig.NodeRealms, *xrayconfig.RouteRealms) {
	t.Helper()
	self := h.ids[h.self]
	view := realmdir.View{Self: self, Tree: h.snapshot}
	address := 10
	for _, r := range handoffRealms {
		held := false
		if holders, _ := realm.KeyHolders(h.ids[r.name], h.snapshot); slices.Contains(holders, self) {
			held = true
		}
		rv := realmdir.RealmView{ID: h.ids[r.name], Epoch: h.epochs[r.name], LastLayer: r.name == "C", Held: held}
		if r.parent != "" {
			rv.Parent = h.ids[r.parent]
		}
		for _, member := range handoffMembers[r.name] {
			address++
			var published []realmdir.InboundLocator
			if r.name != h.self || member != strings.ToLower(h.self)+"1" {
				published = []realmdir.InboundLocator{realityRouteLocator(t, h.nodes[member], "node-in", "203.0.113."+strconv.Itoa(address)+":443")}
			}
			m := multiTreeMember(h.nodes[member], h.ids[r.name], h.epochs[r.name], published)
			m.Profile.Transit = realmdir.TransitOffer{Serve: true}
			rv.Members = append(rv.Members, m)
		}
		view.Realms = append(view.Realms, rv)
	}
	selfNode := h.nodes[strings.ToLower(h.self)+"1"]
	return &xrayconfig.NodeRealms{Node: selfNode, Keys: h.ring, Realms: []realm.RealmID{self}},
		&xrayconfig.RouteRealms{Self: selfNode, Trees: []realmdir.View{view}, Keys: h.ring}
}

func (h *handoffPlane) apply(t *testing.T) {
	t.Helper()
	node, routes := h.realms(t)
	h.generation++
	if err := h.plane.ApplyRealms(context.Background(), h.cfg, node, routes, h.generation); err != nil {
		t.Fatalf("ApplyRealms: %v", err)
	}
}

// claim is the origin claim of the account on self's node inbound that
// resolves to a principal of class for grantee (empty: the realm account).
func (h *handoffPlane) claim(t *testing.T, class realm.PrincipalClass, grantee string) rendradapter.OriginClaim {
	t.Helper()
	routes := h.plane.routes.Load()
	for key, principal := range routes.nodePrincipals {
		if principal.Class != class || (grantee != "" && principal.Grantee != h.ids[grantee]) {
			continue
		}
		tag, handle := accountKeyParts(key)
		return rendradapter.OriginClaim{Assurance: rendradapter.OriginAssuranceXrayBearer, Principal: principal,
			InboundTag: tag, PrincipalHandle: handle, KeyFingerprint: routes.nodeFingerprints[key]}
	}
	t.Fatalf("no %s account for %q on %s's inbound", class, grantee, h.self)
	return rendradapter.OriginClaim{}
}

func (h *handoffPlane) request(claim rendradapter.OriginClaim, exit ...string) rendradapter.EgressRequest {
	r := rendradapter.EgressRequest{
		Claim:       rendradapter.FlowClaim{Origin: claim, FlowID: [16]byte{7}, PeerInstanceID: rendradapter.PeerInstanceID{7}},
		Destination: rendradapter.Destination{Host: "origin.example", Port: 8443},
	}
	for _, node := range exit {
		r.Destination.Exit = append(r.Destination.Exit, h.nodes[node])
	}
	return r
}

// handOff asks the plane to hand request off and, the first time a leg is
// wanted, compiles it the way the daemon does when the hook wakes it.
func (h *handoffPlane) handOff(t *testing.T, request rendradapter.EgressRequest) (net.Conn, error) {
	t.Helper()
	type outcome struct {
		conn net.Conn
		err  error
	}
	done := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		conn, err := h.plane.dialEgress(ctx, request)
		done <- outcome{conn, err}
	}()
	for {
		select {
		case <-h.hooked:
			h.apply(t)
		case o := <-done:
			return o.conn, o.err
		}
	}
}

// onwardSession is one session the plane started towards a hand-off's
// exit; far is the other end of the stream it got.
type onwardSession struct {
	tag    string
	target rendradapter.Destination
	far    net.Conn
	ended  chan struct{}
}

// handoffRuntime is a rendr runtime whose client sessions are pipes: it
// records what each was opened for and ends it with its context, as the
// real runtime does.
type handoffRuntime struct {
	*fakeRendrRuntime
	onward chan *onwardSession
}

func (r *handoffRuntime) DialWithCarrier(ctx context.Context, tag string, target rendradapter.Destination, binding *rendradapter.CarrierBinding) (net.Conn, error) {
	near, far := net.Pipe()
	session := &onwardSession{tag: tag, target: target, far: far, ended: make(chan struct{})}
	var once sync.Once
	end := func() {
		once.Do(func() {
			_ = near.Close()
			if binding != nil && binding.Release != nil {
				_ = binding.Release()
			}
			close(session.ended)
		})
	}
	context.AfterFunc(ctx, end)
	r.onward <- session
	return &endingConn{Conn: near, end: end}, nil
}

func (r *handoffRuntime) SetPacketEgressDialer(rendradapter.PacketEgressDialer) error { return nil }

// DialPacketWithCarrier answers a packet session with a fixed remote, as a
// terminal's acknowledgement names one; datagrams written go to the
// session's far end.
func (r *handoffRuntime) DialPacketWithCarrier(ctx context.Context, tag string, target rendradapter.Destination, binding *rendradapter.CarrierBinding) (net.PacketConn, error) {
	near, far := net.Pipe()
	session := &onwardSession{tag: tag, target: target, far: far, ended: make(chan struct{})}
	packet := &onwardPacket{Conn: near, remote: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 53}}
	var once sync.Once
	packet.end = func() {
		once.Do(func() {
			_ = near.Close()
			if binding != nil && binding.Release != nil {
				_ = binding.Release()
			}
			close(session.ended)
		})
	}
	context.AfterFunc(ctx, packet.end)
	r.onward <- session
	return packet, nil
}

type onwardPacket struct {
	net.Conn
	remote *net.UDPAddr
	end    func()
}

func (c *onwardPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.remote, err
}
func (c *onwardPacket) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
func (c *onwardPacket) RemoteAddr() net.Addr                      { return c.remote }
func (c *onwardPacket) Close() error                              { c.end(); return nil }

type endingConn struct {
	net.Conn
	end func()
}

func (c *endingConn) Close() error { c.end(); return nil }

func (h *handoffPlane) nextOnward(t *testing.T) *onwardSession {
	t.Helper()
	select {
	case s := <-h.runtime.onward:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no onward session was started")
		return nil
	}
}

func (h *handoffPlane) noOnward(t *testing.T) {
	t.Helper()
	select {
	case s := <-h.runtime.onward:
		t.Fatalf("an onward session was started for %+v", s.target)
	default:
	}
}

func handoffCount(plane *Plane, class realm.PrincipalClass, grantee realm.RealmID) (handoffs, refused uint64) {
	for _, row := range plane.PrincipalCounts() {
		if row.Class == class && row.Grantee == grantee {
			handoffs += row.Handoffs
			refused += row.Refused
		}
	}
	return handoffs, refused
}

// 13 §8.2 at C1: D's session ends here and C1 starts its own towards P1 on
// an onward leg of its own, compiled on demand with C's tier and grant. E,
// under D, hands off at C too. The leg is compiled once for both; the
// onward session keeps the destination, and P1, which C reaches directly,
// gets no further hand-off.
func TestHandoffCarriesTheFlowOnAlongItsOwnLeg(t *testing.T) {
	h := newHandoffPlane(t, "c1")
	h.apply(t)
	before := h.plane.HandoffGeneration()
	conn, err := h.handOff(t, h.request(h.claim(t, realm.ClassGrant, "D"), "p1"))
	if err != nil {
		t.Fatalf("D's hand-off at c1: %v", err)
	}
	defer conn.Close()
	onward := h.nextOnward(t)
	if !strings.HasPrefix(onward.tag, "handoff-") || onward.target.Host != "origin.example" || onward.target.Port != 8443 || onward.target.Handoff() {
		t.Fatalf("onward session %q for %+v", onward.tag, onward.target)
	}
	if h.plane.HandoffGeneration() != before+1 {
		t.Fatalf("hand-off generation %d, want %d", h.plane.HandoffGeneration(), before+1)
	}
	key := xrayconfig.Handoff{Tree: realm.TreeOf(h.ids["C"]), Exit: []identity.NodeID{h.nodes["p1"]}}.Key()
	leg := h.plane.routes.Load().handoffs[key]
	if leg.State != xrayconfig.RouteStateReady || leg.Plan.Paths[0].Hops[0].Node != route.NodeID(h.nodes["p1"]) || leg.Plan.Paths[0].Hops[0].Decision.Tier != realm.TierDirectForward {
		t.Fatalf("onward leg = %+v", leg)
	}
	// Bytes cross: what the accepted session writes reaches the onward one.
	go func() { _, _ = conn.Write([]byte("handed off")) }()
	buffer := make([]byte, 10)
	if _, err := onward.far.Read(buffer); err != nil || string(buffer) != "handed off" {
		t.Fatalf("onward read %q, %v", buffer, err)
	}

	second, err := h.handOff(t, h.request(h.claim(t, realm.ClassGrant, "E"), "p1"))
	if err != nil {
		t.Fatalf("E's hand-off at c1: %v", err)
	}
	defer second.Close()
	if s := h.nextOnward(t); s.tag != onward.tag {
		t.Fatalf("E's flow went out on %q, D's on %q: one leg serves both", s.tag, onward.tag)
	}
	if h.plane.HandoffGeneration() != before+1 {
		t.Fatal("the same leg was asked for twice")
	}
	if n, _ := handoffCount(h.plane, realm.ClassGrant, h.ids["D"]); n != 1 {
		t.Fatalf("D's grant counts %d hand-offs, want 1", n)
	}

	// A packet session is handed off along the same leg; its endpoint
	// takes the remote the next terminal answered with.
	endpoint, err := h.plane.dialPacketEgress(context.Background(), h.request(h.claim(t, realm.ClassGrant, "D"), "p1"))
	if err != nil {
		t.Fatalf("D's packet hand-off: %v", err)
	}
	defer endpoint.Close()
	if s := h.nextOnward(t); s.tag != onward.tag || endpoint.RemoteAddr().String() != "198.51.100.9:53" {
		t.Fatalf("packet hand-off on %q, remote %s", s.tag, endpoint.RemoteAddr())
	} else {
		go func() { _, _ = endpoint.Write([]byte("dgram")) }()
		got := make([]byte, 5)
		if _, err := s.far.Read(got); err != nil || string(got) != "dgram" {
			t.Fatalf("onward datagram %q, %v", got, err)
		}
	}

	// Along P: a hand-written tail after the hand-off.
	third, err := h.handOff(t, h.request(h.claim(t, realm.ClassGrant, "D"), "p2", "p1"))
	if err != nil {
		t.Fatalf("D's hand-off along p2 / p1: %v", err)
	}
	defer third.Close()
	if s := h.nextOnward(t); s.tag == onward.tag {
		t.Fatal("p2 / p1 went out on p1's leg")
	}
}

// 12 §10.2: the hand-off node itself refuses every request the three rules
// do not allow, before it wants a leg, starts a session or answers: the
// session is reset unanswered (rendradapter.ErrRefused) and the refusal is
// counted for the principal.
func TestHandoffRefusesWhatTheRulesDoNotAllow(t *testing.T) {
	h := newHandoffPlane(t, "c1")
	h.apply(t)
	before := h.plane.HandoffGeneration()
	for name, c := range map[string]struct {
		class   realm.PrincipalClass
		grantee string
		exit    []string
	}{
		// Rule 1: C's own account (also P's members') never hands off.
		"realm principal to D below": {realm.ClassRealm, "", []string{"d1"}},
		"realm principal to P":       {realm.ClassRealm, "", []string{"p1"}},
		// Rule 2: D over S, F and C itself is not via_forward.
		"D to sibling S":   {realm.ClassGrant, "D", []string{"s1"}},
		"D to F under C":   {realm.ClassGrant, "D", []string{"f1"}},
		"D to C2":          {realm.ClassGrant, "D", []string{"c2"}},
		"D to this node":   {realm.ClassGrant, "D", []string{"c1"}},
		"D to P, then S":   {realm.ClassGrant, "D", []string{"p1", "s1"}},
		"D to P, then D2":  {realm.ClassGrant, "D", []string{"p1", "d2"}},
		"F to D, a cousin": {realm.ClassGrant, "F", []string{"d1"}},
	} {
		claim := h.claim(t, c.class, c.grantee)
		_, refusedBefore := handoffCount(h.plane, c.class, claim.Principal.Grantee)
		conn, err := h.plane.dialEgress(context.Background(), h.request(claim, c.exit...))
		if err == nil || conn != nil || !errors.Is(err, rendradapter.ErrRefused) {
			t.Fatalf("%s: conn %v, err %v; want a silent refusal", name, conn, err)
		}
		if _, refused := handoffCount(h.plane, c.class, claim.Principal.Grantee); refused != refusedBefore+1 {
			t.Fatalf("%s: the refusal was not counted", name)
		}
		if endpoint, err := h.plane.dialPacketEgress(context.Background(), h.request(claim, c.exit...)); err == nil || endpoint != nil || !errors.Is(err, rendradapter.ErrRefused) {
			t.Fatalf("%s: packet hand-off %v, %v", name, endpoint, err)
		}
	}
	h.noOnward(t)
	if h.plane.HandoffGeneration() != before {
		t.Fatal("a refused hand-off asked for a leg")
	}
}

// Rule 3 at D1: E's first hop towards P is C, the last layer, not D.
func TestHandoffRefusesAtTheWrongFirstHop(t *testing.T) {
	h := newHandoffPlane(t, "d1")
	h.apply(t)
	conn, err := h.plane.dialEgress(context.Background(), h.request(h.claim(t, realm.ClassGrant, "E"), "p1"))
	if err == nil || conn != nil || !errors.Is(err, rendradapter.ErrRefused) {
		t.Fatalf("E's hand-off at d1: %v, %v", conn, err)
	}
	h.noOnward(t)
}

// A leg's sessions end with its authority: when P rotates, the grant P
// issued C changes, the leg's credential with it, and the onward session
// started under the old one ends. A new hand-off gets the new leg.
func TestHandoffLegRetiresWithItsAuthority(t *testing.T) {
	h := newHandoffPlane(t, "c1")
	h.apply(t)
	conn, err := h.handOff(t, h.request(h.claim(t, realm.ClassGrant, "D"), "p1"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	onward := h.nextOnward(t)
	var err2 error
	h.epochs["P"]++
	if h.keys["P"], err2 = realmkey.GenerateKey(); err2 != nil {
		t.Fatal(err2)
	}
	h.rebuild(t)
	h.apply(t)
	select {
	case <-onward.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the onward session outlived its leg's credential")
	}
	again, err := h.handOff(t, h.request(h.claim(t, realm.ClassGrant, "D"), "p1"))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if s := h.nextOnward(t); s.tag != onward.tag {
		t.Fatalf("the new session went out on %q", s.tag)
	}
}

// Without a compile the session cannot wait forever: its handshake ends
// it, and it is answered (egress unavailable), not refused: the rules
// allowed it.
func TestHandoffGivesUpWithItsHandshake(t *testing.T) {
	h := newHandoffPlane(t, "c1")
	h.apply(t)
	h.plane.SetHandoffHook(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	conn, err := h.plane.dialEgress(ctx, h.request(h.claim(t, realm.ClassGrant, "D"), "p1"))
	if err == nil || conn != nil || errors.Is(err, rendradapter.ErrRefused) || !errors.Is(err, errHandoffUnavailable) {
		t.Fatalf("conn %v, err %v", conn, err)
	}
	h.noOnward(t)
}

func testLeg(name string) xrayconfig.Handoff {
	return xrayconfig.Handoff{Tree: realm.TreeID(name), Exit: []identity.NodeID{"n"}}
}

func testShare(branch int) handoffShare {
	return handoffShare{tree: "t", branch: realm.RealmID("b" + strconv.Itoa(branch))}
}

// The demand is bounded: once MaxHandoffs legs were wanted recently, a new
// one is refused for capacity rather than evicting a leg in use.
func TestHandoffDemandIsBounded(t *testing.T) {
	var d handoffDemand
	now := time.Now()
	branches := xrayconfig.MaxHandoffs / maxHandoffLegsPerBranch
	for index := range xrayconfig.MaxHandoffs {
		if changed, ok := d.want(testLeg("t"+strconv.Itoa(index)), testShare(index%branches), now); !changed || !ok {
			t.Fatalf("leg %d: changed %v ok %v", index, changed, ok)
		}
	}
	if _, ok := d.want(testLeg("extra"), testShare(branches), now); ok {
		t.Fatal("a leg past the bound was taken while every leg is in use")
	}
	if changed, ok := d.want(testLeg("extra"), testShare(branches), now.Add(handoffDemandHold+time.Second)); !changed || !ok {
		t.Fatal("an idle leg was not evicted for a new one")
	}
	if legs, generation := d.snapshot(); len(legs) != xrayconfig.MaxHandoffs || generation != xrayconfig.MaxHandoffs+1 {
		t.Fatalf("legs %d generation %d", len(legs), generation)
	}
	share := testShare(0)
	for range maxHandoffSessionsPerBranch {
		if !d.acquire(share, "") {
			t.Fatal("a session slot was refused under the bound")
		}
	}
	if d.acquire(share, "") {
		t.Fatal("one branch took more than its share of hand-off sessions")
	}
	d.release(share, "")
	if !d.acquire(share, "") {
		t.Fatal("a released slot was not reusable")
	}
}

// One branch below the hand-off node's realm cannot want every leg: past
// its share it waits for one of its own to go idle, and the other branches
// still get theirs.
func TestHandoffLegsAreSharedOutPerBranch(t *testing.T) {
	var d handoffDemand
	now := time.Now()
	greedy, other := testShare(0), testShare(1)
	for index := range maxHandoffLegsPerBranch {
		if _, ok := d.want(testLeg("g"+strconv.Itoa(index)), greedy, now); !ok {
			t.Fatalf("leg %d of the branch's share was refused", index)
		}
	}
	if _, ok := d.want(testLeg("g-extra"), greedy, now); ok {
		t.Fatal("a branch wanted more than its share of legs")
	}
	if changed, ok := d.want(testLeg("o"), other, now); !changed || !ok {
		t.Fatal("another branch was left without a leg")
	}
	// Another branch reusing a leg the greedy one wants takes nothing new.
	if changed, ok := d.want(testLeg("g0"), other, now); changed || !ok {
		t.Fatalf("a shared leg: changed %v ok %v", changed, ok)
	}
	later := now.Add(handoffDemandHold + time.Second)
	d.want(testLeg("o"), other, later)
	if changed, ok := d.want(testLeg("g-extra"), greedy, later); !changed || !ok {
		t.Fatal("the branch's own idle leg was not evicted for its new one")
	}
	legs, _ := d.snapshot()
	if len(legs) != maxHandoffLegsPerBranch+1 || !slices.ContainsFunc(legs, func(leg xrayconfig.Handoff) bool { return leg.Tree == "o" }) {
		t.Fatalf("the branch evicted another branch's leg: %v", legs)
	}
}

// A leg that carries sessions is never evicted, however long ago it was
// wanted: a long session is not cut for somebody else's new leg.
func TestHandoffLegInUseIsNotEvicted(t *testing.T) {
	var d handoffDemand
	now := time.Now()
	branches := xrayconfig.MaxHandoffs / maxHandoffLegsPerBranch
	keys := make([]string, 0, xrayconfig.MaxHandoffs)
	for index := range xrayconfig.MaxHandoffs {
		leg := testLeg("t" + strconv.Itoa(index))
		share := testShare(index % branches)
		d.want(leg, share, now)
		// Sessions are held on every leg; within one branch's bound.
		if index < maxHandoffSessionsPerBranch*branches && !d.acquire(share, leg.Key()) {
			t.Fatalf("leg %d: no session slot", index)
		}
		keys = append(keys, leg.Key())
	}
	later := now.Add(2 * handoffDemandHold)
	if _, ok := d.want(testLeg("extra"), testShare(branches), later); ok {
		t.Fatal("a leg carrying sessions was evicted")
	}
	d.release(testShare(5%branches), keys[5])
	if changed, ok := d.want(testLeg("extra"), testShare(branches), later); !changed || !ok {
		t.Fatal("the leg whose session ended was not evicted")
	}
	legs, _ := d.snapshot()
	if slices.ContainsFunc(legs, func(leg xrayconfig.Handoff) bool { return leg.Key() == keys[5] }) {
		t.Fatal("another leg than the idle one was evicted")
	}
}

// The share is the branch right below the hand-off node's realm: realms a
// descendant adopts under itself count as that descendant.
func TestHandoffShareIsTheBranch(t *testing.T) {
	ids := map[string]realm.RealmID{}
	var tree realm.TreeSnapshot
	for _, r := range handoffRealms {
		ids[r.name] = realm.RealmID("realm-" + r.name)
		entry := realm.TreeRealm{ID: ids[r.name]}
		if r.parent != "" {
			entry.Parent = realm.RealmID("realm-" + r.parent)
		}
		tree.Realms = append(tree.Realms, entry)
	}
	tree.Tree = realm.TreeOf(ids["C"])
	for grantee, branch := range map[string]string{"D": "D", "E": "D", "F": "F"} {
		share, ok := handoffShareOf(tree, ids["C"], ids[grantee])
		if !ok || share != (handoffShare{tree: tree.Tree, branch: ids[branch]}) {
			t.Fatalf("share of %s = %+v %v, want branch %s", grantee, share, ok, branch)
		}
	}
	for _, outside := range []string{"P", "S", "C"} {
		if share, ok := handoffShareOf(tree, ids["C"], ids[outside]); ok {
			t.Fatalf("%s, not below C, has share %+v", outside, share)
		}
	}
}

// 13 §8.2 at D1: a route handed off at C1 names p1 in its sessions' OPEN;
// the session itself goes to C1 on the route's outbound.
func TestRouteSessionsNameTheHandoffSequence(t *testing.T) {
	h := newHandoffPlane(t, "d1")
	settings, _ := json.Marshal(map[string]any{"auth": "noauth"})
	h.cfg.Revision = 2
	h.cfg.RouteIntents = map[string]configstore.RouteIntent{"via-p1": {ID: "via-p1", Name: "via p1", Enabled: true,
		TerminalNodeID: h.nodes["p1"].String(), Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector,
		Paths: []configstore.RoutePath{{ID: "auto", Hops: []configstore.RouteHop{{NodeID: h.nodes["p1"].String()}}}}}}
	h.cfg.Inbounds = append(h.cfg.Inbounds, configstore.InboundConfig{ID: "user-via", Protocol: "socks", Purpose: "user",
		Listen: reserveAddress(t), Enabled: true, RouteIntentID: "via-p1", Native: &configstore.NativeInbound{Settings: settings}})
	h.apply(t)
	binding := h.plane.current.RouteIntents["via-p1"]
	if binding.State != xrayconfig.RouteStateReady || !slices.Equal(binding.Exit, []identity.NodeID{h.nodes["p1"]}) {
		t.Fatalf("route via-p1 = %s %+v exit %v", binding.State, binding.Error, binding.Exit)
	}
	userTag := configstore.InboundRuntimeTag(h.cfg.Inbounds[len(h.cfg.Inbounds)-1])
	conn, err := h.plane.Dial(context.Background(), xraybridge.UserRequest{InboundTag: userTag,
		Target: xnet.TCPDestination(xnet.DomainAddress("origin.example"), 443)})
	if err != nil {
		t.Fatalf("user dial on via-p1: %v", err)
	}
	defer conn.Close()
	s := h.nextOnward(t)
	if s.tag != binding.OutboundTag || !slices.Equal(s.target.Exit, []identity.NodeID{h.nodes["p1"]}) || s.target.Host != "origin.example" {
		t.Fatalf("session %q for %+v, want %q with exit [p1]", s.tag, s.target, binding.OutboundTag)
	}
	if hop := binding.Plan.Paths[0].Hops[0].Node; hop != route.NodeID(h.nodes["c1"]) && hop != route.NodeID(h.nodes["c2"]) {
		t.Fatalf("the route's session goes to %s, not a C member", hop)
	}
}
