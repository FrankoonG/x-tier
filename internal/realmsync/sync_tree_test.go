package realmsync

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// The tree harness runs real Services on the nodes of a realmtest tree: the
// example tree of 10 §4.4 (P > S, P > C[last layer] > D > E). Each node's
// keyring holds what WP3.1 delivers (realmtest.Tree.KeyRing): its realm, the
// descendants it recognises and the grants of the ancestors recognising it.
// The dialer resolves an account the way the compiled principal table does
// (12 §9.1): the realm account of the server's realm and one grant account
// per descendant the server holds. Every request a node sends is logged with
// the account it used.

type treeCall struct {
	client    string
	principal realm.Principal
	path      string
}

type treeNode struct {
	*realmtest.Node
	svc     *Service
	address string
	net     *treeNet
}

type treeNet struct {
	t      *testing.T
	tree   *realmtest.Tree
	clock  *clock
	mu     sync.Mutex
	nodes  map[string]*treeNode
	byName map[string]*treeNode
	calls  []treeCall

	P, S, C, D, E *realmtest.Realm
}

// treeDialer is one node's Dialer.
type treeDialer struct {
	net    *treeNet
	client *treeNode
}

func (d treeDialer) DialService(_ context.Context, target Target, service string) (net.Conn, error) {
	n := d.net
	n.mu.Lock()
	server := n.nodes[target.Address]
	n.mu.Unlock()
	if server == nil || server.ID != target.Node {
		return nil, errOffline
	}
	principal, ok := server.account(target.Credential)
	if !ok {
		return nil, errOffline // Xray authentication fails silently
	}
	handle, _ := principal.Handle()
	client, served := net.Pipe()
	conn := &treeConn{Conn: served, service: service, handle: handle, source: d.client.ip(),
		principal: func() (realm.Principal, bool) { return server.account(target.Credential) }}
	go func() { _ = server.svc.ServeConn(context.Background(), conn) }()
	return &auditConn{Conn: client, net: n, client: d.client.Name, principal: target.Credential.Principal()}, nil
}

type treeConn struct {
	net.Conn
	service   string
	handle    string
	source    netip.Addr
	principal func() (realm.Principal, bool)
}

func (c *treeConn) Service() string                    { return c.service }
func (c *treeConn) Principal() (realm.Principal, bool) { return c.principal() }
func (c *treeConn) Handle() string                     { return c.handle }
func (c *treeConn) Source() netip.Addr                 { return c.source }

// auditConn logs the request line of every call the client sends.
type auditConn struct {
	net.Conn
	net       *treeNet
	client    string
	principal realm.Principal
}

func (c *auditConn) Write(p []byte) (int, error) {
	if rest, ok := strings.CutPrefix(string(p), "POST "); ok {
		path, _, _ := strings.Cut(rest, " ")
		path = strings.TrimPrefix(path, "http://sync.xtier.invalid")
		c.net.mu.Lock()
		c.net.calls = append(c.net.calls, treeCall{client: c.client, principal: c.principal, path: path})
		c.net.mu.Unlock()
	}
	return c.Conn.Write(p)
}

func (node *treeNode) ip() netip.Addr {
	host, _, _ := net.SplitHostPort(node.address)
	return netip.MustParseAddr(host)
}

// account resolves a presented credential against the server's keyring.
func (node *treeNode) account(credential realmkey.InboundCredential) (realm.Principal, bool) {
	target := credential.Target()
	if target.Node != node.ID || target.InboundID != testInbound {
		return realm.Principal{}, false
	}
	presented := ""
	if credential.WithAccount(func(account string) error { presented = account; return nil }) != nil {
		return realm.Principal{}, false
	}
	matches := func(source realmkey.CredentialSource) bool {
		mine, err := realmkey.DeriveInboundCredential(source, target)
		if err != nil {
			return false
		}
		match := false
		_ = mine.WithAccount(func(account string) error { match = hmac.Equal([]byte(account), []byte(presented)); return nil })
		return match
	}
	own := node.Realm().ID
	info, ok := node.Store.Realm(own)
	if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent {
		return realm.Principal{}, false
	}
	ring := node.Store.KeyRing()
	current, ok := ring.Current(own)
	if !ok {
		return realm.Principal{}, false
	}
	for _, held := range ring.Epochs(own) {
		root, err := realmkey.DeriveRoot(held.Key, own, held.Epoch)
		if err != nil {
			continue
		}
		if matches(root) {
			p := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(own), Realm: own, Epoch: held.Epoch, Tier: realm.TierFullControl}
			if held.Epoch != current.Epoch {
				p.Class, p.Tier = realm.ClassStale, ""
			}
			return p, true
		}
		if held.Epoch != current.Epoch {
			continue
		}
		for _, descendant := range ring.Realms() {
			if descendant == own {
				continue
			}
			key, ok := ring.Current(descendant)
			if !ok {
				continue
			}
			grant, err := root.ForwardGrant(descendant, key.Epoch)
			if err == nil && matches(grant) {
				return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(own), Realm: own, Epoch: held.Epoch,
					Grantee: descendant, GranteeEpoch: key.Epoch, Tier: realm.TierDirectForward}, true
			}
		}
	}
	return realm.Principal{}, false
}

func (node *treeNode) tree() realm.TreeID { return realm.TreeOf(node.Realm().ID) }

func (node *treeNode) peer() peer {
	locator := node.local().Inbounds[0]
	locator.NodeID = node.ID
	return peer{node: node.ID, inbounds: []realmdir.InboundLocator{locator}}
}

func (node *treeNode) local() LocalInfo {
	return LocalInfo{DisplayName: node.Name, Inbounds: []realmdir.InboundLocator{{
		InboundID: testInbound, Purpose: "node", Protocol: "vless", Network: realmdir.LocatorNetwork{Stream: true},
		Transport: realmdir.LocatorTransport{Type: "tcp"}, Locators: []realmdir.Locator{{Address: node.address}},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32)},
	}}}
}

// publish signs a realm-level record as node, the way a tree operation
// (WP3.1) writes child links and grants.
func (node *treeNode) publish(t *testing.T, home realm.RealmID, payload realmdir.Payload) addressbook.SignedRecord {
	t.Helper()
	s := node.svc
	s.mu.Lock()
	dir := s.dirs[node.tree()]
	next, record, err := dir.Publish(context.Background(), s.env(), s.signer, home, payload)
	if err != nil {
		s.mu.Unlock()
		t.Fatalf("%s publishes %s in %s: %v", node.Name, payload.Kind(), home, err)
	}
	s.dirs[node.tree()] = next
	_ = s.saveLocked()
	s.mu.Unlock()
	s.refreshRoutes()
	return record
}

func (node *treeNode) view(t *testing.T) realmdir.View {
	t.Helper()
	view, err := node.svc.View(node.tree())
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// quiet drops the node's debounced pushes, so only the rounds the test runs
// move records.
func (node *treeNode) quiet() {
	s := node.svc
	s.pushMu.Lock()
	if s.pushTimer != nil {
		s.pushTimer.Stop()
		s.pushTimer = nil
	}
	s.pushPending = map[realm.TreeID]bool{}
	s.pushMu.Unlock()
	// Not workers.Wait: another node's request may start work here while
	// the count is zero, which a WaitGroup forbids during a Wait (the race
	// detector reports it).
	for s.active.Load() > 0 {
		time.Sleep(time.Millisecond)
	}
}

func (n *treeNet) node(name string) *treeNode { return n.byName[name] }

func (n *treeNet) all() []*treeNode {
	var out []*treeNode
	for _, node := range n.tree.Nodes() {
		out = append(out, n.byName[node.Name])
	}
	return out
}

// round runs one maintenance round on every node in tree order.
func (n *treeNet) round() {
	for _, node := range n.all() {
		n.clock.Advance(SummaryInterval + time.Second)
		node.svc.SyncNow(context.Background())
		node.quiet()
	}
}

func (n *treeNet) callsSince(mark int) []treeCall {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.calls[mark:])
}

func (n *treeNet) mark() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.calls)
}

// exampleTreeNet builds the example tree with Services on every node, has
// the parent members write the child links, lets every link carry its
// first records (as adoption leaves them, 11 §11.2) and runs sync rounds
// until the views settle.
func exampleTreeNet(t *testing.T) *treeNet {
	t.Helper()
	tr := realmtest.New(t)
	n := &treeNet{t: t, tree: tr, clock: &clock{now: tr.Now()}, nodes: map[string]*treeNode{}, byName: map[string]*treeNode{}}
	n.P = tr.Realm("P", 2)
	n.S = tr.Realm("S", 1, realmtest.Parent(n.P))
	n.C = tr.Realm("C", 1, realmtest.Parent(n.P))
	tr.MarkLastLayer(n.C)
	n.D = tr.Realm("D", 1, realmtest.Parent(n.C))
	n.E = tr.Realm("E", 1, realmtest.Parent(n.D))
	rings := map[string]*realmkey.KeyRing{}
	for _, node := range tr.Nodes() {
		rings[node.Name] = tr.KeyRing(node.Name)
	}
	for index, node := range tr.Nodes() {
		node.Store.KeyRing().ReplaceAll(rings[node.Name])
		tn := &treeNode{Node: node, address: "10.0.2." + strconv.Itoa(index+1) + ":443", net: n}
		svc, err := Open(Config{Store: node.Store, Identity: node.Identity, Recipient: node.Recipient.Public(),
			Dialer: treeDialer{net: n, client: tn}, Now: n.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		tn.svc = svc
		n.nodes[tn.address], n.byName[node.Name] = tn, tn
		svc.SetLocal(tn.local())
		tn.quiet()
	}
	p1, c1, d1 := n.node("p1"), n.node("c1"), n.node("d1")
	p1.publish(t, n.S.ID, realmdir.ChildLink{ParentRealmID: n.P.ID, ChildRealmID: n.S.ID, ChildDisplayName: "S", Version: 1})
	p1.publish(t, n.C.ID, realmdir.ChildLink{ParentRealmID: n.P.ID, ChildRealmID: n.C.ID, ChildDisplayName: "C", LastLayer: true, Version: 1})
	c1.publish(t, n.D.ID, realmdir.ChildLink{ParentRealmID: n.C.ID, ChildRealmID: n.D.ID, ChildDisplayName: "D", Version: 1})
	d1.publish(t, n.E.ID, realmdir.ChildLink{ParentRealmID: n.D.ID, ChildRealmID: n.E.ID, ChildDisplayName: "E", Version: 1})

	// The members of P meet (as their joins would have made them), and each
	// parent member pushes its view down to the child it just linked.
	p2 := n.node("p2")
	sess, err := p1.svc.open(context.Background(), n.P.ID, n.P.Epoch(), p2.peer())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p1.svc.exchange(context.Background(), p1.tree(), sess); err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	for _, link := range []struct {
		parent, child *treeNode
		realm         *realmtest.Realm
	}{{p1, n.node("s1"), n.S}, {p1, c1, n.C}, {c1, d1, n.D}, {d1, n.node("e1"), n.E}} {
		if link.parent.svc.pushDownTo(context.Background(), link.parent.tree(), link.realm.ID, []peer{link.child.peer()}) != 1 {
			t.Fatalf("%s cannot push down to %s", link.parent.Name, link.child.Name)
		}
	}
	for range 4 {
		n.round()
	}
	return n
}

// 10 §5, 12 §4.1, 14 WP3.3: after the tree's own sync, every node's
// directory lists exactly the realms of the table, with every member and
// its inbound, and D and E reach P only through C.
func TestTreeSyncGivesEveryNodeItsView(t *testing.T) {
	n := exampleTreeNet(t)
	name := map[realm.RealmID]string{n.P.ID: "P", n.S.ID: "S", n.C.ID: "C", n.D.ID: "D", n.E.ID: "E"}
	upper, whole := []string{"C", "P", "S"}, []string{"C", "D", "E", "P", "S"}
	want := map[string][]string{"p1": upper, "p2": upper, "s1": upper, "c1": whole, "d1": whole, "e1": whole}
	members := map[string]int{"P": 2, "S": 1, "C": 1, "D": 1, "E": 1}
	for _, node := range n.all() {
		view := node.view(t)
		var got []string
		for _, rv := range view.Realms {
			got = append(got, name[rv.ID])
			ready := 0
			for _, m := range rv.Members {
				if !m.Behind && m.Profile != nil && len(m.Inbounds) == 1 {
					ready++
				}
			}
			if ready != members[name[rv.ID]] {
				t.Errorf("%s sees %d of %d members of %s with their inbound", node.Name, ready, members[name[rv.ID]], name[rv.ID])
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want[node.Name]) {
			t.Errorf("%s sees %v, want %v", node.Name, got, want[node.Name])
		}
		topology, err := localview.Build(node.ID, view)
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range topology.Nodes {
			if other.Realm != n.P.ID || (node.Realm() != n.D && node.Realm() != n.E) {
				continue
			}
			if other.Decision.Tier != realm.TierViaForward || other.Decision.FirstHopRealm != n.C.ID || other.Usable() {
				t.Errorf("%s reaches %s as %+v, want via C only", node.Name, other.DisplayName, other.Decision)
			}
		}
	}
}

// 12 §4.2, §4.3, 14 WP3.3: nothing of D and E, not even child_link(C→D),
// is stored on P's or S's nodes, in memory or in the state object.
func TestNothingBelowTheLastLayerReachesTheUpperRealms(t *testing.T) {
	n := exampleTreeNet(t)
	for _, name := range []string{"p1", "p2", "s1"} {
		node := n.node(name)
		node.svc.mu.Lock()
		dir := node.svc.dirs[node.tree()]
		node.svc.mu.Unlock()
		encoded, err := dir.Encode()
		if err != nil {
			t.Fatal(err)
		}
		for _, stored := range [][]byte{encoded, node.Store.Directory()} {
			for _, below := range []*realmtest.Realm{n.D, n.E} {
				if strings.Contains(string(stored), string(below.ID)) {
					t.Fatalf("%s stores something naming %s", name, below.Name)
				}
			}
		}
		for _, id := range dir.Realms() {
			state, _ := dir.State(id)
			for _, record := range state.Records(n.clock.Now()) {
				signer := identity.NodeID(record.Header.SignerNodeID)
				if signer == n.node("d1").ID || signer == n.node("e1").ID {
					t.Fatalf("%s stores a record written below the last layer", name)
				}
			}
		}
	}
	// The child's records did come up: the mark cuts below C, not C.
	if c, ok := n.node("p2").view(t).Realm(n.C.ID); !ok || len(c.Members) != 1 || !c.LastLayer {
		t.Fatalf("p2 does not see C: %+v", c)
	}
}

// 12 §5.4, honest software: a parent pushes down with the child's key but
// never asks the child for its view; only the child pulls, with its grant.
// The rotation chain is not the view: a holder of the child's key catches
// up on it there like any other holder (11 §10.6).
func TestParentsOnlyPushDownAndChildrenPullWithTheirGrant(t *testing.T) {
	n := exampleTreeNet(t)
	pushesDown, pullsUp := 0, 0
	for _, call := range n.callsSince(0) {
		own := n.node(call.client).Realm().ID
		switch {
		case call.principal.Class == realm.ClassRealm && call.principal.Realm != own:
			if call.path != PathPush && call.path != PathCatchup {
				t.Fatalf("%s called %s on a child with the child's key", call.client, call.path)
			}
			pushesDown++
		case call.principal.Class == realm.ClassGrant:
			if call.principal.Grantee != own {
				t.Fatalf("%s used a grant of another realm", call.client)
			}
			if call.path == PathSummary {
				pullsUp++
			}
		}
	}
	if pushesDown == 0 || pullsUp == 0 {
		t.Fatalf("the tree directions were not exercised: %d pushes down, %d pulls up", pushesDown, pullsUp)
	}
}

// pushRaw pushes records from a session and returns the peer's counts.
func pushRaw(t *testing.T, sess *session, records []json.RawMessage) PushResponse {
	t.Helper()
	bundle := realmdir.Bundle{Format: realmdir.BundleFormat, Records: records}
	var response PushResponse
	if err := sess.call(context.Background(), PathPush, PushRequest{Bundle: &bundle}, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

// 12 §4.3, 14 WP3.3: C pushing D's and E's records to P on purpose gets
// none of them in; P holds no key that verifies them.
func TestAChildPushingItsSubtreeToTheParentIsRefused(t *testing.T) {
	n := exampleTreeNet(t)
	c1, p1 := n.node("c1"), n.node("p1")
	c1.svc.mu.Lock()
	dir := c1.svc.dirs[c1.tree()]
	c1.svc.mu.Unlock()
	var below []json.RawMessage
	for _, id := range []realm.RealmID{n.D.ID, n.E.ID} {
		state, ok := dir.State(id)
		if !ok {
			t.Fatalf("c1 stores nothing of %s", id)
		}
		for _, record := range state.Records(n.clock.Now()) {
			wire, _ := state.HeadWire(record.Header.StreamID)
			below = append(below, wire)
		}
	}
	grant, ok := c1.Store.KeyRing().Grant(n.P.ID, n.C.ID)
	if !ok {
		t.Fatal("c1 holds no grant from P")
	}
	sess, err := c1.svc.openWith(context.Background(), grant, p1.peer())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if response := pushRaw(t, sess, below); response.Applied != 0 || response.Skipped != len(below) {
		t.Fatalf("P took records from below the last layer: %+v", response)
	}
	p1.svc.mu.Lock()
	stored := p1.svc.dirs[p1.tree()].Realms()
	p1.svc.mu.Unlock()
	if slices.Contains(stored, n.D.ID) || slices.Contains(stored, n.E.ID) {
		t.Fatal("P stores a realm below the last layer")
	}
}

// fakeMAC binds a forged record to a realm key the forger does not hold. A
// node that holds the key rejects it; one that does not reads only the
// signature and the source.
type fakeMAC struct {
	realm realm.RealmID
	epoch realm.Epoch
}

func (k fakeMAC) Realm() realm.RealmID { return k.realm }
func (k fakeMAC) Epoch() realm.Epoch   { return k.epoch }
func (k fakeMAC) MAC(message []byte) ([]byte, error) {
	m := hmac.New(sha256.New, []byte("not the realm key"))
	m.Write(message)
	return m.Sum(nil), nil
}
func (k fakeMAC) Verify(message, mac []byte) bool {
	want, _ := k.MAC(message)
	return hmac.Equal(want, mac)
}

type fakeKeys struct{ key fakeMAC }

func (k fakeKeys) DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool) {
	return k.key, id == k.key.realm
}
func (fakeKeys) BaseRoster(realm.RealmID) []identity.NodeID { return nil }

// forgedMember is a card of a node posing as a member of id.
func forgedMember(t *testing.T, id realm.RealmID, epoch realm.Epoch, now time.Time) (identity.NodeID, json.RawMessage) {
	t.Helper()
	raw := sha256.Sum256([]byte("mallory"))
	seed, err := identity.NewNodeSeed(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := addressbook.NewIdentitySigner(mallory)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := realmdir.New(id)
	if err != nil {
		t.Fatal(err)
	}
	env := realmdir.Env{Keys: fakeKeys{key: fakeMAC{realm: id, epoch: epoch}}, Now: now}
	public := mallory.Public()
	record, err := dir.Sign(env, signer, id, realmdir.MemberProfile{NodeID: mallory.NodeID(), IdentityPublic: public.PublicKey,
		KeyAgreementPublic: base64.RawURLEncoding.EncodeToString(raw[:]), DisplayName: "mallory"})
	if err != nil {
		t.Fatal(err)
	}
	return mallory.NodeID(), record.Bytes()
}

// 12 §3.2 rule 3: a record of a realm whose key this node lacks is taken on
// its signature only from a peer holding this node's realm key. D, which
// connects to C with C's grant, cannot plant a card of a fake P member in
// C's view; a member of P, which holds K(C), can vouch for one.
func TestOnlyHoldersOfTheRealmKeyVouchForAncestorRecords(t *testing.T) {
	n := exampleTreeNet(t)
	c1, d1, p1 := n.node("c1"), n.node("d1"), n.node("p1")
	mallory, card := forgedMember(t, n.P.ID, n.P.Epoch(), n.clock.Now())
	listed := func() bool {
		rv, _ := c1.view(t).Realm(n.P.ID)
		return slices.ContainsFunc(rv.Members, func(m realmdir.Member) bool { return m.Node == mallory })
	}

	grant, ok := d1.Store.KeyRing().Grant(n.C.ID, n.D.ID)
	if !ok {
		t.Fatal("d1 holds no grant from C")
	}
	up, err := d1.svc.openWith(context.Background(), grant, c1.peer())
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	if response := pushRaw(t, up, []json.RawMessage{card}); response.Applied != 0 || response.Skipped != 1 || listed() {
		t.Fatalf("a descendant planted an ancestor card: %+v", response)
	}

	// The control: the same card from a holder of K(C) is vouched for.
	down, err := p1.svc.open(context.Background(), n.C.ID, n.C.Epoch(), c1.peer())
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	if response := pushRaw(t, down, []json.RawMessage{card}); response.Applied != 1 || !listed() {
		t.Fatalf("a holder of K(C) could not vouch for a P card: %+v", response)
	}
}

// 12 §5.3, parent to child: a child with no usable grant (none yet, or one
// the parent's rotation retired) cannot pull, and still receives what the
// parent changes; pushing again sends only what changed.
func TestParentReachesAChildWithoutAGrant(t *testing.T) {
	n := exampleTreeNet(t)
	p1, c1 := n.node("p1"), n.node("c1")
	c1.Store.KeyRing().Forget(n.P.ID)
	if _, _, ok := c1.svc.parentGrant(c1.view(t), c1.Info()); ok {
		t.Fatal("c1 still has a grant from P")
	}

	mark := n.mark()
	if p1.svc.pushDownTo(context.Background(), p1.tree(), n.C.ID, []peer{c1.peer()}) != 0 {
		t.Fatal("a push down with nothing new dialled the child")
	}
	if calls := n.callsSince(mark); len(calls) != 0 {
		t.Fatalf("an empty push down made %d calls", len(calls))
	}

	local := p1.local()
	local.DisplayName = "p1 renamed"
	p1.svc.SetLocal(local)
	p1.quiet()
	mark = n.mark()
	// Only the parent's members run: a round of c1 would take the grant
	// back from the grant records P pushed down (11 §7), and the change
	// must arrive without it.
	for _, node := range []*treeNode{p1, n.node("p2")} {
		n.clock.Advance(SummaryInterval + time.Second)
		node.svc.SyncNow(context.Background())
		node.quiet()
	}
	c1.quiet()
	renamed := false
	rv, _ := c1.view(t).Realm(n.P.ID)
	for _, m := range rv.Members {
		renamed = renamed || m.Node == p1.ID && m.Profile != nil && m.Profile.DisplayName == "p1 renamed"
	}
	if !renamed {
		t.Fatal("the parent's change did not reach the child")
	}
	for _, call := range n.callsSince(mark) {
		if call.client == "c1" && call.principal.Class == realm.ClassGrant {
			t.Fatal("c1 called its parent without a grant")
		}
	}
}
