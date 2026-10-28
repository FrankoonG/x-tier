package realmsync

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// The harness stands in for Xray and the data plane: a dial reaches the
// node that publishes the address, and the server side resolves the
// client's account the way the compiled principal table does (12 §9.1):
// the account derived from the current key is a realm principal, one
// derived from a superseded key still held is stale, anything else fails
// authentication. Principals are resolved again on every request.

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type network struct {
	t       *testing.T
	clock   *clock
	mu      sync.Mutex
	nodes   map[string]*testNode
	next    int
	keyHits int
	// serving counts the ServeConn goroutines DialService runs: a node's
	// state closes only after the requests in flight ended (or a bound
	// passed), as a daemon stops its listeners before its store.
	serving atomic.Int64
}

type testNode struct {
	name    string
	net     *network
	address string
	state   *statestore.Store
	ident   *identity.Identity
	recv    realmkey.RecipientKey
	store   *realmstate.Store
	svc     *Service
	// offline is flipped by a test while background work of other nodes
	// may be dialling this one.
	offline atomic.Bool
	// unreachable refuses every dial to the node while it still dials out,
	// as a node behind a NAT or refused by a firewall.
	unreachable atomic.Bool
	// dropReplies closes a connection this node serves instead of writing
	// its reply, as the data plane does when the request just applied
	// revoked the caller's account (11 §10.7).
	dropReplies atomic.Bool
	keys        int
	// routes counts route generation moves (OnRoutesChanged).
	routes int
	// gated: the node's listener runs only the keys of the generation
	// install last took (installed, epochs), as a data plane that has not
	// applied a newer keyring yet. refused counts accounts it turned away;
	// waiting counts AwaitKeys calls that had to wait.
	gated     bool
	waiting   int
	installed uint64
	epochs    map[realm.RealmID]realm.Epoch
	applied   chan struct{}
	refused   int
}

func newNetwork(t *testing.T) *network {
	return &network{t: t, clock: &clock{now: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}, nodes: map[string]*testNode{}}
}

func (n *network) node(name string) *testNode {
	n.t.Helper()
	dir := n.t.TempDir()
	state, err := statestore.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		n.t.Fatal(err)
	}
	var node *testNode
	n.t.Cleanup(func() {
		// Take no new connections, then let those in flight end: another
		// node's background work may still be dialling this one.
		if node != nil {
			node.offline.Store(true)
		}
		for deadline := time.Now().Add(5 * time.Second); n.serving.Load() > 0 && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		_ = state.Close()
	})
	seed, err := identity.CreateStoreSeed(state)
	if err != nil {
		n.t.Fatal(err)
	}
	ident, err := identity.FromSeed(seed)
	if err != nil {
		n.t.Fatal(err)
	}
	recv, err := realmkey.DeriveRecipientKey(seed)
	if err != nil {
		n.t.Fatal(err)
	}
	n.mu.Lock()
	n.next++
	address := "10.0.0." + strconv.Itoa(n.next) + ":443"
	n.mu.Unlock()
	node = &testNode{name: name, net: n, address: address, state: state, ident: ident, recv: recv}
	node.open()
	n.mu.Lock()
	n.nodes[address] = node
	n.mu.Unlock()
	return node
}

// open (re)opens the node's realm store and service, as a daemon start does.
func (node *testNode) open() {
	t := node.net.t
	t.Helper()
	store, err := realmstate.Open(realmstate.Config{State: node.state, Identity: node.ident, Recipient: node.recv, Now: node.net.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := Open(Config{Store: store, Identity: node.ident, Recipient: node.recv.Public(), Dialer: node.net,
		OnKeysChanged:   func() { node.net.mu.Lock(); node.keys++; node.net.mu.Unlock() },
		OnRoutesChanged: func() { node.net.mu.Lock(); node.routes++; node.net.mu.Unlock() },
		AwaitKeys:       node.awaitKeys, Now: node.net.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	node.store, node.svc = store, svc
	svc.SetLocal(node.local())
}

// local publishes one TLS inbound (TLS so a token can name it).
func (node *testNode) local() LocalInfo {
	return LocalInfo{DisplayName: node.name, Inbounds: []realmdir.InboundLocator{{
		InboundID: testInbound, Purpose: "node", Protocol: "vless", Network: realmdir.LocatorNetwork{Stream: true},
		Transport: realmdir.LocatorTransport{Type: "tcp"}, Locators: []realmdir.Locator{{Address: node.address}},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32)},
	}}}
}

func (node *testNode) id() identity.NodeID { return node.ident.NodeID() }

// gate makes the node's listener run the keys it holds now until install
// is called, as a data plane slow to apply a new keyring.
func (node *testNode) gate() {
	node.net.mu.Lock()
	node.gated = true
	node.net.mu.Unlock()
	node.install()
}

// install has a gated node's listener take the keys it holds now.
func (node *testNode) install() {
	epochs := map[realm.RealmID]realm.Epoch{}
	for _, info := range node.store.Realms() {
		epochs[info.ID] = info.Epoch
	}
	generation := node.store.KeyGeneration()
	node.net.mu.Lock()
	node.installed, node.epochs = generation, epochs
	if node.applied != nil {
		close(node.applied)
	}
	node.applied = make(chan struct{})
	node.net.mu.Unlock()
}

// awaitKeys is Config.AwaitKeys: at once unless the node is gated.
func (node *testNode) awaitKeys(ctx context.Context, generation uint64) error {
	for {
		node.net.mu.Lock()
		if !node.gated || node.installed >= generation {
			node.net.mu.Unlock()
			return nil
		}
		applied := node.applied
		node.waiting++
		node.net.mu.Unlock()
		select {
		case <-applied:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (node *testNode) refusals() int {
	node.net.mu.Lock()
	defer node.net.mu.Unlock()
	return node.refused
}

func (node *testNode) waits() int {
	node.net.mu.Lock()
	defer node.net.mu.Unlock()
	return node.waiting
}

// dropPendingPushes cancels the node's debounced push (schedulePush).
func (node *testNode) dropPendingPushes() {
	s := node.svc
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	if s.pushTimer != nil {
		s.pushTimer.Stop()
		s.pushTimer = nil
	}
	s.pushPending = map[realm.TreeID]bool{}
}

func (node *testNode) routeMoves() int {
	node.net.mu.Lock()
	defer node.net.mu.Unlock()
	return node.routes
}

// finish has the node push and follow a record the test wrote through its
// store, as an operation does.
func (node *testNode) finish(record realmstate.RotationRecord) {
	tree := node.svc.treeOf(record.Header.Realm)
	node.svc.finishRecords(tree, []realmstate.RotationRecord{record}, node.svc.stateView(tree))
}

// wait lets background work (rotation pushes) finish.
func (node *testNode) wait() {
	// Not workers.Wait: a served request or a timer may start work while the
	// count is zero, which a WaitGroup forbids during a Wait.
	for node.svc.active.Load() > 0 {
		time.Sleep(time.Millisecond)
	}
}

func (node *testNode) info(t *testing.T, id realm.RealmID) realmstate.RealmInfo {
	t.Helper()
	info, ok := node.store.Realm(id)
	if !ok {
		t.Fatalf("%s holds no record of %s", node.name, id)
	}
	return info
}

// account resolves a presented credential against the node's held keys,
// as the compiled principal table would.
func (node *testNode) account(credential realmkey.InboundCredential) (realm.Principal, bool) {
	target := credential.Target()
	if target.Node != node.id() || target.InboundID != testInbound {
		return realm.Principal{}, false
	}
	presented := ""
	if credential.WithAccount(func(account string) error { presented = account; return nil }) != nil {
		return realm.Principal{}, false
	}
	ring := node.store.KeyRing()
	node.net.mu.Lock()
	gated, installed := node.gated, node.epochs
	node.net.mu.Unlock()
	for _, id := range ring.Realms() {
		info, ok := node.store.Realm(id)
		if !ok || info.Role != realmstate.RoleMember {
			continue
		}
		if info.Status == realmstate.StatusKicked {
			// A realm this node was removed from serves its held epochs as
			// stale accounts only (xrayconfig NodeRealms.Removed).
			for _, held := range ring.Epochs(id) {
				root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
				if err != nil {
					continue
				}
				mine, err := realmkey.DeriveInboundCredential(root, target)
				if err != nil {
					continue
				}
				match := false
				_ = mine.WithAccount(func(account string) error { match = account == presented; return nil })
				if match {
					return realm.Principal{Class: realm.ClassStale, Tree: realm.TreeOf(id), Realm: id, Epoch: held.Epoch}, true
				}
			}
			continue
		}
		if info.Status != realmstate.StatusCurrent && info.Status != realmstate.StatusBehind {
			continue
		}
		current, _ := ring.Current(id)
		if gated {
			// The listener knows only the epochs up to the installed one.
			epoch, known := installed[id]
			if !known {
				continue
			}
			current.Epoch = epoch
		}
		for _, held := range ring.Epochs(id) {
			if gated && held.Epoch > current.Epoch {
				continue
			}
			root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
			if err != nil {
				continue
			}
			mine, err := realmkey.DeriveInboundCredential(root, target)
			if err != nil {
				continue
			}
			match := false
			_ = mine.WithAccount(func(account string) error { match = account == presented; return nil })
			if !match {
				continue
			}
			p := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: held.Epoch, Tier: realm.TierFullControl}
			if held.Epoch != current.Epoch {
				p.Class, p.Tier = realm.ClassStale, ""
			}
			return p, true
		}
		if p, ok := node.grantAccount(id, current, target, presented); ok {
			return p, true
		}
		if !gated {
			if p, ok := node.staleGrantAccount(id, target, presented); ok {
				return p, true
			}
		}
	}
	return realm.Principal{}, false
}

// staleGrantAccount resolves a presented credential against the grant
// accounts of earlier epoch pairs the compiled principal table keeps,
// re-classed stale (xrayconfig grantEpochPairs): every pair of held epochs
// of id and of a descendant id recognises that were current here together,
// other than the current pair. A grantee member still on such a pair
// reaches the grantee's chain through it (11 §10.6).
func (node *testNode) staleGrantAccount(id realm.RealmID, target realmkey.InboundTarget, presented string) (realm.Principal, bool) {
	ring := node.store.KeyRing()
	view := node.svc.stateView(realm.TreeOf(id))
	own := ring.Epochs(id)
	for _, listed := range view.Tree.Realms {
		if listed.ID == id || realm.Evaluate(id, listed.ID, view.Tree).Tier != realm.TierFullControl {
			continue
		}
		grantee := ring.Epochs(listed.ID)
		for i := range own {
			for j := range grantee {
				if i == 0 && j == 0 || !tenuresMeet(own, i, grantee, j) {
					continue
				}
				root, err := realmkey.DeriveRoot(own[i].Key, id, own[i].Epoch)
				if err != nil {
					continue
				}
				grant, err := root.ForwardGrant(listed.ID, grantee[j].Epoch)
				if err != nil {
					continue
				}
				mine, err := realmkey.DeriveInboundCredential(grant, target)
				if err != nil {
					continue
				}
				match := false
				_ = mine.WithAccount(func(account string) error { match = account == presented; return nil })
				if match {
					p := mine.Principal()
					p.Class, p.Tier = realm.ClassStale, ""
					return p, true
				}
			}
		}
	}
	return realm.Principal{}, false
}

// tenuresMeet reports whether epochs a[i] and b[j] (newest first) were
// current together, as xrayconfig's tenuresOverlap decides it.
func tenuresMeet(a []realmkey.EpochKey, i int, b []realmkey.EpochKey, j int) bool {
	tenure := func(epochs []realmkey.EpochKey, index int) (start, end time.Time) {
		if index > 0 {
			end = epochs[index].SupersededAt
		}
		if index+1 < len(epochs) {
			start = epochs[index+1].SupersededAt
		}
		return start, end
	}
	before := func(start, end time.Time) bool { return start.IsZero() || end.IsZero() || start.Before(end) }
	startA, endA := tenure(a, i)
	startB, endB := tenure(b, j)
	return before(startA, endB) && before(startB, endA)
}

// grantAccount resolves a presented credential against the grant accounts
// the node's inbound carries for the descendants its realm id recognises
// (12 §9.1), as the compiled principal table would: one per recognised
// descendant, for the current epochs of both.
func (node *testNode) grantAccount(id realm.RealmID, current realmkey.EpochKey, target realmkey.InboundTarget, presented string) (realm.Principal, bool) {
	view := node.svc.stateView(realm.TreeOf(id))
	root, err := realmkey.DeriveRoot(current.Key, id, current.Epoch)
	if err != nil {
		return realm.Principal{}, false
	}
	for _, listed := range view.Tree.Realms {
		if listed.ID == id || realm.Evaluate(id, listed.ID, view.Tree).Tier != realm.TierFullControl {
			continue
		}
		info, held := node.store.Realm(listed.ID)
		if !held || info.Status != realmstate.StatusCurrent {
			continue
		}
		grant, err := root.ForwardGrant(listed.ID, info.Epoch)
		if err != nil {
			continue
		}
		mine, err := realmkey.DeriveInboundCredential(grant, target)
		if err != nil {
			continue
		}
		match := false
		_ = mine.WithAccount(func(account string) error { match = account == presented; return nil })
		if match {
			return mine.Principal(), true
		}
	}
	return realm.Principal{}, false
}

var errOffline = errors.New("test: node is offline")

// DialService is the harness Dialer.
func (n *network) DialService(ctx context.Context, target Target, service string) (net.Conn, error) {
	n.mu.Lock()
	server := n.nodes[target.Address]
	n.mu.Unlock()
	if server == nil || server.offline.Load() || server.unreachable.Load() || server.id() != target.Node {
		return nil, errOffline
	}
	principal, ok := server.account(target.Credential)
	if !ok {
		n.mu.Lock()
		server.refused++
		n.mu.Unlock()
		return nil, errOffline // Xray authentication fails silently
	}
	client, peer := net.Pipe()
	// The data plane counts streams per account handle and source; every
	// harness connection shares one source, so the handle is the account's.
	handle, _ := principal.Handle()
	conn := &fakeConn{Conn: peer, service: service, server: server, credential: target.Credential, handle: handle}
	n.serving.Add(1)
	go func() {
		defer n.serving.Add(-1)
		_ = server.svc.ServeConn(context.Background(), conn)
	}()
	return client, nil
}

type fakeConn struct {
	net.Conn
	service    string
	server     *testNode
	credential realmkey.InboundCredential
	override   func() (realm.Principal, bool)
	handle     string
}

func (c *fakeConn) Service() string { return c.service }

func (c *fakeConn) Write(p []byte) (int, error) {
	if c.server.dropReplies.Load() {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}
func (c *fakeConn) Principal() (realm.Principal, bool) {
	if c.override != nil {
		return c.override()
	}
	return c.server.account(c.credential)
}
func (c *fakeConn) Handle() string {
	if c.handle != "" {
		return c.handle
	}
	return "test-handle"
}
func (c *fakeConn) Source() netip.Addr { return netip.MustParseAddr("10.9.9.9") }

// join has node join with a token issued by sponsor.
func join(t *testing.T, sponsor, node *testNode, id realm.RealmID) realmstate.RealmInfo {
	t.Helper()
	text, err := sponsor.svc.Token(id)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	token, err := realmkey.ParseJoinToken(text.Bytes())
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	// Every harness connection shares one source address, so the summary
	// rate limit counts them together.
	sponsor.net.clock.Advance(SummaryInterval + time.Second)
	result, err := node.svc.Join(context.Background(), token, false)
	if err != nil {
		t.Fatalf("%s joins: %v", node.name, err)
	}
	return *result.Info
}

// syncAll runs one exchange round on every node, twice, so records travel
// across.
func (n *network) syncAll(nodes ...*testNode) {
	for range 2 {
		for _, node := range nodes {
			if node.offline.Load() {
				continue
			}
			n.clock.Advance(SummaryInterval + time.Second)
			node.svc.SyncNow(context.Background())
			node.wait()
		}
	}
}

func mustParse(t *testing.T, text []byte) realmkey.JoinToken {
	t.Helper()
	token, err := realmkey.ParseJoinToken(text)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// openWith opens a sync session from client to server with the key of id
// at epoch, whatever the client's state says.
func openWith(t *testing.T, client, server *testNode, id realm.RealmID, epoch realm.Epoch) *session {
	t.Helper()
	locator := server.local().Inbounds[0]
	locator.NodeID = server.id()
	sess, err := client.svc.open(context.Background(), id, epoch, peer{node: server.id(), inbounds: []realmdir.InboundLocator{locator}})
	if err != nil {
		t.Fatalf("%s cannot reach %s at epoch %d: %v", client.name, server.name, epoch, err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}
