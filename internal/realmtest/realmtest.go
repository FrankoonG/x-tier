// Package realmtest builds realm trees for tests (15 §4.1): a few lines give
// a set of nodes, each with its own state directory, identity and realm state
// machine, grouped into realms that form one tree.
//
//	tree := realmtest.New(t)                       // deterministic randomness, seed printed on failure
//	p := tree.Realm("P", 2)                        // realm P with members p1 p2
//	c := tree.Realm("C", 2, realmtest.Parent(p))   // C below P
//	tree.MarkLastLayer(c)
//	d := tree.Realm("D", 1, realmtest.Parent(c))
//	cfg := tree.NodeConfig("d1")                   // d1's schema v3 config, state and keyring
//	tree.Kick("p1", "p2")                          // p1 kicks p2: one rotation, epoch +1
//
// The fixture only calls product code: internal/realm for the tree rules,
// internal/realmkey for every key, credential and grant, internal/realmstate
// for create, join, kick, leave, rotation delivery and catch-up, and
// internal/statestore and internal/identity for the state objects. It
// implements no cryptography and decides no tier itself.
//
// Tree links are the one part M2 product code cannot build yet: adoption,
// last-layer marks and the delivery of descendant keys to ancestors arrive
// with WP3.1. Until then a Parent link and a last-layer mark live in the
// fixture's TreeSnapshot, and KeyRing adds what an ancestor member would hold
// (the keys of the descendants its realm recognises) and what a descendant
// member would hold (the forward grants of the ancestors that recognise its
// realm), using realm.KeyHolders to decide which. The realm stores themselves
// stay single-layer, exactly as the M2 state machine keeps them.
//
// realmtest is for tests only. It sets a process-wide deterministic
// cryptographic random source (testing/cryptotest.SetGlobalRandom), so a test
// using it must not run in parallel with others. Release binaries never link
// it (TestNotLinkedIntoReleaseBinaries).
package realmtest

import (
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// SeedEnv overrides the random seed of every Tree, to replay a failure.
const SeedEnv = "XTIER_REALMTEST_SEED"

// Epoch zero of the fixture clock. Realm state reads time only through the
// clock, so runs are repeatable; Advance moves it.
var startTime = time.Date(2026, time.October, 1, 0, 0, 0, 0, time.UTC)

// Tree is one realm tree of test nodes. Methods fail the test on any error,
// so a returned value is always usable.
type Tree struct {
	t      *testing.T
	seed   uint64
	now    time.Time
	nodes  map[string]*Node
	order  []*Node
	realms []*Realm
	port   int
}

// Node is one test node: a private state directory with its identity, its
// realm state machine and the clock of its Tree.
type Node struct {
	Name string
	ID   identity.NodeID
	// Identity signs leave requests and rotation records.
	Identity *identity.Identity
	// Recipient is the node's key-delivery key (11 §5.2).
	Recipient realmkey.RecipientKey
	// ConfigPath is the canonical config path; the state objects live in
	// the statestore layout beside it.
	ConfigPath string
	// State is the node's open private state store.
	State *statestore.Store
	// Store is the node's realm state machine on State.
	Store *realmstate.Store

	realm   *Realm
	offline bool
	listen  string
}

// Realm is one realm of the tree. Its ID comes from realmstate.Store.Create.
type Realm struct {
	Name string
	ID   realm.RealmID

	tree      *Tree
	parent    *Realm
	lastLayer bool
	// members are the nodes the fixture made current members, in join
	// order; kicked and departed nodes are removed.
	members []*Node
}

// Option configures New.
type Option func(*Tree)

// Seed fixes the random seed instead of deriving it from the test name.
func Seed(seed uint64) Option { return func(tr *Tree) { tr.seed = seed } }

// At starts the fixture clock at now instead of the default epoch.
func At(now time.Time) Option { return func(tr *Tree) { tr.now = now } }

// New returns an empty tree. Randomness is deterministic: the seed is SeedEnv
// if set, else the Seed option, else a hash of the test name, and it is logged
// when the test fails.
func New(t *testing.T, opts ...Option) *Tree {
	t.Helper()
	name := fnv.New64a()
	_, _ = name.Write([]byte(t.Name()))
	tr := &Tree{t: t, seed: name.Sum64(), now: startTime, nodes: map[string]*Node{}, port: 20000}
	for _, opt := range opts {
		opt(tr)
	}
	if text := os.Getenv(SeedEnv); text != "" {
		seed, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			t.Fatalf("realmtest: %s is not an unsigned integer", SeedEnv)
		}
		tr.seed = seed
	}
	cryptotest.SetGlobalRandom(t, tr.seed)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("realmtest: random seed %d (rerun with %s=%d)", tr.seed, SeedEnv, tr.seed)
		}
	})
	return tr
}

// Seed returns the random seed in use.
func (tr *Tree) Seed() uint64 { return tr.seed }

// Now returns the fixture clock.
func (tr *Tree) Now() time.Time { return tr.now }

// Advance moves the fixture clock forward. Call Tick to let the stores act
// on it (fork window, catch-up retention).
func (tr *Tree) Advance(d time.Duration) {
	if d < 0 {
		tr.t.Fatalf("realmtest: clock cannot go back")
	}
	tr.now = tr.now.Add(d)
}

// Tick runs every node's realmstate.Store.Tick at the current clock.
func (tr *Tree) Tick() {
	tr.t.Helper()
	for _, node := range tr.order {
		if err := node.Store.Tick(); err != nil {
			tr.t.Fatalf("realmtest: tick %s: %v", node.Name, err)
		}
	}
}

// RealmOption configures Realm.
type RealmOption func(*Realm)

// Parent places the new realm below parent (a fixture link until WP3.1
// adoption exists; see the package comment).
func Parent(parent *Realm) RealmOption { return func(r *Realm) { r.parent = parent } }

// Realm creates a realm named name with members nodes. The first node
// creates it; the others join with the token it issues. Nodes are named by
// the lower-cased realm name and a 1-based index: Realm("P", 2) makes p1, p2.
func (tr *Tree) Realm(name string, members int, opts ...RealmOption) *Realm {
	tr.t.Helper()
	if members < 1 || members > realm.MaxRealmMembers {
		tr.t.Fatalf("realmtest: realm %s needs 1..%d members", name, realm.MaxRealmMembers)
	}
	for _, existing := range tr.realms {
		if existing.Name == name {
			tr.t.Fatalf("realmtest: realm %s already exists", name)
		}
	}
	r := &Realm{Name: name, tree: tr}
	for _, opt := range opts {
		opt(r)
	}
	if r.parent != nil && r.parent.tree != tr {
		tr.t.Fatalf("realmtest: parent of %s belongs to another tree", name)
	}
	prefix := strings.ToLower(name)
	first := tr.newNode(prefix + "1")
	info, err := first.Store.Create(name)
	if err != nil {
		tr.t.Fatalf("realmtest: create %s: %v", name, err)
	}
	r.ID = info.ID
	first.realm = r
	r.members = []*Node{first}
	tr.realms = append(tr.realms, r)
	tr.checkTree()
	for index := 2; index <= members; index++ {
		tr.join(r, tr.newNode(prefix+strconv.Itoa(index)))
	}
	return r
}

// Join adds a new node named name to r through a join token.
func (tr *Tree) Join(r *Realm, name string) *Node {
	tr.t.Helper()
	node := tr.newNode(name)
	tr.join(r, node)
	return node
}

// MarkLastLayer sets the parent's last-layer mark on r (10 §3.4).
func (tr *Tree) MarkLastLayer(r *Realm) { tr.setLastLayer(r, true) }

// UnmarkLastLayer clears the parent's last-layer mark on r.
func (tr *Tree) UnmarkLastLayer(r *Realm) { tr.setLastLayer(r, false) }

func (tr *Tree) setLastLayer(r *Realm, marked bool) {
	tr.t.Helper()
	if r.parent == nil {
		tr.t.Fatalf("realmtest: %s has no parent to mark it", r.Name)
	}
	r.lastLayer = marked
	tr.checkTree()
}

// Node returns the node named name.
func (tr *Tree) Node(name string) *Node {
	tr.t.Helper()
	node := tr.nodes[name]
	if node == nil {
		tr.t.Fatalf("realmtest: no node %s", name)
	}
	return node
}

// Nodes returns every node in creation order.
func (tr *Tree) Nodes() []*Node { return slices.Clone(tr.order) }

// Realms returns every realm in creation order.
func (tr *Tree) Realms() []*Realm { return slices.Clone(tr.realms) }

// Realm returns the realm the node was last made a member of; a kicked or
// departed node keeps it, as its state still names it.
func (n *Node) Realm() *Realm { return n.realm }

// Listen is the address of the node's default node inbound (NodeConfig).
func (n *Node) Listen() string { return n.listen }

// Info returns the node's view of its realm.
func (n *Node) Info() realmstate.RealmInfo {
	info, _ := n.Store.Realm(n.realm.ID)
	return info
}

// Parent returns the parent realm, or nil.
func (r *Realm) Parent() *Realm { return r.parent }

// LastLayer reports the parent's last-layer mark on r.
func (r *Realm) LastLayer() bool { return r.lastLayer }

// Members returns the current members in join order.
func (r *Realm) Members() []*Node { return slices.Clone(r.members) }

// Epoch returns the realm's current epoch as its members hold it.
func (r *Realm) Epoch() realm.Epoch { return r.authority().Info().Epoch }

// Offline makes nodes miss every rotation until Online.
func (tr *Tree) Offline(names ...string) {
	for _, name := range names {
		tr.Node(name).offline = true
	}
}

// Online lets nodes receive rotations again. Use CatchUp for the ones missed.
func (tr *Tree) Online(names ...string) {
	for _, name := range names {
		tr.Node(name).offline = false
	}
}

// Kick has node by remove nodes from its realm in one rotation (10 §2.5),
// delivered to every online node of the realm, the removed ones included.
func (tr *Tree) Kick(by string, nodes ...string) realmstate.RotationRecord {
	tr.t.Helper()
	initiator := tr.Node(by)
	r := initiator.realm
	removed := make([]identity.NodeID, 0, len(nodes))
	for _, name := range nodes {
		node := tr.Node(name)
		if node.realm != r || !slices.Contains(r.members, node) {
			tr.t.Fatalf("realmtest: %s is not a current member of %s", name, r.Name)
		}
		removed = append(removed, node.ID)
	}
	record, err := initiator.Store.Kick(r.ID, removed, realmstate.View{})
	if err != nil {
		tr.t.Fatalf("realmtest: %s kicks %v: %v", by, nodes, err)
	}
	audience := slices.Clone(r.members)
	r.members = slices.DeleteFunc(r.members, func(n *Node) bool { return slices.Contains(removed, n.ID) })
	tr.deliver(audience, initiator, record)
	tr.observe(r)
	return record
}

// Rotate has node by reset its realm's key without removing anyone (T1).
func (tr *Tree) Rotate(by string) realmstate.RotationRecord {
	tr.t.Helper()
	initiator := tr.Node(by)
	record, err := initiator.Store.Rotate(initiator.realm.ID, realmstate.View{})
	if err != nil {
		tr.t.Fatalf("realmtest: %s rotates: %v", by, err)
	}
	tr.deliver(initiator.realm.members, initiator, record)
	tr.observe(initiator.realm)
	return record
}

// Leave has the node leave its realm: it signs a leave request and another
// online member executes it with a rotation, as the realm channel would. A
// sole member drops the realm locally.
func (tr *Tree) Leave(name string) {
	tr.t.Helper()
	node := tr.Node(name)
	r := node.realm
	result, err := node.Store.Leave(r.ID, false)
	if err != nil {
		tr.t.Fatalf("realmtest: %s leaves: %v", name, err)
	}
	audience := slices.Clone(r.members)
	r.members = slices.DeleteFunc(r.members, func(n *Node) bool { return n == node })
	if result.Request == nil {
		return
	}
	var executor *Node
	for _, member := range r.members {
		if !member.offline && member.Info().Status == realmstate.StatusCurrent {
			executor = member
			break
		}
	}
	if executor == nil {
		tr.t.Fatalf("realmtest: no online member of %s can execute %s's leave", r.Name, name)
	}
	record, err := executor.Store.RotateForLeave(*result.Request, realmstate.View{})
	if err != nil {
		tr.t.Fatalf("realmtest: %s executes %s's leave: %v", executor.Name, name, err)
	}
	tr.deliver(audience, executor, record)
	tr.observe(r)
}

// CatchUp brings a node that missed rotations up to date from the chains of
// two online members (11 §10.6), as the catchup call would.
func (tr *Tree) CatchUp(name string) realmstate.Applied {
	tr.t.Helper()
	node := tr.Node(name)
	r := node.realm
	from := node.Info().Epoch
	sources := map[identity.NodeID][]realmstate.RotationRecord{}
	for _, member := range r.members {
		if member == node || member.offline || len(sources) == 2 {
			continue
		}
		sources[member.ID] = member.Store.Chain(r.ID, from)
	}
	applied, err := node.Store.Catchup(r.ID, sources, realmstate.View{})
	if err != nil {
		tr.t.Fatalf("realmtest: %s catches up: %v", name, err)
	}
	tr.observe(r)
	return applied
}

// Snapshot returns the whole tree as seen from the named node's tree key:
// every realm with its parent, last-layer mark, epoch and roster as its
// current members hold them. realm.Evaluate applies the view formula to it.
func (tr *Tree) Snapshot(name string) realm.TreeSnapshot {
	tr.t.Helper()
	snapshot := tr.snapshot()
	snapshot.Tree = realm.TreeOf(tr.Node(name).realm.ID)
	return snapshot
}

// Decision is realm.Evaluate for the realms of two nodes on the tree.
func (tr *Tree) Decision(from, to string) realm.Decision {
	tr.t.Helper()
	return realm.Evaluate(tr.Node(from).realm.ID, tr.Node(to).realm.ID, tr.Snapshot(from))
}

func (tr *Tree) snapshot() realm.TreeSnapshot {
	tr.t.Helper()
	snapshot := realm.TreeSnapshot{Tree: realm.TreeOf(tr.realms[0].ID)}
	for _, r := range tr.realms {
		authority := r.authority()
		info := authority.Info()
		members, err := authority.Store.Members(r.ID)
		if err != nil {
			tr.t.Fatalf("realmtest: members of %s: %v", r.Name, err)
		}
		entry := realm.TreeRealm{ID: r.ID, LastLayer: r.lastLayer, Epoch: info.Epoch}
		if r.parent != nil {
			entry.Parent = r.parent.ID
		}
		for _, member := range members {
			entry.Members = append(entry.Members, member.Node)
		}
		snapshot.Realms = append(snapshot.Realms, entry)
	}
	return snapshot
}

func (tr *Tree) checkTree() {
	tr.t.Helper()
	if err := tr.snapshot().Validate(); err != nil {
		tr.t.Fatalf("realmtest: the tree breaks the evaluator's rules: %v", err)
	}
}

// authority is the member whose state describes the realm: the first online
// current member, else the first current member.
func (r *Realm) authority() *Node {
	r.tree.t.Helper()
	var fallback *Node
	for _, member := range r.members {
		info, ok := member.Store.Realm(r.ID)
		if !ok || info.Status != realmstate.StatusCurrent {
			continue
		}
		if !member.offline {
			return member
		}
		if fallback == nil {
			fallback = member
		}
	}
	if fallback == nil {
		r.tree.t.Fatalf("realmtest: realm %s has no current member", r.Name)
	}
	return fallback
}

func (tr *Tree) newNode(name string) *Node {
	tr.t.Helper()
	if name == "" || tr.nodes[name] != nil {
		tr.t.Fatalf("realmtest: node name %q is empty or taken", name)
	}
	dir, err := filepath.EvalSymlinks(tr.t.TempDir())
	if err != nil {
		tr.t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	state, err := statestore.Open(configPath)
	if err != nil {
		tr.t.Fatalf("realmtest: state of %s: %v", name, err)
	}
	tr.t.Cleanup(func() { _ = state.Close() })
	seed, err := identity.CreateStoreSeed(state)
	if err != nil {
		tr.t.Fatalf("realmtest: identity of %s: %v", name, err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		tr.t.Fatalf("realmtest: identity of %s: %v", name, err)
	}
	recipient, err := realmkey.DeriveRecipientKey(seed)
	if err != nil {
		tr.t.Fatalf("realmtest: recipient key of %s: %v", name, err)
	}
	store, err := realmstate.Open(realmstate.Config{State: state, Identity: node, Recipient: recipient, Now: tr.Now})
	if err != nil {
		tr.t.Fatalf("realmtest: realm store of %s: %v", name, err)
	}
	tr.port++
	created := &Node{
		Name: name, ID: node.NodeID(), Identity: node, Recipient: recipient,
		ConfigPath: configPath, State: state, Store: store,
		listen: fmt.Sprintf("127.0.0.1:%d", tr.port),
	}
	tr.nodes[name] = created
	tr.order = append(tr.order, created)
	return created
}

// Reopen reopens the node's realm store from its state objects, as a daemon
// restart would.
func (tr *Tree) Reopen(name string) {
	tr.t.Helper()
	node := tr.Node(name)
	store, err := realmstate.Open(realmstate.Config{State: node.State, Identity: node.Identity, Recipient: node.Recipient, Now: tr.Now})
	if err != nil {
		tr.t.Fatalf("realmtest: reopen %s: %v", name, err)
	}
	node.Store = store
}

func (tr *Tree) join(r *Realm, node *Node) {
	tr.t.Helper()
	sponsor := r.authority()
	text, err := sponsor.Store.Token(r.ID, []realmkey.TokenSeed{{NodeID: sponsor.ID, Inbound: sponsor.seedInbound()}})
	if err != nil {
		tr.t.Fatalf("realmtest: token of %s: %v", r.Name, err)
	}
	// The token travels as text, as the CLI and API carry it.
	token, err := realmkey.ParseJoinToken(text.Bytes())
	if err != nil {
		tr.t.Fatalf("realmtest: parse token of %s: %v", r.Name, err)
	}
	if _, err := node.Store.Join(token, tr.joinView(r)); err != nil {
		tr.t.Fatalf("realmtest: %s joins %s: %v", node.Name, r.Name, err)
	}
	node.realm = r
	epoch := node.Info().Epoch
	for _, member := range r.members {
		if member.offline {
			continue
		}
		if err := member.Store.ObserveMember(r.ID, node.ID, node.Recipient.Public(), epoch); err != nil {
			tr.t.Fatalf("realmtest: %s observes %s: %v", member.Name, node.Name, err)
		}
	}
	r.members = append(r.members, node)
	tr.checkTree()
}

// joinView is what a joiner learns from its seed member: the tree and the
// recipient keys of the realm's roster.
func (tr *Tree) joinView(r *Realm) realmstate.JoinView {
	tr.t.Helper()
	sponsor := r.authority()
	members, err := sponsor.Store.Members(r.ID)
	if err != nil {
		tr.t.Fatalf("realmtest: members of %s: %v", r.Name, err)
	}
	recipients := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, member := range members {
		key, ok := sponsor.Store.RecipientKey(r.ID, member.Node)
		if !ok {
			tr.t.Fatalf("realmtest: no recipient key for a member of %s", r.Name)
		}
		recipients[member.Node] = key
	}
	return realmstate.JoinView{Tree: tr.snapshot(), Recipients: recipients}
}

// seedInbound describes the node's default inbound for a join token. The
// token requires a server pin; the fixture's inbound is an isolated plaintext
// listener, so the pin is a fixed placeholder no client verifies.
func (n *Node) seedInbound() realmkey.SeedInbound {
	return realmkey.SeedInbound{
		InboundID: DefaultInboundID, Protocol: realmkey.ProtocolVLESS,
		Locators: []string{n.listen}, TLSCertSHA256: strings.Repeat("0f", 32),
	}
}

// deliver applies a rotation record on every online node of audience but the
// initiator, then delivers what settling published (a resolve record).
func (tr *Tree) deliver(audience []*Node, initiator *Node, record realmstate.RotationRecord) {
	tr.t.Helper()
	queue := []realmstate.RotationRecord{record}
	for round := 0; len(queue) > 0; round++ {
		if round > 2*realm.MaxRealmMembers {
			tr.t.Fatalf("realmtest: rotation delivery does not settle")
		}
		next := queue[0]
		queue = queue[1:]
		for _, node := range audience {
			if node == initiator || node.offline {
				continue
			}
			applied, err := node.Store.ApplyRotation(next, realmstate.View{})
			if err != nil {
				tr.t.Fatalf("realmtest: %s applies a rotation of %s: %v", node.Name, node.realm.Name, err)
			}
			queue = append(queue, applied.Publish...)
		}
	}
}

// observe records every online current member's profile at the realm's
// epoch on every other online current member, as their republished
// member_profile records would (12 §3.3).
func (tr *Tree) observe(r *Realm) {
	tr.t.Helper()
	for _, member := range r.members {
		info := member.Info()
		if member.offline || info.Status != realmstate.StatusCurrent {
			continue
		}
		for _, other := range r.members {
			if other == member || other.offline {
				continue
			}
			if err := other.Store.ObserveMember(r.ID, member.ID, member.Recipient.Public(), info.Epoch); err != nil {
				tr.t.Fatalf("realmtest: %s observes %s: %v", other.Name, member.Name, err)
			}
		}
	}
}
