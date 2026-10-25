package realmstate

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// fakeBackend is a test double for the realmkey backend. It offers NO
// secrecy: "sealing" stores the key name in clear, bound to the same context
// HPKE binds (recipient key, realm, epoch, recipient node, header digest), so
// the state machine's routing and binding logic can be exercised before and
// independently of the real primitives. It never leaves _test.go files; the
// production backend is realmkeyBackend.
type fakeBackend struct {
	public realmkey.RecipientPublicKey
	ring   map[realm.RealmID][]fakeEpoch // newest first
}

type fakeKey struct{ name string }

func (fakeKey) realmKeyMaterial() {}

type fakeEpoch struct {
	Epoch        realm.Epoch `json:"epoch"`
	Key          string      `json:"key"`
	SupersededAt time.Time   `json:"superseded_at"`
}

type fakeSealed struct {
	To     string      `json:"to"`
	Realm  string      `json:"realm"`
	Epoch  realm.Epoch `json:"epoch"`
	Node   string      `json:"node"`
	Header string      `json:"header"`
	Key    string      `json:"key"`
}

func newFakeBackend(public realmkey.RecipientPublicKey) *fakeBackend {
	return &fakeBackend{public: public, ring: map[realm.RealmID][]fakeEpoch{}}
}

func keyName(key keyMaterial) string {
	fake, ok := key.(fakeKey)
	if !ok {
		panic("foreign key material")
	}
	return fake.name
}

func (b *fakeBackend) generate() (keyMaterial, error) { return fakeKey{rand.Text()}, nil }

func (b *fakeBackend) fingerprint(key keyMaterial, id realm.RealmID, epoch realm.Epoch) (string, error) {
	sum := sha256.Sum256([]byte(fmt.Sprintf("fp|%s|%s|%d", keyName(key), id, epoch)))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:10])), nil
}

func (b *fakeBackend) mac(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data []byte) ([]byte, error) {
	mac := hmac.New(sha256.New, []byte(fmt.Sprintf("dir|%s|%s|%d", keyName(key), id, epoch)))
	mac.Write(data)
	return mac.Sum(nil), nil
}

func (b *fakeBackend) verifyMAC(key keyMaterial, id realm.RealmID, epoch realm.Epoch, data, tag []byte) bool {
	want, _ := b.mac(key, id, epoch, data)
	return hmac.Equal(want, tag)
}

func (b *fakeBackend) seal(recipient realmkey.RecipientPublicKey, context realmkey.DeliveryContext, key keyMaterial) ([]byte, error) {
	return json.Marshal(fakeSealed{To: hex.EncodeToString(recipient[:]), Realm: string(context.Realm), Epoch: context.Epoch,
		Node: string(context.Recipient), Header: hex.EncodeToString(context.HeaderDigest[:]), Key: keyName(key)})
}

func (b *fakeBackend) open(context realmkey.DeliveryContext, sealed []byte) (keyMaterial, error) {
	var box fakeSealed
	if json.Unmarshal(sealed, &box) != nil || box.To != hex.EncodeToString(b.public[:]) || box.Realm != string(context.Realm) ||
		box.Epoch != context.Epoch || box.Node != string(context.Recipient) || box.Header != hex.EncodeToString(context.HeaderDigest[:]) {
		return nil, realmkey.ErrOpen
	}
	return fakeKey{box.Key}, nil
}

func (b *fakeBackend) recipientPublic() realmkey.RecipientPublicKey { return b.public }

func (b *fakeBackend) current(id realm.RealmID) (realm.Epoch, keyMaterial, bool) {
	held := b.ring[id]
	if len(held) == 0 {
		return 0, nil, false
	}
	return held[0].Epoch, fakeKey{held[0].Key}, true
}

func (b *fakeBackend) at(id realm.RealmID, epoch realm.Epoch) (keyMaterial, bool) {
	for _, held := range b.ring[id] {
		if held.Epoch == epoch {
			return fakeKey{held.Key}, true
		}
	}
	return nil, false
}

func (b *fakeBackend) install(id realm.RealmID, epoch realm.Epoch, key keyMaterial, at time.Time) error {
	held := b.ring[id]
	if len(held) > 0 {
		if epoch <= held[0].Epoch {
			return errors.New("fake keyring: epoch not newer")
		}
		held[0].SupersededAt = at
	}
	b.ring[id] = append([]fakeEpoch{{Epoch: epoch, Key: keyName(key)}}, held...)
	return nil
}

func (b *fakeBackend) replaceCurrent(id realm.RealmID, epoch realm.Epoch, key keyMaterial) error {
	held := b.ring[id]
	if len(held) == 0 || held[0].Epoch != epoch {
		return errors.New("fake keyring: not the current epoch")
	}
	held[0].Key = keyName(key)
	return nil
}

func (b *fakeBackend) forget(id realm.RealmID) { delete(b.ring, id) }

func (b *fakeBackend) prune(now time.Time) {
	for id, held := range b.ring {
		kept := held[:1]
		for index, old := range held[1:] {
			if index < realmkey.CatchupEpochs && now.Sub(old.SupersededAt) <= realmkey.CatchupWindow {
				kept = append(kept, old)
			}
		}
		b.ring[id] = kept
	}
}

func (b *fakeBackend) realms() []realm.RealmID {
	var ids []realm.RealmID
	for id := range b.ring {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (b *fakeBackend) exportSecret() ([]byte, error) { return json.Marshal(b.ring) }

func (b *fakeBackend) importSecret(data []byte) error {
	b.ring = map[realm.RealmID][]fakeEpoch{}
	if data == nil {
		return nil
	}
	return json.Unmarshal(data, &b.ring)
}

func (b *fakeBackend) token(realm.RealmID, string, realm.Epoch, []realmkey.TokenSeed) (realmkey.TokenText, error) {
	return realmkey.TokenText{}, errors.ErrUnsupported
}

func (b *fakeBackend) tokenKey(realmkey.JoinToken) keyMaterial { return nil }
func (b *fakeBackend) keyRing() *realmkey.KeyRing              { return nil }

func (b *fakeBackend) installGrant(realmkey.Grant) (bool, error)     { return false, errors.ErrUnsupported }
func (b *fakeBackend) forgetGrant(realm.RealmID, realm.RealmID) bool { return false }
func (b *fakeBackend) grantPairs() [][2]realm.RealmID                { return nil }

// memoryState is an in-memory Persistence with the statestore semantics that
// matter here: compare-and-swap revisions, restored objects, and injected
// failures that stop a commit before it writes (a crash between commits).
type memoryState struct {
	mu      sync.Mutex
	objects map[statestore.Object]memoryObject
	// failAt fails the commit with this 1-based index; 0 disables.
	failAt  int
	commits int
}

type memoryObject struct {
	data     []byte
	revision uint64
	restored bool
}

func newMemoryState() *memoryState {
	return &memoryState{objects: map[statestore.Object]memoryObject{}}
}

func (m *memoryState) ReadRealmObject(object statestore.Object) (statestore.RealmObjectState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := m.objects[object]
	return statestore.RealmObjectState{Data: bytes.Clone(stored.data), Revision: stored.revision, Restored: stored.restored}, nil
}

func (m *memoryState) CommitRealmObject(object statestore.Object, expected uint64, data []byte) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commits++
	if m.failAt != 0 && m.commits == m.failAt {
		return 0, statestore.ErrCommitOutcomeUnknown
	}
	stored := m.objects[object]
	if stored.revision != expected {
		return 0, statestore.ErrRealmObjectConflict
	}
	m.objects[object] = memoryObject{data: bytes.Clone(data), revision: expected + 1}
	return expected + 1, nil
}

// failCommit makes the n-th commit from now fail.
func (m *memoryState) failCommit(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failAt, m.commits = n, 0
}

// backup copies both objects as a snapshot would: data only, no fences.
func (m *memoryState) backup() *memoryState {
	m.mu.Lock()
	defer m.mu.Unlock()
	restored := newMemoryState()
	for object, stored := range m.objects {
		restored.objects[object] = memoryObject{data: bytes.Clone(stored.data), restored: true}
	}
	return restored
}

// clock is a shared, manually advanced test clock.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testNode struct {
	name     string
	identity *identity.Identity
	public   realmkey.RecipientPublicKey
	state    *memoryState
	keys     *fakeBackend
	store    *Store
	clock    *clock
}

func (n *testNode) id() identity.NodeID { return n.identity.NodeID() }

type cluster struct {
	t     *testing.T
	clock *clock
	nodes map[string]*testNode
}

func newCluster(t *testing.T, names ...string) *cluster {
	t.Helper()
	c := &cluster{t: t, clock: &clock{now: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}, nodes: map[string]*testNode{}}
	for index, name := range names {
		raw := sha256.Sum256([]byte("node seed " + name))
		seed, err := identity.NewNodeSeed(raw[:])
		if err != nil {
			t.Fatal(err)
		}
		node, err := identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		var public realmkey.RecipientPublicKey
		public[0], public[1] = 'K', byte(index)
		copy(public[2:], name)
		n := &testNode{name: name, identity: node, public: public, state: newMemoryState(), clock: c.clock}
		n.open(t)
		c.nodes[name] = n
	}
	return c
}

func (n *testNode) open(t *testing.T) {
	t.Helper()
	n.keys = newFakeBackend(n.public)
	store, err := open(n.state, n.identity, n.keys, n.clock.Now)
	if err != nil {
		t.Fatalf("%s: open: %v", n.name, err)
	}
	n.store = store
}

func (c *cluster) node(name string) *testNode {
	n := c.nodes[name]
	if n == nil {
		c.t.Fatalf("unknown node %s", name)
	}
	return n
}

// create makes a realm on the first node and joins the others to it.
func (c *cluster) create(founder string, joiners ...string) realm.RealmID {
	c.t.Helper()
	info, err := c.node(founder).store.Create("lab")
	if err != nil {
		c.t.Fatal(err)
	}
	for _, name := range joiners {
		c.join(info.ID, founder, name)
	}
	return info.ID
}

// join joins name to id, using sponsor's key and view as a seed would give
// them, and lets every current member observe the new member_profile.
func (c *cluster) join(id realm.RealmID, sponsor, name string) {
	c.t.Helper()
	seed, joiner := c.node(sponsor), c.node(name)
	epoch, key, ok := seed.keys.current(id)
	if !ok {
		c.t.Fatalf("%s holds no key for %s", sponsor, id)
	}
	view := c.viewFrom(seed, id)
	joiner.store.mu.Lock()
	_, err := joiner.store.joinLocked(id, "lab", epoch, key, view)
	joiner.store.mu.Unlock()
	if err != nil {
		c.t.Fatalf("%s joins: %v", name, err)
	}
	for _, other := range c.nodes {
		if other == joiner {
			continue
		}
		if info, ok := other.store.Realm(id); ok && info.Status == StatusCurrent {
			if err := other.store.ObserveMember(id, joiner.id(), joiner.public, epoch); err != nil {
				c.t.Fatalf("%s observes %s: %v", other.name, name, err)
			}
		}
	}
}

func (c *cluster) viewFrom(seed *testNode, id realm.RealmID) View {
	members, err := seed.store.Members(id)
	if err != nil {
		c.t.Fatal(err)
	}
	info, _ := seed.store.Realm(id)
	listed := realm.TreeRealm{ID: id, Epoch: info.Epoch}
	recipients := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, m := range members {
		listed.Members = append(listed.Members, m.Node)
		key, ok := seed.store.RecipientKey(id, m.Node)
		if !ok {
			c.t.Fatalf("no recipient key for %s", m.Node)
		}
		recipients[m.Node] = key
	}
	return View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id), Realms: []realm.TreeRealm{listed}}, Recipients: recipients}
}

// deliver applies records to the named nodes in order and returns what each
// node published while settling.
func (c *cluster) deliver(records []RotationRecord, names ...string) []RotationRecord {
	c.t.Helper()
	var published []RotationRecord
	for _, name := range names {
		for _, record := range records {
			applied, err := c.node(name).store.ApplyRotation(record, View{})
			if err != nil && !errors.Is(err, ErrNotMember) {
				c.t.Fatalf("%s applies %s: %v", name, record.Header.Cause, err)
			}
			published = append(published, applied.Publish...)
		}
	}
	return published
}

func (c *cluster) info(name string, id realm.RealmID) RealmInfo {
	c.t.Helper()
	info, ok := c.node(name).store.Realm(id)
	if !ok {
		c.t.Fatalf("%s has no realm %s", name, id)
	}
	return info
}

func (c *cluster) roster(name string, id realm.RealmID) []string {
	c.t.Helper()
	members, err := c.node(name).store.Members(id)
	if err != nil {
		c.t.Fatal(err)
	}
	byID := map[identity.NodeID]string{}
	for _, n := range c.nodes {
		byID[n.id()] = n.name
	}
	var names []string
	for _, m := range members {
		names = append(names, byID[m.Node])
	}
	slices.Sort(names)
	return names
}

// expectAgreement checks that every named node is current at epoch with the
// same key fingerprint and the given roster.
func (c *cluster) expectAgreement(id realm.RealmID, epoch realm.Epoch, roster []string, names ...string) {
	c.t.Helper()
	fingerprint := ""
	slices.Sort(roster)
	for _, name := range names {
		info := c.info(name, id)
		if info.Status != StatusCurrent || info.Epoch != epoch {
			c.t.Fatalf("%s: status %s epoch %d, want current %d", name, info.Status, info.Epoch, epoch)
		}
		heldEpoch, key, ok := c.node(name).keys.current(id)
		if !ok || heldEpoch != epoch {
			c.t.Fatalf("%s: keyring at %d", name, heldEpoch)
		}
		held, _ := c.node(name).keys.fingerprint(key, id, epoch)
		if held != info.Fingerprint {
			c.t.Fatalf("%s: keyring fingerprint %s, ledger %s", name, held, info.Fingerprint)
		}
		if fingerprint == "" {
			fingerprint = info.Fingerprint
		} else if info.Fingerprint != fingerprint {
			c.t.Fatalf("%s: fingerprint %s, others %s", name, info.Fingerprint, fingerprint)
		}
		if got := c.roster(name, id); !slices.Equal(got, roster) {
			c.t.Fatalf("%s: roster %v, want %v", name, got, roster)
		}
	}
}

func (c *cluster) expectRemoved(id realm.RealmID, by []string, names ...string) {
	c.t.Helper()
	var want []identity.NodeID
	for _, name := range by {
		want = append(want, c.node(name).id())
	}
	slices.Sort(want)
	for _, name := range names {
		info := c.info(name, id)
		if info.Status != StatusKicked && info.Status != StatusLeft {
			c.t.Fatalf("%s: status %s, want removed", name, info.Status)
		}
		if by != nil && !slices.Equal(info.RemovedBy, want) {
			c.t.Fatalf("%s: removed by %v, want %v", name, info.RemovedBy, want)
		}
		// The node's own event names it as the subject and who removed
		// it (or itself, when it left) as the actor.
		self := c.node(name).id()
		events, _ := c.node(name).store.Events(id)
		var own *Event
		for i := len(events) - 1; i >= 0; i-- {
			if events[i].Kind == EventRemovedSelf || events[i].Kind == EventLeft {
				own = &events[i]
				break
			}
		}
		if own == nil || !slices.Equal(own.Nodes, []identity.NodeID{self}) {
			c.t.Fatalf("%s: own removal event %+v, want subject %s", name, own, self)
		}
		if own.Kind == EventLeft && own.Actor != self || own.Kind == EventRemovedSelf && !slices.Contains(info.RemovedBy, own.Actor) {
			c.t.Fatalf("%s: own removal event actor %s, removed by %v", name, own.Actor, info.RemovedBy)
		}
	}
}
