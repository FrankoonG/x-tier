package realmdir

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// testMAC stands in for realmkey.DirectoryKey (HMAC-SHA256 from the
// standard library under a per-(realm, epoch) test key) until the keyring
// derivation lands; KeyRingKeys is tested against the real type separately.
type testMAC struct {
	realm realm.RealmID
	epoch realm.Epoch
}

func (k testMAC) key() []byte {
	return []byte("test directory key\x00" + string(k.realm) + "\x00" + string(rune('0'+k.epoch)))
}
func (k testMAC) Realm() realm.RealmID { return k.realm }
func (k testMAC) Epoch() realm.Epoch   { return k.epoch }
func (k testMAC) MAC(message []byte) ([]byte, error) {
	m := hmac.New(sha256.New, k.key())
	m.Write(message)
	return m.Sum(nil), nil
}
func (k testMAC) Verify(message, mac []byte) bool {
	want, _ := k.MAC(message)
	return hmac.Equal(want, mac)
}

// testKeys is one node's key state: the realms it holds at their epochs and
// the base rosters.
type testKeys struct {
	held    map[realm.RealmID]realm.Epoch
	rosters map[realm.RealmID][]identity.NodeID
}

func (k *testKeys) DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool) {
	epoch, ok := k.held[id]
	if !ok {
		return nil, false
	}
	return testMAC{realm: id, epoch: epoch}, true
}
func (k *testKeys) BaseRoster(id realm.RealmID) []identity.NodeID { return k.rosters[id] }

func realmID(name string) realm.RealmID {
	raw := sha256.Sum256([]byte("realm " + name))
	return realm.RealmID(realm.RealmIDPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:realm.RealmIDSize])))
}

var testNow = time.Unix(1_900_000_000, 0).UTC()

type node struct {
	name   string
	id     identity.NodeID
	root   *identity.Identity
	signer addressbook.RecordSigner
	realm  realm.RealmID
	keys   *testKeys
	dir    Directory
}

func newNode(t *testing.T, name string, home realm.RealmID, held ...realm.RealmID) *node {
	t.Helper()
	seed := sha256.Sum256([]byte("node " + name))
	nodeSeed, err := identity.NewNodeSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(nodeSeed)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := addressbook.NewIdentitySigner(root)
	if err != nil {
		t.Fatal(err)
	}
	keys := &testKeys{held: map[realm.RealmID]realm.Epoch{home: 1}, rosters: map[realm.RealmID][]identity.NodeID{}}
	for _, id := range held {
		keys.held[id] = 1
	}
	dir, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	return &node{name: name, id: root.NodeID(), root: root, signer: signer, realm: home, keys: keys, dir: dir}
}

func (n *node) env() Env { return Env{Keys: n.keys, Evaluate: refEvaluate, Now: testNow} }

func (n *node) profile() MemberProfile {
	agreement := sha256.Sum256([]byte("agreement " + n.name))
	return MemberProfile{NodeID: n.id, IdentityPublic: n.root.Public().PublicKey,
		KeyAgreementPublic: base64.RawURLEncoding.EncodeToString(agreement[:]), DisplayName: n.name,
		Software: Software{XTier: "2.0.0", Rendr: "2.0.0", Xray: "26.5.9"}, Transit: TransitOffer{Serve: true}}
}

func (n *node) locator(inbound string, addresses ...string) InboundLocator {
	locators := make([]Locator, 0, len(addresses))
	for _, address := range addresses {
		locators = append(locators, Locator{Address: address})
	}
	public := sha256.Sum256([]byte("reality " + n.name + inbound))
	return InboundLocator{NodeID: n.id, InboundID: inbound, Purpose: "node", Protocol: "vless",
		Network: LocatorNetwork{Stream: true}, Transport: LocatorTransport{Type: "tcp"}, Locators: locators,
		Security: LocatorSecurity{Kind: "reality", RealityPublicKey: base64.RawURLEncoding.EncodeToString(public[:]),
			RealityShortID: "0123abcd", RealityServerName: "www.example.com", Fingerprint: "chrome"}, Flow: "xtls-rprx-vision"}
}

// publish signs payload as n into home and applies it to n's directory.
func (n *node) publish(t *testing.T, home realm.RealmID, payload Payload) addressbook.SignedRecord {
	t.Helper()
	next, record, err := n.dir.Publish(context.Background(), n.env(), n.signer, home, payload)
	if err != nil {
		t.Fatalf("%s publishing %s in %s: %v", n.name, payload.Kind(), home, err)
	}
	n.dir = next
	return record
}

func bundleOf(records ...addressbook.SignedRecord) Bundle {
	out := Bundle{Format: BundleFormat}
	for _, record := range records {
		out.Records = append(out.Records, json.RawMessage(record.Bytes()))
	}
	return out
}

func (n *node) ingest(t *testing.T, source Source, bundle Bundle) IngestResult {
	t.Helper()
	next, result, err := n.dir.Ingest(context.Background(), n.env(), source, bundle)
	if err != nil {
		t.Fatal(err)
	}
	n.dir = next
	return result
}

func (n *node) view(t *testing.T) View {
	t.Helper()
	v, err := n.dir.View(n.env())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func viewRealms(v View) []realm.RealmID {
	var out []realm.RealmID
	for _, r := range v.Realms {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

func realmPrincipal(id realm.RealmID) realm.Principal {
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: 1, Tier: realm.TierFullControl}
}

func grantPrincipal(ancestor, grantee realm.RealmID) realm.Principal {
	return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(ancestor), Realm: ancestor, Grantee: grantee,
		Epoch: 1, GranteeEpoch: 1, Tier: realm.TierDirectForward}
}

// pull has n fetch from m as principal p (the account n uses on m's inbound),
// the way realmsync runs summary and fetch (12 §5.2).
func pull(t *testing.T, n, m *node, p realm.Principal) IngestResult {
	t.Helper()
	heads, err := m.dir.Summary(m.env(), p)
	if err != nil {
		t.Fatalf("%s summary for %s: %v", m.name, n.name, err)
	}
	streams := make([]addressbook.Digest, 0, len(heads))
	for _, head := range heads {
		streams = append(streams, head.Stream)
	}
	bundle, err := m.dir.Fetch(m.env(), p, streams)
	if err != nil {
		t.Fatal(err)
	}
	return n.ingest(t, FromDialedPeer(p), bundle)
}

// refEvaluate is a test-only reading of 10 §4.2 and the view formula of
// 12 §4.1, standing in for realm.Evaluate until WP2.2 implements it.
// TestProductionEvaluatorAgreesWithReference compares the two once it does.
func refEvaluate(self, target realm.RealmID, tree realm.TreeSnapshot) realm.Decision {
	invisible := realm.Decision{Tier: realm.TierInvisible}
	parent := map[realm.RealmID]realm.RealmID{}
	last := map[realm.RealmID]bool{}
	known := map[realm.RealmID]bool{}
	for _, r := range tree.Realms {
		if known[r.ID] {
			return invisible
		}
		known[r.ID] = true
		if r.Parent != "" {
			parent[r.ID] = r.Parent
		}
		last[r.ID] = r.LastLayer
	}
	if !known[self] || !known[target] {
		return invisible
	}
	ancestors := func(id realm.RealmID) []realm.RealmID {
		var out []realm.RealmID
		for current, ok := parent[id]; ok && len(out) <= len(known); current, ok = parent[current] {
			out = append(out, current)
		}
		return out
	}
	recognises := func(a, z realm.RealmID) bool {
		chain := ancestors(z)
		index := slices.Index(chain, a)
		if index < 0 {
			return false
		}
		for _, between := range chain[:index] {
			if last[between] {
				return false
			}
		}
		return true
	}
	switch {
	case self == target:
		return realm.Decision{Tier: realm.TierFullControl, SameRealm: true}
	case recognises(self, target):
		return realm.Decision{Tier: realm.TierFullControl}
	case recognises(target, self):
		return realm.Decision{Tier: realm.TierDirectForward}
	}
	chain := ancestors(self)
	if index := slices.Index(chain, target); index >= 0 {
		for _, between := range chain[:index] {
			if last[between] {
				return realm.Decision{Tier: realm.TierViaForward, FirstHopRealm: between}
			}
		}
	}
	for _, a := range append([]realm.RealmID{self}, chain...) {
		if a == target || recognises(a, target) {
			return realm.Decision{Tier: realm.TierVisible}
		}
	}
	return invisible
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func containsBytes(haystack [][]byte, needle []byte) bool {
	for _, item := range haystack {
		if bytes.Equal(item, needle) {
			return true
		}
	}
	return false
}
