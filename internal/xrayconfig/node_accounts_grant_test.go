package xrayconfig

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/core"
)

const grantTestTag = "xtier-inbound/node"

// exampleTree is the tree of 10 §4.4 with one member per realm:
// P > S, P > C [last layer] > D > E.
func exampleTree(t *testing.T) *realmtest.Tree {
	t.Helper()
	tree := realmtest.New(t)
	p := tree.Realm("P", 1)
	tree.Realm("S", 1, realmtest.Parent(p))
	c := tree.Realm("C", 1, realmtest.Parent(p))
	tree.MarkLastLayer(c)
	d := tree.Realm("D", 1, realmtest.Parent(c))
	tree.Realm("E", 1, realmtest.Parent(d))
	return tree
}

// compiledNode compiles the default node inbound of the named fixture node
// with its keyring and tree, as the realm service hands them over.
type compiledNode struct {
	cfg        realmtest.NodeConfig
	built      *core.InboundHandlerConfig
	principals map[string]realm.Principal
	accounts   map[string]string // handle -> VLESS UUID on the listener
}

func compileFixtureNode(t *testing.T, tree *realmtest.Tree, name, listen string) compiledNode {
	t.Helper()
	cfg := tree.NodeConfig(name)
	in := cfg.Config.Inbounds[0]
	if listen != "" {
		in.Listen = listen
	}
	built, principals, _, _, _, err := compileNodeInbound(cfg.Config, in, grantTestTag+"/"+name, nil, &NodeRealms{
		Node: cfg.NodeID, Keys: cfg.KeyRing, Realms: []realm.RealmID{cfg.Realm}, Trees: []realm.TreeSnapshot{cfg.Tree},
	}, tree.Now())
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	return compiledNode{cfg: cfg, built: built, principals: principals, accounts: vlessAccounts(t, built)}
}

// computable is every VLESS account the named node can compute for target,
// labelled for failure messages: from every key it holds (its realm and the
// descendants it holds, every epoch) the realm credential and the grant
// credential of a grant from that key to every realm of the tree, and the
// credential of every grant it holds. It is deliberately more than an honest
// node would try, so a match proves only what the keys allow.
func computable(t *testing.T, tree *realmtest.Tree, name string, target realmkey.InboundTarget) map[string]string {
	t.Helper()
	ring := tree.KeyRing(name)
	snapshot := tree.Snapshot(name)
	out := map[string]string{}
	account := func(label string, source realmkey.CredentialSource) {
		credential, err := realmkey.DeriveInboundCredential(source, target)
		if err != nil {
			t.Fatal(err)
		}
		if err := credential.WithAccount(func(secret string) error { out[label] = secret; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range ring.Realms() {
		for _, held := range ring.Epochs(id) {
			root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
			if err != nil {
				t.Fatal(err)
			}
			account(fmt.Sprintf("realm %s@%d", id, held.Epoch), root)
			for _, other := range snapshot.Realms {
				if other.ID == id {
					continue
				}
				grant, err := root.ForwardGrant(other.ID, other.Epoch)
				if err != nil {
					t.Fatal(err)
				}
				account(fmt.Sprintf("forged grant %s@%d->%s", id, held.Epoch, other.ID), grant)
			}
		}
	}
	for _, grant := range ring.Grants() {
		account(fmt.Sprintf("held grant %s->%s", grant.Ancestor(), grant.Grantee()), grant)
	}
	return out
}

// usableBy returns the handles of node's listener that some account of
// candidates opens.
func (n compiledNode) usableBy(candidates map[string]string) []string {
	var handles []string
	for handle, id := range n.accounts {
		for _, candidate := range candidates {
			if candidate == id {
				handles = append(handles, handle)
			}
		}
	}
	slices.Sort(handles)
	return slices.Compact(handles)
}

func (n compiledNode) target() realmkey.InboundTarget {
	return realmkey.InboundTarget{Node: n.cfg.NodeID, InboundID: realmtest.DefaultInboundID, Protocol: realmkey.ProtocolVLESS}
}

// checkTierAgreement is the cross-check of 15 §4.2: for every ordered pair of
// nodes, the target's listener has an account the source can compute exactly
// when realm.Evaluate says full_control or direct_forward. Under full control
// the source opens the target's realm account (holding that key, it can also
// forge the target's grants, which grants it nothing more); under direct
// forward it opens exactly the grant account issued to its own realm.
func checkTierAgreement(t *testing.T, tree *realmtest.Tree) {
	t.Helper()
	nodes := map[string]compiledNode{}
	for _, node := range tree.Nodes() {
		nodes[node.Name] = compileFixtureNode(t, tree, node.Name, "")
	}
	for _, from := range tree.Nodes() {
		for _, to := range tree.Nodes() {
			target := nodes[to.Name]
			decision := tree.Decision(from.Name, to.Name)
			opened := target.usableBy(computable(t, tree, from.Name, target.target()))
			fail := func() {
				t.Helper()
				t.Errorf("%s -> %s is %s but opens %v (seed %d)", from.Name, to.Name, decision.Tier, opened, tree.Seed())
			}
			switch decision.Tier {
			case realm.TierFullControl:
				realmAccount, err := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(target.cfg.Realm), Realm: target.cfg.Realm,
					Epoch: tree.Node(to.Name).Realm().Epoch(), Tier: realm.TierFullControl}.Handle()
				if err != nil || !slices.Contains(opened, realmAccount) {
					fail()
				}
			case realm.TierDirectForward:
				if len(opened) != 1 {
					fail()
					continue
				}
				principal := target.principals[opened[0]]
				if principal.Class != realm.ClassGrant || principal.Tier != realm.TierDirectForward || principal.Grantee != tree.Node(from.Name).Realm().ID {
					fail()
				}
			default:
				if len(opened) != 0 {
					fail()
				}
			}
		}
	}
}

// 12 §9.2: the accounts on each node of the example tree, without stale
// ones. P serves S and C but not D and E (cut by C's last-layer mark); S
// serves nobody below it; C serves D and E; D serves E.
func TestGrantAccountsFollowTheExampleTree(t *testing.T) {
	tree := exampleTree(t)
	names := map[realm.RealmID]string{}
	epochs := map[realm.RealmID]realm.Epoch{}
	for _, r := range tree.Realms() {
		names[r.ID], epochs[r.ID] = r.Name, r.Epoch()
	}
	want := map[string][]string{
		"p1": {"grant C", "grant S", "realm P"},
		"s1": {"realm S"},
		"c1": {"grant D", "grant E", "realm C"},
		"d1": {"grant E", "realm D"},
		"e1": {"realm E"},
	}
	for name, accounts := range want {
		node := compileFixtureNode(t, tree, name, "")
		var got []string
		for handle, principal := range node.principals {
			switch principal.Class {
			case realm.ClassRealm:
				got = append(got, "realm "+names[principal.Realm])
			case realm.ClassGrant:
				got = append(got, "grant "+names[principal.Grantee])
				if principal.Realm != node.cfg.Realm || principal.Tree != realm.TreeOf(node.cfg.Realm) || principal.Tier != realm.TierDirectForward ||
					principal.Epoch != epochs[node.cfg.Realm] || principal.GranteeEpoch != epochs[principal.Grantee] {
					t.Errorf("%s: grant principal %+v", name, principal)
				}
				if own, err := principal.Handle(); err != nil || own != handle || !strings.Contains(handle, ":f:") {
					t.Errorf("%s: grant handle %q for %+v", name, handle, principal)
				}
			default:
				t.Errorf("%s: unexpected principal %+v", name, principal)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, accounts) {
			t.Errorf("%s serves %v, want %v", name, got, accounts)
		}
	}
}

// The grant account a member of the grantee realm derives from the grant it
// unwrapped from the grant record (11 §7) is the one on the ancestor's
// listener, and the matrix of 10 §4.4 holds account by account.
func TestGrantAccountsAgreeWithTheExampleMatrix(t *testing.T) {
	checkTierAgreement(t, exampleTree(t))
}

// 15 §4.2: on random trees (depth up to 8, random last-layer marks) the
// inbound compiler and the tier rule agree for every ordered pair.
func TestGrantAccountsAgreeWithTheTierRuleOnRandomTrees(t *testing.T) {
	for seed := uint64(1); seed <= 12; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			tree := realmtest.New(t, realmtest.Seed(seed))
			random := rand.New(rand.NewPCG(seed, 0x5eed))
			count := 2 + random.IntN(7)
			var realms []*realmtest.Realm
			for index := 0; index < count; index++ {
				name := string(rune('A' + index))
				if index == 0 {
					realms = append(realms, tree.Realm(name, 1))
					continue
				}
				r := tree.Realm(name, 1, realmtest.Parent(realms[random.IntN(len(realms))]))
				if random.IntN(3) == 0 {
					tree.MarkLastLayer(r)
				}
				realms = append(realms, r)
			}
			checkTierAgreement(t, tree)
		})
	}
}

// grantRealms is a hand-built keyring for epoch-history tests: the node's
// realm X and a child Z whose keys X holds.
type grantRealms struct {
	ring *realmkey.KeyRing
	x, z testRealm
	node NodeRealms
}

func newGrantRealms(t *testing.T) *grantRealms {
	t.Helper()
	g := &grantRealms{ring: realmkey.NewKeyRing()}
	g.x = newTestRealm(t, g.ring, 1, compileClock.Add(-48*time.Hour))
	g.z = newTestRealm(t, g.ring, 1, compileClock.Add(-48*time.Hour))
	g.node = NodeRealms{Node: testNodeID(t), Keys: g.ring, Realms: []realm.RealmID{g.x.id}, Trees: []realm.TreeSnapshot{g.snapshot(false)}}
	return g
}

func (g *grantRealms) snapshot(lastLayer bool) realm.TreeSnapshot {
	return realm.TreeSnapshot{Tree: realm.TreeOf(g.x.id), Realms: []realm.TreeRealm{
		{ID: g.x.id, Epoch: realm.Epoch(len(g.x.keys)), Members: []identity.NodeID{"x1"}},
		{ID: g.z.id, Parent: g.x.id, Epoch: realm.Epoch(len(g.z.keys)), Members: []identity.NodeID{"z1"}, LastLayer: lastLayer},
	}}
}

// rotate installs the next epoch of r at at.
func (g *grantRealms) rotate(t *testing.T, r *testRealm, at time.Time) {
	t.Helper()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.ring.Install(r.id, realm.Epoch(len(r.keys)+1), key, at); err != nil {
		t.Fatal(err)
	}
	r.keys = append(r.keys, key)
}

func (g *grantRealms) compile(t *testing.T, now time.Time) map[string]realm.Principal {
	t.Helper()
	cfg, in := bothFixture(testUUID)
	built, principals, prints, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &g.node, now)
	if err != nil {
		t.Fatal(err)
	}
	accounts := vlessAccounts(t, built)
	for handle, principal := range principals {
		if principal.Grantee == "" {
			continue
		}
		if accounts[handle] != g.grantAccount(t, principal.Epoch, principal.GranteeEpoch) {
			t.Fatalf("grant account %s does not match cred_grant over G(X@%d->Z@%d)", handle, principal.Epoch, principal.GranteeEpoch)
		}
		root, _ := realmkey.DeriveRoot(g.x.keys[principal.Epoch-1], g.x.id, principal.Epoch)
		print, _ := root.Fingerprint()
		if prints[handle] != print.String() {
			t.Fatalf("grant account %s does not carry the fingerprint of the granting key", handle)
		}
	}
	return principals
}

// grantAccount is what a member of Z derives on the shared inbound from the
// grant it unwrapped with Z's key (11 §7).
func (g *grantRealms) grantAccount(t *testing.T, xEpoch, zEpoch realm.Epoch) string {
	t.Helper()
	ancestor, err := realmkey.DeriveRoot(g.x.keys[xEpoch-1], g.x.id, xEpoch)
	if err != nil {
		t.Fatal(err)
	}
	grantee, err := realmkey.DeriveRoot(g.z.keys[zEpoch-1], g.z.id, zEpoch)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ancestor.ForwardGrant(g.z.id, zEpoch)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := realmkey.WrapGrant(grantee, issued)
	if err != nil {
		t.Fatal(err)
	}
	held, err := realmkey.UnwrapGrant(grantee, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(held, realmkey.InboundTarget{Node: g.node.Node, InboundID: "shared", Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	var account string
	if err := credential.WithAccount(func(secret string) error { account = secret; return nil }); err != nil {
		t.Fatal(err)
	}
	return account
}

func grantHandle(x, z testRealm, xEpoch, zEpoch realm.Epoch) string {
	return fmt.Sprintf("r:%s:f:%d:%s:%d", x.id.Body(), xEpoch, z.id.Body(), zEpoch)
}

// grantClasses maps "xEpoch/zEpoch" to the class of every grant account.
func grantClasses(principals map[string]realm.Principal) map[string]realm.PrincipalClass {
	out := map[string]realm.PrincipalClass{}
	for _, principal := range principals {
		if principal.Grantee != "" {
			out[fmt.Sprintf("%d/%d", principal.Epoch, principal.GranteeEpoch)] = principal.Class
		}
	}
	return out
}

func sameClasses(got, want map[string]realm.PrincipalClass) bool {
	if len(got) != len(want) {
		return false
	}
	for pair, class := range want {
		if got[pair] != class {
			return false
		}
	}
	return true
}

// 12 §12.1: a rotation of the descendant demotes only its grant account; a
// rotation of the granting realm demotes every grant account; a stale grant
// account keeps its handle and reaches the grantee's chain only; and the
// stale accounts are exactly the epoch pairs that were current together, so
// a pair that never existed (old X with the newest Z, newest X with the
// oldest Z) is never served.
func TestGrantAccountsFollowBothRealmsEpochs(t *testing.T) {
	g := newGrantRealms(t)
	if got := grantClasses(g.compile(t, compileClock)); !sameClasses(got, map[string]realm.PrincipalClass{"1/1": realm.ClassGrant}) {
		t.Fatalf("initial grant accounts = %v", got)
	}
	// Z rotates (a kick inside Z): only Z's grant account changes.
	g.rotate(t, &g.z, compileClock.Add(-30*time.Hour))
	principals := g.compile(t, compileClock)
	if got := grantClasses(principals); !sameClasses(got, map[string]realm.PrincipalClass{"1/1": realm.ClassStale, "1/2": realm.ClassGrant}) {
		t.Fatalf("after Z rotated: %v", got)
	}
	stale := principals[grantHandle(g.x, g.z, 1, 1)]
	if stale.Tier != "" || stale.Grantee != g.z.id || stale.Realm != g.x.id {
		t.Fatalf("stale grant principal = %+v", stale)
	}
	if chain, from, ok := stale.CatchupScope(); !ok || chain != g.z.id || from != 1 {
		t.Fatalf("stale grant catches up on %s from %d, want the grantee's chain", chain, from)
	}
	// X rotates: every grant account changes.
	g.rotate(t, &g.x, compileClock.Add(-20*time.Hour))
	if got := grantClasses(g.compile(t, compileClock)); !sameClasses(got, map[string]realm.PrincipalClass{
		"1/1": realm.ClassStale, "1/2": realm.ClassStale, "2/2": realm.ClassGrant,
	}) {
		t.Fatalf("after X rotated: %v", got)
	}
	// Z rotates again: X@1 never met Z@3, and X@2 never met Z@1.
	g.rotate(t, &g.z, compileClock.Add(-10*time.Hour))
	if got := grantClasses(g.compile(t, compileClock)); !sameClasses(got, map[string]realm.PrincipalClass{
		"1/1": realm.ClassStale, "1/2": realm.ClassStale, "2/2": realm.ClassStale, "2/3": realm.ClassGrant,
	}) {
		t.Fatalf("after Z rotated again: %v", got)
	}
	// The catch-up window closes for every superseded epoch.
	if got := grantClasses(g.compile(t, compileClock.Add(realmkey.CatchupWindow))); !sameClasses(got, map[string]realm.PrincipalClass{"2/3": realm.ClassGrant}) {
		t.Fatalf("after the catch-up window: %v", got)
	}
}

// A cascade (10 §3.5) rotates the granting realm and its descendant at the
// same moment: the old pair goes stale and no mixed pair appears.
func TestCascadeRotationServesNoMixedGrantPair(t *testing.T) {
	g := newGrantRealms(t)
	at := compileClock.Add(-time.Hour)
	g.rotate(t, &g.x, at)
	g.rotate(t, &g.z, at)
	if got := grantClasses(g.compile(t, compileClock)); !sameClasses(got, map[string]realm.PrincipalClass{"1/1": realm.ClassStale, "2/2": realm.ClassGrant}) {
		t.Fatalf("after a cascade: %v", got)
	}
}

// The grant accounts of a realm never outnumber the staircase of its epoch
// pairs, however long both histories are.
func TestGrantAccountsAreBoundedByTheCatchupWindow(t *testing.T) {
	g := newGrantRealms(t)
	for step := 0; step < 2*realmkey.CatchupEpochs; step++ {
		at := compileClock.Add(time.Duration(step-2*realmkey.CatchupEpochs) * time.Minute)
		if step%2 == 0 {
			g.rotate(t, &g.x, at)
		} else {
			g.rotate(t, &g.z, at)
		}
	}
	got := grantClasses(g.compile(t, compileClock))
	if limit := 2*realmkey.CatchupEpochs + 1; len(got) > limit {
		t.Fatalf("%d grant accounts, want at most %d", len(got), limit)
	}
	if got[fmt.Sprintf("%d/%d", len(g.x.keys), len(g.z.keys))] != realm.ClassGrant {
		t.Fatalf("the current pair is not served: %v", got)
	}
	for pair := range got {
		var xEpoch, zEpoch int
		fmt.Sscanf(pair, "%d/%d", &xEpoch, &zEpoch)
		if len(g.x.keys)-xEpoch > realmkey.CatchupEpochs || len(g.z.keys)-zEpoch > realmkey.CatchupEpochs {
			t.Fatalf("pair %s is beyond the catch-up epochs", pair)
		}
	}
}

// Grant accounts come only from a valid snapshot of the realm's own tree in
// which the realm recognises the descendant, and only for a descendant whose
// key this node holds; every other case fails closed to the realm account.
func TestGrantAccountsFailClosedOnTreeInput(t *testing.T) {
	g := newGrantRealms(t)
	wantRealmOnly := func(name string) {
		t.Helper()
		principals := g.compile(t, compileClock)
		if len(principals) != 1 || principals[handleOf(g.x, 1)].Class != realm.ClassRealm {
			t.Fatalf("%s: principals = %+v, want the realm account only", name, principals)
		}
	}
	good := g.snapshot(false)
	g.node.Trees = nil
	wantRealmOnly("no tree")
	other := good
	other.Tree = realm.TreeOf(g.z.id)
	g.node.Trees = []realm.TreeSnapshot{other}
	wantRealmOnly("another tree's snapshot")
	g.node.Trees = []realm.TreeSnapshot{good, good}
	wantRealmOnly("two snapshots of the tree")
	cycle := g.snapshot(false)
	cycle.Realms[0].Parent = g.z.id
	g.node.Trees = []realm.TreeSnapshot{cycle}
	wantRealmOnly("a cyclic tree")

	// A parent's last-layer mark on the realm itself cuts nothing below it;
	// a mark on a realm between X and the descendant does.
	marked := g.snapshot(true)
	g.node.Trees = []realm.TreeSnapshot{marked}
	if got := grantClasses(g.compile(t, compileClock)); !sameClasses(got, map[string]realm.PrincipalClass{"1/1": realm.ClassGrant}) {
		t.Fatalf("a mark on the child cut the child itself: %v", got)
	}
	below := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	cut := g.snapshot(true)
	cut.Realms = append(cut.Realms, realm.TreeRealm{ID: below.id, Parent: g.z.id, Epoch: 1, Members: []identity.NodeID{"w1"}})
	g.node.Trees = []realm.TreeSnapshot{cut}
	for _, principal := range g.compile(t, compileClock) {
		if principal.Grantee == below.id {
			t.Fatal("a descendant behind a last layer has a grant account")
		}
	}

	// A sibling, whose key this node somehow holds, is not served.
	sibling := g.snapshot(false)
	parent := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	sibling.Realms[0].Parent = parent.id
	sibling.Realms[1].Parent = parent.id
	sibling.Realms = append(sibling.Realms, realm.TreeRealm{ID: parent.id, Epoch: 1, Members: []identity.NodeID{"q1"}})
	g.node.Trees = []realm.TreeSnapshot{sibling}
	wantRealmOnly("a sibling")

	// A recognised descendant whose key is not held is not served.
	stranger, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	unheld := g.snapshot(false)
	unheld.Realms[1].ID = stranger
	g.node.Trees = []realm.TreeSnapshot{unheld}
	wantRealmOnly("a descendant whose key is not held")

	// Another realm of this node listed as a descendant is not believed.
	g.node.Trees = []realm.TreeSnapshot{good}
	g.node.Realms = []realm.RealmID{g.x.id, g.z.id}
	for _, principal := range g.compile(t, compileClock) {
		if principal.Class == realm.ClassGrant || principal.Class == realm.ClassStale && principal.Grantee != "" {
			t.Fatalf("this node's own realm got a grant account: %+v", principal)
		}
	}
}

// 10 §3.6: each tree serves its own descendants on a shared listener, and
// every grant principal names its own tree.
func TestGrantAccountsPerTreeOnASharedListener(t *testing.T) {
	g := newGrantRealms(t)
	second := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	child := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	g.node.Realms = append(g.node.Realms, second.id)
	g.node.Trees = append(g.node.Trees, realm.TreeSnapshot{Tree: realm.TreeOf(second.id), Realms: []realm.TreeRealm{
		{ID: second.id, Epoch: 1, Members: []identity.NodeID{"y1"}},
		{ID: child.id, Parent: second.id, Epoch: 1, Members: []identity.NodeID{"c1"}},
	}})
	cfg, in := bothFixture(testUUID)
	_, principals, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &g.node, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	trees := map[realm.RealmID]realm.TreeID{}
	for _, principal := range principals {
		if principal.Class == realm.ClassGrant {
			trees[principal.Grantee] = principal.Tree
		}
	}
	if len(trees) != 2 || trees[g.z.id] != realm.TreeOf(g.x.id) || trees[child.id] != realm.TreeOf(second.id) {
		t.Fatalf("grant trees = %v", trees)
	}
}

func TestNodeRealmsTakeTheirTreesFromTheRouteViews(t *testing.T) {
	g := newGrantRealms(t)
	view := realmdir.View{Self: g.x.id, Tree: g.snapshot(false)}
	routes := &RouteRealms{Trees: []realmdir.View{view}}
	bare := g.node
	bare.Trees = nil
	merged := bare.WithTreesFrom(routes)
	if merged == &bare || len(merged.Trees) != 1 || merged.Trees[0].Tree != realm.TreeOf(g.x.id) || bare.Trees != nil {
		t.Fatal("trees were not taken from the route views, or the input changed")
	}
	if g.node.WithTreesFrom(&RouteRealms{}) != &g.node {
		t.Fatal("realms with trees were replaced")
	}
	explicit := g.node
	if explicit.WithTreesFrom(routes) != &explicit {
		t.Fatal("explicit trees were overridden by the route views")
	}
	var none *NodeRealms
	if none.WithTreesFrom(routes) != nil {
		t.Fatal("no realms gained realms")
	}
}

// The L2 check of 15 §4.2 on a real Xray listener: in the example tree the
// grant accounts of C's listener open for D and E, P's for S and C, and
// every credential a sibling or a realm behind the last layer can compute
// is refused by Xray itself.
func TestXrayRefusesSiblingsAndRealmsBehindTheLastLayer(t *testing.T) {
	tree := exampleTree(t)
	listeners := map[string]string{}
	var inbounds []*core.InboundHandlerConfig
	nodes := map[string]compiledNode{}
	for _, name := range []string{"p1", "c1"} {
		address := freeLoopbackAddress(t)
		node := compileFixtureNode(t, tree, name, address)
		listeners[name], nodes[name] = address, node
		inbounds = append(inbounds, node.built)
	}
	runtime, err := xrayrt.StartRuntime(t.Context(), xrayrt.StartOptions{DefaultOutbound: authenticatedEcho{}, Inbounds: inbounds})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })

	accepted := []struct{ from, to string }{{"s1", "p1"}, {"c1", "p1"}, {"d1", "c1"}, {"e1", "c1"}}
	for _, pair := range accepted {
		node := nodes[pair.to]
		ring := tree.KeyRing(pair.from)
		grant, ok := ring.Grant(node.cfg.Realm, tree.Node(pair.from).Realm().ID)
		if !ok {
			t.Fatalf("%s holds no grant from %s", pair.from, pair.to)
		}
		account := grantCredentialAccount(t, grant, node.target())
		session, err := dialNodeVLESS(t, listeners[pair.to], account)
		if err != nil || node.principals[session.email].Class != realm.ClassGrant || node.principals[session.email].Grantee != tree.Node(pair.from).Realm().ID {
			t.Fatalf("%s's grant on %s: %q %v", pair.from, pair.to, session.email, err)
		}
	}

	refused := []struct{ from, to string }{{"s1", "c1"}, {"d1", "p1"}, {"e1", "p1"}}
	for _, pair := range refused {
		node := nodes[pair.to]
		candidates := computable(t, tree, pair.from, node.target())
		if opened := node.usableBy(candidates); len(opened) != 0 {
			t.Fatalf("%s opens %v on %s", pair.from, opened, pair.to)
		}
		// Present a representative of each kind on the wire: the realm
		// key and the held grants.
		for label, account := range candidates {
			if strings.HasPrefix(label, "forged") {
				continue
			}
			if session, err := dialNodeVLESS(t, listeners[pair.to], account); err == nil {
				t.Fatalf("Xray accepted %s's %s on %s as %q", pair.from, label, pair.to, session.email)
			}
		}
	}
}

func grantCredentialAccount(t *testing.T, grant realmkey.Grant, target realmkey.InboundTarget) string {
	t.Helper()
	credential, err := realmkey.DeriveInboundCredential(grant, target)
	if err != nil {
		t.Fatal(err)
	}
	var account string
	if err := credential.WithAccount(func(secret string) error { account = secret; return nil }); err != nil {
		t.Fatal(err)
	}
	return account
}

func freeLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	return address
}
