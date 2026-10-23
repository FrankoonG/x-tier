package xrayconfig

import (
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// compileTrees compiles g's both inbound with whatever trees g.node holds,
// without checking grant credentials against X -> Z.
func compileTrees(t *testing.T, g *grantRealms) map[string]realm.Principal {
	t.Helper()
	cfg, in := bothFixture(testUUID)
	_, principals, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &g.node, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	return principals
}

// grantTrees maps every grant account's grantee to the tree that serves it.
func grantTrees(principals map[string]realm.Principal) map[realm.RealmID]realm.TreeID {
	out := map[realm.RealmID]realm.TreeID{}
	for _, principal := range principals {
		if principal.Class == realm.ClassGrant {
			out[principal.Grantee] = principal.Tree
		}
	}
	return out
}

// 10 §3.6: a realm two of this node's trees both claim is served by neither.
// The keyring is keyed by realm, so without this a descendant of tree 1
// that tree 2's view also lists would get a grant into tree 2, which never
// adopted it. Once the views agree again, the tree that holds it serves it.
func TestARealmTwoTreesClaimGetsNoGrantInEither(t *testing.T) {
	g := newGrantRealms(t)
	second := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	other := newTestRealm(t, g.ring, 1, compileClock.Add(-time.Hour))
	g.node.Realms = append(g.node.Realms, second.id)
	honest := realm.TreeSnapshot{Tree: realm.TreeOf(second.id), Realms: []realm.TreeRealm{
		{ID: second.id, Epoch: 1, Members: []identity.NodeID{"y1"}},
		{ID: other.id, Parent: second.id, Epoch: 1, Members: []identity.NodeID{"o1"}},
	}}
	g.node.Trees = []realm.TreeSnapshot{g.snapshot(false), honest}
	if got := grantTrees(compileTrees(t, g)); len(got) != 2 || got[g.z.id] != realm.TreeOf(g.x.id) || got[other.id] != realm.TreeOf(second.id) {
		t.Fatalf("grant trees with separate views = %v", got)
	}

	// Tree 2's view also lists Z, tree 1's descendant, below its own realm.
	claiming := honest
	claiming.Realms = append(append([]realm.TreeRealm(nil), honest.Realms...),
		realm.TreeRealm{ID: g.z.id, Parent: second.id, Epoch: 1, Members: []identity.NodeID{"z1"}})
	g.node.Trees = []realm.TreeSnapshot{g.snapshot(false), claiming}
	got := grantTrees(compileTrees(t, g))
	if _, served := got[g.z.id]; served {
		t.Fatalf("a realm two trees claim is served by %s", got[g.z.id])
	}
	if got[other.id] != realm.TreeOf(second.id) {
		t.Fatalf("a realm only tree 2 claims lost its grant: %v", got)
	}

	// The same holds when a view lists this node's realm of another tree,
	// with that realm's descendants: neither tree serves them.
	merged := honest
	merged.Realms = append(append([]realm.TreeRealm(nil), honest.Realms...),
		realm.TreeRealm{ID: g.x.id, Parent: second.id, Epoch: 1, Members: []identity.NodeID{"x1"}},
		realm.TreeRealm{ID: g.z.id, Parent: g.x.id, Epoch: 1, Members: []identity.NodeID{"z1"}})
	g.node.Trees = []realm.TreeSnapshot{g.snapshot(false), merged}
	for _, principal := range compileTrees(t, g) {
		if principal.Grantee == g.z.id || principal.Grantee == g.x.id {
			t.Fatalf("a realm of a merged view is served: %+v", principal)
		}
	}

	// The realm accounts of both trees stay whatever the views say.
	principals := compileTrees(t, g)
	if principals[handleOf(g.x, 1)].Tree != realm.TreeOf(g.x.id) || principals[handleOf(second, 1)].Tree != realm.TreeOf(second.id) {
		t.Fatalf("realm accounts = %+v", principals)
	}
}
