package transit

import (
	"fmt"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// Fixtures over the example trees of 10 §4.4 and 15 §6.4, built by realmtest
// from product code: real realm stores, keyrings and forward grants. A node's
// realm state is what the daemon hands the verifier and the planner: its
// tree's directory view (only the realms its realm sees, 12 §4.1), every
// member in it with one pinned TLS inbound, and its keyring.

// exampleTree5 is F-tree5 (10 §4.4): P > C [last layer] > D > E, and S below
// P; one member per realm except P and C, which have two.
func exampleTree5(t *testing.T) *realmtest.Tree {
	t.Helper()
	tree := realmtest.New(t)
	p := tree.Realm("P", 2)
	tree.Realm("S", 1, realmtest.Parent(p))
	c := tree.Realm("C", 2, realmtest.Parent(p))
	tree.MarkLastLayer(c)
	d := tree.Realm("D", 1, realmtest.Parent(c))
	tree.Realm("E", 1, realmtest.Parent(d))
	return tree
}

// exampleChain4 is F-chain4 (15 §6.4): A > B > C > D, no mark, one member
// per realm except A, which has two.
func exampleChain4(t *testing.T, opts ...realmtest.Option) *realmtest.Tree {
	t.Helper()
	tree := realmtest.New(t, opts...)
	a := tree.Realm("A", 2)
	b := tree.Realm("B", 1, realmtest.Parent(a))
	c := tree.Realm("C", 1, realmtest.Parent(b))
	tree.Realm("D", 1, realmtest.Parent(c))
	return tree
}

// treeAddress is the one published address of a fixture node: a private
// address, as a node in a relay's site has (13 §4.5).
func treeAddress(tree *realmtest.Tree, name string) string {
	index := slices.IndexFunc(tree.Nodes(), func(n *realmtest.Node) bool { return n.Name == name })
	return fmt.Sprintf("10.20.0.%d:443", 10+index)
}

// treeInbound is the inbound ID of a fixture node.
func treeInbound(name string) string { return name + "-main" }

// treeView is name's directory view of its tree with every member in view
// publishing one TLS inbound and offering transit with port mapping.
func treeView(t *testing.T, tree *realmtest.Tree, name string) realmdir.View {
	t.Helper()
	self := tree.Node(name).Realm().ID
	whole := tree.Snapshot(name)
	visible, err := realm.View(self, whole)
	if err != nil {
		t.Fatal(err)
	}
	view := realmdir.View{Self: self, Tree: realm.TreeSnapshot{Tree: whole.Tree}}
	for _, r := range whole.Realms {
		if !slices.Contains(visible, r.ID) {
			continue
		}
		view.Tree.Realms = append(view.Tree.Realms, r)
		rv := realmdir.RealmView{ID: r.ID, Parent: r.Parent, LastLayer: r.LastLayer, Epoch: r.Epoch,
			Held: realm.Evaluate(self, r.ID, whole).Tier == realm.TierFullControl}
		for _, node := range r.Members {
			n := treeNodeByID(t, tree, node)
			m := planMember(node, r.ID, true, true, tlsInbound(node, treeInbound(n.Name), treeAddress(tree, n.Name)))
			m.ProfileEpoch = r.Epoch
			rv.Members = append(rv.Members, m)
		}
		view.Realms = append(view.Realms, rv)
	}
	return view
}

func treeNodeByID(t *testing.T, tree *realmtest.Tree, id identity.NodeID) *realmtest.Node {
	t.Helper()
	for _, n := range tree.Nodes() {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("no fixture node %s", id)
	return nil
}

// treeSnapshot is name's realm state as the verifier reads it.
func treeSnapshot(t *testing.T, tree *realmtest.Tree, name string) *Snapshot {
	t.Helper()
	return &Snapshot{Self: tree.Node(name).ID, Trees: []realmdir.View{treeView(t, tree, name)}, Keys: tree.KeyRing(name)}
}

// realmPrincipal is the account a member of name's realm, or an ancestor
// holding its key, authenticates with on name's inbounds (12 §9.1).
func realmPrincipal(tree *realmtest.Tree, name string) realm.Principal {
	r := tree.Node(name).Realm()
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(r.ID), Realm: r.ID, Epoch: r.Epoch(), Tier: realm.TierFullControl}
}

// grantPrincipal is the forward-grant account the realm of grantee holds on
// name's inbounds (12 §9.1).
func grantPrincipal(tree *realmtest.Tree, name, grantee string) realm.Principal {
	r, z := tree.Node(name).Realm(), tree.Node(grantee).Realm()
	return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(r.ID), Realm: r.ID, Epoch: r.Epoch(),
		Grantee: z.ID, GranteeEpoch: z.Epoch(), Tier: realm.TierDirectForward}
}
