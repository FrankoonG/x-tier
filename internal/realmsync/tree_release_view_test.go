package realmsync

import (
	"context"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// realmsIn lists the realms node's directory view of tree (its own realm's
// tree, named after that realm) shows.
func realmsIn(t *testing.T, node *testNode, tree realm.TreeID) []realm.RealmID {
	t.Helper()
	view, err := node.svc.View(tree)
	if err != nil {
		t.Fatalf("%s's view: %v", node.name, err)
	}
	var out []realm.RealmID
	for _, r := range view.Realms {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

// heldActive reports whether node holds id as a current realm.
func heldActive(node *testNode, id realm.RealmID) bool {
	info, ok := node.store.Realm(id)
	return ok && (info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind)
}

// A release cuts every ancestor of the released realm, not only the parent
// that released it (11 §11.3): when c1 releases D, P's members drop D and E
// from their keys and their view too, as C's members do (15
// tree/release-detach: a1's view still listed the released subtree).
func TestReleaseLeavesEveryAncestorsView(t *testing.T) {
	x := buildExample(t)
	if got := realmsIn(t, x.p1, treeOfNode(x.p1)); !slices.Contains(got, x.D) || !slices.Contains(got, x.E) {
		t.Fatalf("before: p1 sees %v", got)
	}
	if _, err := x.c1.svc.Release(context.Background(), x.C, x.D); err != nil {
		t.Fatal(err)
	}
	x.c1.wait()
	x.settle(4)
	for _, node := range []*testNode{x.p1, x.p2, x.c1, x.c2} {
		if heldActive(node, x.D) || heldActive(node, x.E) {
			t.Errorf("%s still holds D or E", node.name)
		}
		if got := realmsIn(t, node, treeOfNode(node)); slices.Contains(got, x.D) || slices.Contains(got, x.E) {
			t.Errorf("%s still sees the released subtree: %v", node.name, got)
		}
	}
}

// The realms below a detached realm stop seeing the ancestors it left (11
// §11.3): when c1 detaches C from P, the members of D and E drop P and S
// from their view, though they never held C's key to see C's own rotation
// (15 tree/release-detach: d1 kept listing the ancestors). A last-layer
// mark, which cuts P from D and E as well, keeps P above them (10 §6).
func TestDetachLeavesTheDescendantsViews(t *testing.T) {
	x := buildExample(t)
	if _, err := x.c1.svc.Detach(context.Background(), x.C); err != nil {
		t.Fatal(err)
	}
	x.c1.wait()
	x.settle(4)
	want := []realm.RealmID{x.C, x.D, x.E}
	slices.Sort(want)
	for _, node := range []*testNode{x.c1, x.c2, x.d1, x.e1} {
		if got := realmsIn(t, node, treeOfNode(node)); !slices.Equal(got, want) {
			t.Errorf("%s sees %v after the detach, want C, D and E only", node.name, got)
		}
	}
}

func TestALastLayerMarkKeepsTheAncestorsAboveIt(t *testing.T) {
	x := buildExample(t)
	if _, err := x.p1.svc.SetLastLayer(context.Background(), x.P, []realm.RealmID{x.C}, true); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(4)
	for _, node := range []*testNode{x.d1, x.e1} {
		if got := realmsIn(t, node, treeOfNode(node)); !slices.Contains(got, x.P) || !slices.Contains(got, x.C) {
			t.Errorf("%s sees %v after the mark, want P and C still above", node.name, got)
		}
	}
}
