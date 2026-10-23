package realmsync

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// The example tree of 10 §4.4, built with the real operations over the
// harness network:
//
//	P (p1, p2)
//	├── S (s1)
//	└── C (c1, c2)
//	    └── D (d1)
//	        └── E (e1)
//
// C is not marked here; tests mark it as they need.
type exampleTree struct {
	n                          *network
	p1, p2, s1, c1, c2, d1, e1 *testNode
	P, S, C, D, E              realm.RealmID
}

func (x *exampleTree) all() []*testNode {
	return []*testNode{x.p1, x.p2, x.s1, x.c1, x.c2, x.d1, x.e1}
}

// settle runs exchange rounds and lets every node's background work end.
func (x *exampleTree) settle(rounds int) {
	for range rounds {
		x.n.syncAll(x.all()...)
		for _, node := range x.all() {
			node.wait()
		}
	}
}

func create(t *testing.T, node *testNode, name string) realm.RealmID {
	t.Helper()
	info, err := node.svc.Create(name)
	if err != nil {
		t.Fatalf("%s creates %s: %v", node.name, name, err)
	}
	return info.ID
}

// adopt has adopter adopt the realm child with a token sponsor issued.
func adopt(t *testing.T, sponsor, adopter *testNode, parent, child realm.RealmID) {
	t.Helper()
	text, err := sponsor.svc.Token(child)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	sponsor.net.clock.Advance(SummaryInterval + 1)
	if _, err := adopter.svc.Adopt(context.Background(), parent, mustParse(t, text.Bytes()), false); err != nil {
		t.Fatalf("%s adopts: %v", adopter.name, err)
	}
	adopter.wait()
}

func buildExample(t *testing.T) *exampleTree {
	t.Helper()
	n := newNetwork(t)
	x := &exampleTree{n: n, p1: n.node("p1"), p2: n.node("p2"), s1: n.node("s1"), c1: n.node("c1"), c2: n.node("c2"),
		d1: n.node("d1"), e1: n.node("e1")}
	x.P, x.S, x.C = create(t, x.p1, "P"), create(t, x.s1, "S"), create(t, x.c1, "C")
	x.D, x.E = create(t, x.d1, "D"), create(t, x.e1, "E")
	join(t, x.p1, x.p2, x.P)
	join(t, x.c1, x.c2, x.C)
	x.settle(1)
	adopt(t, x.e1, x.d1, x.D, x.E)
	x.settle(2)
	adopt(t, x.d1, x.c1, x.C, x.D)
	x.settle(2)
	adopt(t, x.s1, x.p1, x.P, x.S)
	adopt(t, x.c2, x.p2, x.P, x.C)
	x.settle(3)
	return x
}

// holds reports whether node holds id's key at its current epoch, as a
// current holder.
func holds(node *testNode, id realm.RealmID) bool {
	info, ok := node.store.Realm(id)
	if !ok || info.Status != realmstate.StatusCurrent {
		return false
	}
	current, held := node.store.KeyRing().Current(id)
	return held && current.Epoch == info.Epoch
}

func expectHolders(t *testing.T, x *exampleTree, id realm.RealmID, name string, want ...*testNode) {
	t.Helper()
	for _, node := range x.all() {
		if got := holds(node, id); got != slices.Contains(want, node) {
			t.Errorf("%s holds K(%s): %v, want %v", node.name, name, got, !got)
		}
	}
}

// epochAgree checks that every holder named is at one epoch with one key.
func epochAgree(t *testing.T, id realm.RealmID, name string, nodes ...*testNode) realm.Epoch {
	t.Helper()
	var epoch realm.Epoch
	fingerprint := ""
	for _, node := range nodes {
		info, ok := node.store.Realm(id)
		if !ok {
			t.Fatalf("%s holds no record of %s", node.name, name)
		}
		if epoch == 0 {
			epoch, fingerprint = info.Epoch, info.Fingerprint
			continue
		}
		if info.Epoch != epoch || info.Fingerprint != fingerprint {
			t.Fatalf("%s: %s at epoch %d %s, others at %d %s", node.name, name, info.Epoch, info.Fingerprint, epoch, fingerprint)
		}
	}
	return epoch
}

func hasGrant(node *testNode, ancestor, grantee realm.RealmID) (realmkey.Grant, bool) {
	return node.store.KeyRing().Grant(ancestor, grantee)
}

func expectGrant(t *testing.T, node *testNode, ancestor, grantee realm.RealmID, want bool) {
	t.Helper()
	if _, ok := hasGrant(node, ancestor, grantee); ok != want {
		t.Errorf("%s holds a grant from %s to %s: %v, want %v", node.name, ancestor, grantee, ok, want)
	}
}

// treeOfNode returns the tree of the first realm node is a member of.
func treeOfNode(node *testNode) realm.TreeID {
	for _, info := range node.store.Realms() {
		if info.Role == realmstate.RoleMember && info.Status == realmstate.StatusCurrent {
			return info.Tree
		}
	}
	return ""
}

func TestAdoptBuildsTheExampleTree(t *testing.T) {
	x := buildExample(t)
	// Control goes down: every member of a realm and of every recognising
	// ancestor holds its key (10 §3.1).
	expectHolders(t, x, x.P, "P", x.p1, x.p2)
	expectHolders(t, x, x.S, "S", x.p1, x.p2, x.s1)
	expectHolders(t, x, x.C, "C", x.p1, x.p2, x.c1, x.c2)
	expectHolders(t, x, x.D, "D", x.p1, x.p2, x.c1, x.c2, x.d1)
	expectHolders(t, x, x.E, "E", x.p1, x.p2, x.c1, x.c2, x.d1, x.e1)
	// Adoption does not rotate the adopted realm (11 §11.2 step 4).
	for _, id := range []realm.RealmID{x.S, x.D, x.E} {
		if got := epochAgree(t, id, "child", x.p1, x.p2); got != realm.FirstEpoch {
			t.Fatalf("adopted realm at epoch %d", got)
		}
	}
	// Forwarding goes up: each member holds a grant from every recognising
	// ancestor (11 §7).
	expectGrant(t, x.s1, x.P, x.S, true)
	expectGrant(t, x.c1, x.P, x.C, true)
	expectGrant(t, x.d1, x.C, x.D, true)
	expectGrant(t, x.d1, x.P, x.D, true)
	expectGrant(t, x.e1, x.D, x.E, true)
	expectGrant(t, x.e1, x.C, x.E, true)
	expectGrant(t, x.e1, x.P, x.E, true)
	// The tiers every node sees follow 10 §4.4 (unmarked).
	view, err := x.e1.svc.View(treeOfNode(x.e1))
	if err != nil {
		t.Fatal(err)
	}
	if d := realm.Evaluate(x.E, x.P, view.Tree); d.Tier != realm.TierDirectForward {
		t.Fatalf("E to P: %+v", d)
	}
	if d := realm.Evaluate(x.P, x.E, x.p1.svc.stateView(treeOfNode(x.p1)).Tree); d.Tier != realm.TierFullControl {
		t.Fatalf("P to E: %+v", d)
	}
}

func TestAdoptRefusals(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	// Only a top-level realm can be adopted: D has a parent.
	text, err := x.d1.svc.Token(x.D)
	if err != nil {
		t.Fatal(err)
	}
	x.n.clock.Advance(SummaryInterval + 1)
	if _, err := x.s1.svc.Adopt(ctx, x.S, mustParse(t, text.Bytes()), true); !errors.Is(err, realmstate.ErrNotTopLevel) {
		t.Fatalf("adopting a realm with a parent: %v", err)
	}
	// E adopting P, its own ancestor, would make a cycle (10 §3.3).
	text, err = x.p1.svc.Token(x.P)
	if err != nil {
		t.Fatal(err)
	}
	x.n.clock.Advance(SummaryInterval + 1)
	if _, err := x.e1.svc.Adopt(ctx, x.E, mustParse(t, text.Bytes()), false); !errors.Is(err, realmstate.ErrTreeCycle) {
		t.Fatalf("adopting an ancestor: %v", err)
	}
	// A node that would be in two realms of the tree is listed.
	m := x.n.node("m")
	M := create(t, m, "M")
	// m is also a member of P, the adopting realm.
	join(t, x.p1, m, x.P)
	x.settle(1)
	text, err = m.svc.Token(M)
	if err != nil {
		t.Fatal(err)
	}
	x.n.clock.Advance(SummaryInterval + 1)
	_, err = x.p1.svc.Adopt(ctx, x.P, mustParse(t, text.Bytes()), true)
	var conflict *realmstate.TreeConflictError
	if !errors.As(err, &conflict) || !slices.Equal(conflict.Nodes, []identity.NodeID{m.id()}) {
		t.Fatalf("adopting a realm sharing a node with the tree: %v", err)
	}
	// Nothing changed.
	if _, held := x.p1.store.Realm(M); held {
		t.Fatal("a refused adoption left the realm's key behind")
	}
}

func lastRotation(t *testing.T, node *testNode, id realm.RealmID) realmstate.RotationSummary {
	t.Helper()
	info, ok := node.store.Realm(id)
	if !ok || info.LastRotation == nil {
		t.Fatalf("%s: no rotation of %s", node.name, id)
	}
	return *info.LastRotation
}

func viewHas(node *testNode, id realm.RealmID) bool {
	_, ok := node.svc.stateView(treeOfNode(node)).Tree.Realm(id)
	return ok
}

// grantAccepted reports whether target's inbound takes the account the
// grant derives, as the compiled principal table would.
func grantAccepted(grant realmkey.Grant, target *testNode) bool {
	credential, err := realmkey.DeriveInboundCredential(grant, realmkey.InboundTarget{Node: target.id(), InboundID: testInbound, Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		return false
	}
	p, ok := target.account(credential)
	return ok && p.Class == realm.ClassGrant
}

func TestLastLayerMarkAndUnmark(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	oldGrant, ok := hasGrant(x.d1, x.P, x.D)
	if !ok {
		t.Fatal("d1 holds no grant from P")
	}
	// A member of the marked realm cannot set its own mark (10 §6).
	if _, err := x.c1.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, true); !errors.Is(err, ErrUnknownRealm) && !errors.Is(err, realmstate.ErrNotMember) {
		t.Fatalf("c1 marks C: %v", err)
	}
	if _, err := x.p2.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, true); err != nil {
		t.Fatal(err)
	}
	x.p2.wait()
	x.settle(3)
	// P stops recognising D and E: their keys, records and grants leave P,
	// and the members of C rotate both with P cut (10 §6, 11 §12).
	expectHolders(t, x, x.C, "C", x.p1, x.p2, x.c1, x.c2)
	expectHolders(t, x, x.D, "D", x.c1, x.c2, x.d1)
	expectHolders(t, x, x.E, "E", x.c1, x.c2, x.d1, x.e1)
	for _, node := range []*testNode{x.p1, x.p2} {
		if viewHas(node, x.D) || viewHas(node, x.E) {
			t.Fatalf("%s still sees D or E", node.name)
		}
	}
	if got := epochAgree(t, x.D, "D", x.c1, x.c2, x.d1); got != 2 {
		t.Fatalf("D at epoch %d after the mark", got)
	}
	if got := epochAgree(t, x.E, "E", x.c1, x.c2, x.d1, x.e1); got != 2 {
		t.Fatalf("E at epoch %d after the mark", got)
	}
	if last := lastRotation(t, x.d1, x.D); last.Cause != realmstate.CauseLastLayer || !slices.Contains(last.Cut, x.P) {
		t.Fatalf("D's rotation: %+v", last)
	}
	if got := epochAgree(t, x.C, "C", x.p1, x.c1); got != realm.FirstEpoch {
		t.Fatalf("the mark rotated C itself: epoch %d", got)
	}
	// Seen from below the mark, P is reached through C (10 §4.4).
	if d := realm.Evaluate(x.D, x.P, x.d1.svc.stateView(treeOfNode(x.d1)).Tree); d.Tier != realm.TierViaForward || d.FirstHopRealm != x.C {
		t.Fatalf("D to P after the mark: %+v", d)
	}
	expectGrant(t, x.d1, x.P, x.D, false)
	expectGrant(t, x.e1, x.P, x.E, false)
	expectGrant(t, x.d1, x.C, x.D, true)
	expectGrant(t, x.e1, x.D, x.E, true)
	expectGrant(t, x.c1, x.P, x.C, true)
	// The old grant from P to D no longer opens anything on the nodes of P.
	if grantAccepted(oldGrant, x.p1) {
		t.Fatal("P still takes the old grant of D")
	}
	// Unmarking hands the keys of D and E up again, without a rotation,
	// and P issues its grants anew.
	if _, err := x.p1.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, false); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(4)
	expectHolders(t, x, x.D, "D", x.p1, x.p2, x.c1, x.c2, x.d1)
	expectHolders(t, x, x.E, "E", x.p1, x.p2, x.c1, x.c2, x.d1, x.e1)
	if got := epochAgree(t, x.E, "E", x.p1, x.p2, x.c1, x.e1); got != 2 {
		t.Fatalf("E at epoch %d after the unmark", got)
	}
	expectGrant(t, x.d1, x.P, x.D, true)
	expectGrant(t, x.e1, x.P, x.E, true)
	if grant, ok := hasGrant(x.e1, x.P, x.E); !ok || !grantAccepted(grant, x.p2) {
		t.Fatal("P does not take the new grant of E")
	}
}

func TestKickCascadesDownTheTree(t *testing.T) {
	x := buildExample(t)
	oldD, _ := hasGrant(x.d1, x.C, x.D)
	oldE, _ := hasGrant(x.e1, x.P, x.E)
	if !grantAccepted(oldD, x.c1) || !grantAccepted(oldE, x.p1) {
		t.Fatal("the grants do not open their ancestors before the kick")
	}
	if _, err := x.p1.svc.Kick(x.P, []identity.NodeID{x.p2.id()}); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	// Every realm p2 held a key of rotates: P and all it recognises
	// (10 §3.5); nobody but p2 is left out.
	if got := epochAgree(t, x.P, "P", x.p1); got != 2 {
		t.Fatalf("P at %d", got)
	}
	holders := map[realm.RealmID][]*testNode{x.S: {x.p1, x.s1}, x.C: {x.p1, x.c1, x.c2}, x.D: {x.p1, x.c1, x.c2, x.d1},
		x.E: {x.p1, x.c1, x.c2, x.d1, x.e1}}
	for _, id := range []realm.RealmID{x.S, x.C, x.D, x.E} {
		if got := epochAgree(t, id, "descendant", holders[id]...); got != 2 {
			t.Fatalf("%s at epoch %d after the kick", id, got)
		}
		if last := lastRotation(t, holders[id][0], id); !slices.Equal(last.Removed, []identity.NodeID{x.p2.id()}) {
			t.Fatalf("%s: the rotation removes %v", id, last.Removed)
		}
	}
	for _, id := range []realm.RealmID{x.P, x.S, x.C, x.D, x.E} {
		if holds(x.p2, id) {
			t.Fatalf("p2 still holds %s", id)
		}
	}
	// Every grant changed with the epochs, and the old ones open nothing.
	newD, _ := hasGrant(x.d1, x.C, x.D)
	newE, _ := hasGrant(x.e1, x.P, x.E)
	if newD.Equal(oldD) || newE.Equal(oldE) {
		t.Fatal("grants did not change")
	}
	if grantAccepted(oldD, x.c1) || grantAccepted(oldE, x.p1) {
		t.Fatal("an old grant still opens an ancestor")
	}
	if !grantAccepted(newD, x.c2) || !grantAccepted(newE, x.p1) {
		t.Fatal("a new grant does not open its ancestor")
	}
}

func TestKickCascadesBelowALastLayer(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	if _, err := x.p1.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, true); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	beforeD := epochAgree(t, x.D, "D", x.c1, x.d1)
	if _, err := x.p1.svc.Kick(x.P, []identity.NodeID{x.p2.id()}); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	// p1 cannot reach D and E, so the members of C rotate them (10 §3.5).
	if got := epochAgree(t, x.D, "D", x.c1, x.c2, x.d1); got != beforeD+1 {
		t.Fatalf("D at epoch %d, want %d", got, beforeD+1)
	}
	if got := epochAgree(t, x.E, "E", x.c1, x.c2, x.d1, x.e1); got != beforeD+1 {
		t.Fatalf("E at epoch %d", got)
	}
	if last := lastRotation(t, x.d1, x.D); last.Cause != realmstate.CauseCascade || !slices.Equal(last.Removed, []identity.NodeID{x.p2.id()}) {
		t.Fatalf("D's rotation: %+v", last)
	}
}

func TestReleaseAndDetach(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	oldS, _ := hasGrant(x.s1, x.P, x.S)
	if _, err := x.p1.svc.Release(ctx, x.P, x.S); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	expectHolders(t, x, x.S, "S", x.s1)
	if last := lastRotation(t, x.s1, x.S); last.Cause != realmstate.CauseRelease || !slices.Equal(last.Cut, []realm.RealmID{x.P}) {
		t.Fatalf("S's rotation: %+v", last)
	}
	if info, _ := x.s1.store.Realm(x.S); info.Parent != "" {
		t.Fatalf("S still has parent %s", info.Parent)
	}
	expectGrant(t, x.s1, x.P, x.S, false)
	if grantAccepted(oldS, x.p1) {
		t.Fatal("P still takes the grant of S")
	}
	// C detaches itself: C, D and E rotate with P cut; P keeps nothing.
	if _, err := x.c2.svc.Detach(ctx, x.C); err != nil {
		t.Fatal(err)
	}
	x.c2.wait()
	x.settle(3)
	expectHolders(t, x, x.C, "C", x.c1, x.c2)
	expectHolders(t, x, x.D, "D", x.c1, x.c2, x.d1)
	expectHolders(t, x, x.E, "E", x.c1, x.c2, x.d1, x.e1)
	if last := lastRotation(t, x.c1, x.C); last.Cause != realmstate.CauseDetach || !slices.Equal(last.Cut, []realm.RealmID{x.P}) {
		t.Fatalf("C's rotation: %+v", last)
	}
	if last := lastRotation(t, x.e1, x.E); !slices.Contains(last.Cut, x.P) {
		t.Fatalf("E's rotation: %+v", last)
	}
	expectGrant(t, x.c1, x.P, x.C, false)
	expectGrant(t, x.e1, x.P, x.E, false)
	expectGrant(t, x.e1, x.C, x.E, true)
}

func TestLastMemberLeavingDissolves(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	// d1 is the only member of D, which has a parent (C) and a child (E).
	if _, err := x.d1.svc.Leave(ctx, x.D, false); err != nil {
		t.Fatal(err)
	}
	x.d1.wait()
	x.settle(3)
	for _, node := range x.all() {
		if holds(node, x.D) {
			t.Fatalf("%s still holds D", node.name)
		}
	}
	// E became top-level with a key nobody above it holds.
	expectHolders(t, x, x.E, "E", x.e1)
	last := lastRotation(t, x.e1, x.E)
	if last.Cause != realmstate.CauseDissolve || !slices.Contains(last.Cut, x.D) || !slices.Contains(last.Cut, x.C) || !slices.Contains(last.Cut, x.P) {
		t.Fatalf("E's rotation: %+v", last)
	}
	if info, _ := x.e1.store.Realm(x.E); info.Parent != "" {
		t.Fatalf("E still has parent %s", info.Parent)
	}
}

// A node is a member of one realm per tree (10 §3.3, 12 §3.3), whichever
// side of a last layer it starts from: a member of D taking P's token, or of
// E taking S's, would put one node in two realms of the tree that P's own
// view cannot show it, and P's control of that node would reach D's rights.
func TestJoinRefusedFromBelowALastLayer(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	if _, err := x.p1.svc.SetLastLayer(ctx, x.P, []realm.RealmID{x.C}, true); err != nil {
		t.Fatal(err)
	}
	x.p1.wait()
	x.settle(3)
	for _, c := range []struct {
		joiner  *testNode
		sponsor *testNode
		id      realm.RealmID
		name    string
	}{{x.d1, x.p1, x.P, "P"}, {x.e1, x.s1, x.S, "S"}, {x.d1, x.c1, x.C, "C"}} {
		text, err := c.sponsor.svc.Token(c.id)
		if err != nil {
			t.Fatal(err)
		}
		x.n.clock.Advance(SummaryInterval + 1)
		if _, err := c.joiner.svc.Join(ctx, mustParse(t, text.Bytes()), true); !errors.Is(err, realmstate.ErrTreeConflict) {
			t.Fatalf("%s joins %s from below the mark: %v", c.joiner.name, c.name, err)
		}
		if _, held := c.joiner.store.Realm(c.id); held {
			t.Fatalf("%s holds %s after a refused join", c.joiner.name, c.name)
		}
	}
	// Nor can a member of D adopt P into a realm of another tree it is in:
	// the adoption would merge that tree with D's.
	X := create(t, x.d1, "X")
	text, err := x.p1.svc.Token(x.P)
	if err != nil {
		t.Fatal(err)
	}
	x.n.clock.Advance(SummaryInterval + 1)
	_, err = x.d1.svc.Adopt(ctx, X, mustParse(t, text.Bytes()), true)
	var conflict *realmstate.TreeConflictError
	if !errors.As(err, &conflict) || !slices.Equal(conflict.Nodes, []identity.NodeID{x.d1.id()}) {
		t.Fatalf("d1 adopts P into X: %v", err)
	}
	if _, held := x.d1.store.Realm(x.P); held {
		t.Fatal("a refused adoption left P's key behind")
	}
}

// A forward grant is a function of the grantee's epoch too (11 §4.2): once
// the grantee rotates, the grant account of its old epoch reaches catchup
// only, also in the moment before the data plane demotes it. A member kicked
// out of D still holds the old grant from C and must not keep syncing with
// C on it.
func TestAGrantOfAReplacedGranteeEpochReachesOnlyCatchup(t *testing.T) {
	x := buildExample(t)
	ctx := context.Background()
	c, ok := x.c1.store.Realm(x.C)
	if !ok {
		t.Fatal("c1 holds no record of C")
	}
	d, ok := x.c1.store.Realm(x.D)
	if !ok {
		t.Fatal("c1 does not hold D")
	}
	grant := func(granteeEpoch realm.Epoch) realm.Principal {
		return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(x.C), Realm: x.C, Epoch: c.Epoch,
			Grantee: x.D, GranteeEpoch: granteeEpoch, Tier: realm.TierDirectForward}
	}
	var pushed PushResponse
	if err := rawSession(t, x.c1, "sync", fixed(grant(d.Epoch))).call(ctx, PathPush, PushRequest{}, &pushed); err != nil {
		t.Fatalf("a current grant cannot push: %v", err)
	}
	if _, err := x.d1.svc.Rotate(x.D); err != nil {
		t.Fatal(err)
	}
	x.settle(2)
	after, ok := x.c1.store.Realm(x.D)
	if !ok || after.Epoch == d.Epoch {
		t.Fatalf("c1 did not follow D's rotation: %+v", after)
	}
	for _, path := range []string{PathPush, PathSummary, PathFetch} {
		x.n.clock.Advance(SummaryInterval * 2)
		var out map[string]any
		body := map[string]any{PathPush: PushRequest{}, PathSummary: SummaryRequest{View: x.C}, PathFetch: FetchRequest{}}[path]
		if err := rawSession(t, x.c1, "sync", fixed(grant(d.Epoch))).call(ctx, path, body, &out); !IsForbidden(err) {
			t.Errorf("the old grantee epoch reaches %s: %v", path, err)
		}
	}
	x.n.clock.Advance(SummaryInterval * 2)
	if err := rawSession(t, x.c1, "sync", fixed(grant(after.Epoch))).call(ctx, PathPush, PushRequest{}, &pushed); err != nil {
		t.Fatalf("the grant of D's new epoch cannot push: %v", err)
	}
}
