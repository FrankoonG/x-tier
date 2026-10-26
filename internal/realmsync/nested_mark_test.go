package realmsync

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// chain4 is the fixture of 15 via/double-handoff:
//
//	A (a1, a2) > B (b1, b2) > C (c1) > D (d1, d2)
type chain4 struct {
	n                          *network
	a1, a2, b1, b2, c1, d1, d2 *testNode
	A, B, C, D                 realm.RealmID
}

func (x *chain4) all() []*testNode { return []*testNode{x.a1, x.a2, x.b1, x.b2, x.c1, x.d1, x.d2} }

func (x *chain4) settle(rounds int) {
	for range rounds {
		x.n.syncAll(x.all()...)
		for _, node := range x.all() {
			node.wait()
		}
	}
}

func buildChain4(t *testing.T) *chain4 {
	t.Helper()
	n := newNetwork(t)
	x := &chain4{n: n, a1: n.node("a1"), a2: n.node("a2"), b1: n.node("b1"), b2: n.node("b2"), c1: n.node("c1"),
		d1: n.node("d1"), d2: n.node("d2")}
	x.A, x.B, x.C, x.D = create(t, x.a1, "A"), create(t, x.b1, "B"), create(t, x.c1, "C"), create(t, x.d1, "D")
	join(t, x.a1, x.a2, x.A)
	join(t, x.b1, x.b2, x.B)
	join(t, x.d1, x.d2, x.D)
	x.settle(1)
	adopt(t, x.d1, x.c1, x.C, x.D)
	x.settle(2)
	adopt(t, x.c1, x.b1, x.B, x.C)
	x.settle(2)
	adopt(t, x.b2, x.a1, x.A, x.B)
	x.settle(3)
	return x
}

func (x *chain4) holders(t *testing.T, id realm.RealmID, name string, want ...*testNode) {
	t.Helper()
	for _, node := range x.all() {
		got := holds(node, id)
		expected := false
		for _, w := range want {
			expected = expected || w == node
		}
		if got != expected {
			t.Errorf("%s holds K(%s): %v, want %v", node.name, name, got, expected)
		}
	}
}

// A nested last-layer mark written while the first mark's rotations are
// still under way takes effect (15 via/double-handoff: B marked C about
// 100 ms after A marked B, and B kept D's key for good). The rotation of C
// the first mark asks for carried the older link on the member that had
// not seen the new mark yet; both carries were rewritten at version 1 and
// the older one could win (realmdir Republish).
func TestNestedLastLayerMarksBothTakeEffect(t *testing.T) {
	for _, timing := range []string{"at-once", "b2-at-once", "after-5ms"} {
		t.Run(timing, func(t *testing.T) {
			x := buildChain4(t)
			ctx := context.Background()
			if _, err := x.a1.svc.SetLastLayer(ctx, x.A, []realm.RealmID{x.B}, true); err != nil {
				t.Fatal(err)
			}
			marker := x.b1
			switch timing {
			case "b2-at-once":
				marker = x.b2
			case "after-5ms":
				time.Sleep(5 * time.Millisecond)
			}
			if _, err := marker.svc.SetLastLayer(ctx, x.B, []realm.RealmID{x.C}, true); err != nil {
				t.Fatal(err)
			}
			for range 6 {
				x.settle(2)
				x.n.clock.Advance(realmstate.CascadeGrace + time.Second)
			}
			x.settle(3)
			x.holders(t, x.A, "A", x.a1, x.a2)
			x.holders(t, x.B, "B", x.a1, x.a2, x.b1, x.b2)
			x.holders(t, x.C, "C", x.b1, x.b2, x.c1)
			x.holders(t, x.D, "D", x.c1, x.d1, x.d2)
			for _, node := range []*testNode{x.a1, x.a2} {
				if viewHas(node, x.C) || viewHas(node, x.D) {
					t.Errorf("%s still sees C or D", node.name)
				}
			}
			for _, node := range []*testNode{x.b1, x.b2} {
				if viewHas(node, x.D) {
					t.Errorf("%s still sees D", node.name)
				}
			}
			for _, node := range []*testNode{x.c1, x.d1, x.d2} {
				view := node.svc.stateView(treeOfNode(node)).Tree
				for _, id := range []realm.RealmID{x.B, x.C} {
					if listed, ok := view.Realm(id); !ok || !listed.LastLayer {
						t.Errorf("%s sees %s as last layer: %v (listed %v)", node.name, id, listed.LastLayer, ok)
					}
				}
			}
			if t.Failed() {
				for _, node := range x.all() {
					t.Logf("%s holds %v", node.name, heldSummary(node))
				}
			}
		})
	}
}

func heldSummary(node *testNode) []string {
	var out []string
	for _, info := range node.store.Realms() {
		out = append(out, info.Name+"@"+strconv.FormatUint(uint64(info.Epoch), 10)+"/"+string(info.Status)+"/"+string(info.Role))
	}
	return out
}
