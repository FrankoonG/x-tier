package realm

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// testRealmID returns a canonical realm ID whose raw bytes start with tag.
func testRealmID(tag byte) RealmID {
	var raw [RealmIDSize]byte
	raw[0], raw[15] = tag, 0x5a
	return realmIDFromRaw(raw)
}

// testNodeID returns a canonical NodeID; NewNodeID only fingerprints bytes.
func testNodeID(tag byte, index int) identity.NodeID {
	public := make(ed25519.PublicKey, ed25519.PublicKeySize)
	public[0], public[1], public[2] = tag, byte(index), byte(index>>8)
	id, err := identity.NewNodeID(public)
	if err != nil {
		panic(err)
	}
	return id
}

// exampleTree is 10 §4.4: P > C [last layer] > D > E, with S a child of P.
func exampleTree() (TreeSnapshot, map[string]RealmID) {
	ids := map[string]RealmID{"P": testRealmID('P'), "S": testRealmID('S'), "C": testRealmID('C'), "D": testRealmID('D'), "E": testRealmID('E')}
	tree := TreeSnapshot{Tree: TreeOf(ids["P"]), Realms: []TreeRealm{
		{ID: ids["P"], Epoch: 1, Members: []identity.NodeID{testNodeID('P', 1), testNodeID('P', 2)}},
		{ID: ids["S"], Parent: ids["P"], Epoch: 3, Members: []identity.NodeID{testNodeID('S', 1)}},
		{ID: ids["C"], Parent: ids["P"], LastLayer: true, Epoch: 2, Members: []identity.NodeID{testNodeID('C', 1), testNodeID('C', 2)}},
		{ID: ids["D"], Parent: ids["C"], Epoch: 1, Members: []identity.NodeID{testNodeID('D', 1)}},
		{ID: ids["E"], Parent: ids["D"], Epoch: 7, Members: []identity.NodeID{testNodeID('E', 1)}},
	}}
	return tree, ids
}

func TestEvaluateExampleMatrix(t *testing.T) {
	tree, ids := exampleTree()
	const (
		member = "member"
		full   = "full_control"
		direct = "direct_forward"
		viaC   = "via_forward:C"
		vis    = "visible"
		invis  = "invisible"
	)
	names := []string{"P", "S", "C", "D", "E"}
	// Rows are the caller's realm, columns the target's (10 §4.4).
	want := map[string][]string{
		"P": {member, full, full, invis, invis},
		"S": {direct, member, vis, invis, invis},
		"C": {direct, vis, member, full, full},
		"D": {viaC, vis, direct, member, full},
		"E": {viaC, vis, direct, direct, member},
	}
	nameOf := map[RealmID]string{}
	for name, id := range ids {
		nameOf[id] = name
	}
	for _, self := range names {
		for column, target := range names {
			decision := Evaluate(ids[self], ids[target], tree)
			got := decision.DisplayTier()
			if decision.Tier == TierViaForward {
				got += ":" + nameOf[decision.FirstHopRealm]
			}
			if got != want[self][column] {
				t.Errorf("Evaluate(%s, %s) = %s (reasons %v), want %s", self, target, got, decision.Reasons, want[self][column])
			}
			if decision.Tier != TierInvisible {
				if _, err := json.Marshal(decision); err != nil {
					t.Errorf("Evaluate(%s, %s) does not marshal: %v", self, target, err)
				}
			}
		}
	}
}

func TestEvaluateExampleReasons(t *testing.T) {
	tree, ids := exampleTree()
	for _, test := range []struct {
		self, target string
		want         []Reason
	}{
		{"P", "P", []Reason{{ReasonSameRealm, ids["P"]}}},
		{"P", "C", []Reason{{ReasonRecognisedDescendant, ids["C"]}}},
		{"C", "E", []Reason{{ReasonRecognisedDescendant, ids["E"]}}},
		{"S", "P", []Reason{{ReasonRecognisingAncestor, ids["P"]}}},
		{"E", "P", []Reason{{ReasonLastLayerBetween, ids["C"]}}},
		{"P", "D", []Reason{{ReasonUnrecognisedDescendant, ids["C"]}, {ReasonNotInView, ids["D"]}}},
		{"S", "C", []Reason{{ReasonNoLineage, ids["C"]}}},
		{"S", "E", []Reason{{ReasonNoLineage, ids["E"]}, {ReasonNotInView, ids["E"]}}},
	} {
		got := Evaluate(ids[test.self], ids[test.target], tree).Reasons
		if !slices.Equal(got, test.want) {
			t.Errorf("Evaluate(%s, %s).Reasons = %v, want %v", test.self, test.target, got, test.want)
		}
	}
}

func TestViewMatchesVisibilityTable(t *testing.T) {
	tree, ids := exampleTree()
	// 10 §5 and 12 §4.1.
	want := map[string][]string{
		"P": {"P", "S", "C"},
		"S": {"P", "S", "C"},
		"C": {"P", "S", "C", "D", "E"},
		"D": {"P", "S", "C", "D", "E"},
		"E": {"P", "S", "C", "D", "E"},
	}
	for self, names := range want {
		var expected []RealmID
		for _, name := range names {
			expected = append(expected, ids[name])
		}
		got, err := View(ids[self], tree)
		if err != nil || !slices.Equal(got, expected) {
			t.Errorf("View(%s) = %v, %v; want %v", self, got, err, expected)
		}
	}
}

func TestKeyHoldersMatchInboundAccountTable(t *testing.T) {
	tree, ids := exampleTree()
	// 12 §9.2: who holds each realm's key (the realm account's holders).
	want := map[string][]string{
		"P": {"P"},
		"S": {"S", "P"},
		"C": {"C", "P"},
		"D": {"D", "C"},
		"E": {"E", "D", "C"},
	}
	for realm, names := range want {
		var expected []RealmID
		for _, name := range names {
			expected = append(expected, ids[name])
		}
		got, err := KeyHolders(ids[realm], tree)
		if err != nil || !slices.Equal(got, expected) {
			t.Errorf("KeyHolders(%s) = %v, %v; want %v", realm, got, err, expected)
		}
	}
}

func TestEvaluateLastLayerMarkOnTopLevelRealmHasNoEffect(t *testing.T) {
	tree, ids := exampleTree()
	tree.Realms[0].LastLayer = true
	if got := Evaluate(ids["E"], ids["C"], tree).Tier; got != TierDirectForward {
		t.Fatalf("E -> C = %s", got)
	}
	if got := Evaluate(ids["S"], ids["P"], tree).Tier; got != TierDirectForward {
		t.Fatalf("S -> P = %s", got)
	}
}

func TestEvaluateFailsClosedOnMalformedTrees(t *testing.T) {
	base, ids := exampleTree()
	clone := func() TreeSnapshot {
		next := TreeSnapshot{Tree: base.Tree}
		for _, entry := range base.Realms {
			entry.Members = slices.Clone(entry.Members)
			next.Realms = append(next.Realms, entry)
		}
		return next
	}
	cases := map[string]func(*TreeSnapshot){
		"cycle": func(tree *TreeSnapshot) { tree.Realms[0].Parent = ids["E"] },
		"self parent": func(tree *TreeSnapshot) {
			tree.Realms[1].Parent = ids["S"]
		},
		"duplicate realm": func(tree *TreeSnapshot) { tree.Realms = append(tree.Realms, tree.Realms[1]) },
		"unknown parent":  func(tree *TreeSnapshot) { tree.Realms[1].Parent = testRealmID('X') },
		"non-canonical realm": func(tree *TreeSnapshot) {
			tree.Realms[1].ID = RealmID("realm-ABC")
		},
		"node in two realms": func(tree *TreeSnapshot) {
			tree.Realms[1].Members = append(tree.Realms[1].Members, tree.Realms[0].Members[0])
		},
		"node twice in one realm": func(tree *TreeSnapshot) {
			tree.Realms[1].Members = append(tree.Realms[1].Members, tree.Realms[1].Members[0])
		},
		"empty node": func(tree *TreeSnapshot) {
			tree.Realms[1].Members = append(tree.Realms[1].Members, identity.NodeID(""))
		},
		"too many realms": func(tree *TreeSnapshot) {
			for index := range MaxTreeRealms {
				var raw [RealmIDSize]byte
				raw[0], raw[1] = 'Z', byte(index)
				tree.Realms = append(tree.Realms, TreeRealm{ID: realmIDFromRaw(raw), Parent: ids["P"]})
			}
		},
		"too many nodes": func(tree *TreeSnapshot) {
			for index := range MaxViewNodes {
				tree.Realms[1].Members = append(tree.Realms[1].Members, testNodeID('Z', index))
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tree := clone()
			mutate(&tree)
			if tree.Validate() == nil {
				t.Fatal("Validate accepted a malformed tree")
			}
			for _, self := range []string{"P", "S", "C", "D", "E"} {
				decision := Evaluate(ids[self], ids["P"], tree)
				if decision.Tier != TierInvisible || !slices.Equal(decision.Reasons, []Reason{{Code: ReasonInvalidTree}}) {
					t.Fatalf("Evaluate(%s, P) = %+v on a malformed tree", self, decision)
				}
			}
			if evaluator, err := NewEvaluator(tree); !errors.Is(err, ErrInvalidTree) || evaluator.Evaluate(ids["P"], ids["P"]).Tier != TierInvisible {
				t.Fatal("NewEvaluator accepted a malformed tree")
			}
			if _, ok := tree.RealmOf(testNodeID('P', 1)); ok {
				t.Fatal("RealmOf answered on a malformed tree")
			}
			if _, err := View(ids["P"], tree); !errors.Is(err, ErrInvalidTree) {
				t.Fatal("View answered on a malformed tree")
			}
			if _, err := KeyHolders(ids["P"], tree); !errors.Is(err, ErrInvalidTree) {
				t.Fatal("KeyHolders answered on a malformed tree")
			}
		})
	}
}

func TestEvaluateUnknownSelfAndTarget(t *testing.T) {
	tree, ids := exampleTree()
	if decision := Evaluate(testRealmID('X'), ids["P"], tree); decision.Tier != TierInvisible || decision.Reasons[0].Code != ReasonInvalidTree {
		t.Fatalf("unknown self: %+v", decision)
	}
	if decision := Evaluate(ids["P"], testRealmID('X'), tree); decision.Tier != TierInvisible || decision.Reasons[0].Code != ReasonNotInView {
		t.Fatalf("unknown target: %+v", decision)
	}
	if _, err := View(testRealmID('X'), tree); err == nil {
		t.Fatal("View accepted an unknown self")
	}
}

func TestRealmOf(t *testing.T) {
	tree, ids := exampleTree()
	if got, ok := tree.RealmOf(testNodeID('D', 1)); !ok || got != ids["D"] {
		t.Fatalf("RealmOf(d1) = %s, %v", got, ok)
	}
	if _, ok := tree.RealmOf(testNodeID('Q', 1)); ok {
		t.Fatal("RealmOf found an unknown node")
	}
}

// randomTree builds one tree of up to maxRealms realms, at most depth 8, with
// random last-layer marks.
func randomTree(random *rand.Rand, maxRealms int) (TreeSnapshot, []RealmID) {
	count := 1 + random.IntN(maxRealms)
	ids := make([]RealmID, count)
	depth := make([]int, count)
	tree := TreeSnapshot{}
	for index := range count {
		var raw [RealmIDSize]byte
		raw[0], raw[1], raw[2] = 'R', byte(index), byte(random.Uint32())
		ids[index] = realmIDFromRaw(raw)
		entry := TreeRealm{ID: ids[index], Epoch: Epoch(1 + random.IntN(5))}
		if index > 0 {
			for {
				parent := random.IntN(index)
				if depth[parent] < 7 {
					entry.Parent = ids[parent]
					depth[index] = depth[parent] + 1
					break
				}
			}
			entry.LastLayer = random.IntN(4) == 0
		}
		entry.Members = []identity.NodeID{testNodeID('R', index)}
		tree.Realms = append(tree.Realms, entry)
	}
	tree.Tree = TreeOf(ids[0])
	// Shuffle so the evaluator cannot rely on parents preceding children.
	random.Shuffle(len(tree.Realms), func(a, b int) { tree.Realms[a], tree.Realms[b] = tree.Realms[b], tree.Realms[a] })
	return tree, ids
}

// referenceModel restates 10 §4.2 and 12 §4.1 directly, recursively, without
// the evaluator's index, as an independent oracle.
type referenceModel struct {
	parent map[RealmID]RealmID
	marked map[RealmID]bool
}

func newReference(tree TreeSnapshot) referenceModel {
	model := referenceModel{parent: map[RealmID]RealmID{}, marked: map[RealmID]bool{}}
	for _, entry := range tree.Realms {
		model.parent[entry.ID] = entry.Parent
		model.marked[entry.ID] = entry.LastLayer && entry.Parent != ""
	}
	return model
}

func (m referenceModel) isAncestor(a, z RealmID) bool {
	for current := m.parent[z]; current != ""; current = m.parent[current] {
		if current == a {
			return true
		}
	}
	return false
}

func (m referenceModel) recognises(a, z RealmID) bool {
	if !m.isAncestor(a, z) {
		return false
	}
	for current := m.parent[z]; current != a; current = m.parent[current] {
		if m.marked[current] {
			return false
		}
	}
	return true
}

func (m referenceModel) view(x RealmID) map[RealmID]bool {
	result := map[RealmID]bool{}
	if parent := m.parent[x]; parent != "" {
		result = m.view(parent)
	}
	result[x] = true
	for z := range m.parent {
		if m.recognises(x, z) {
			result[z] = true
		}
	}
	return result
}

// nearestMark is the last-layer realm strictly between x and its ancestor y
// closest to x, or "".
func (m referenceModel) nearestMark(x, y RealmID) RealmID {
	for current := m.parent[x]; current != y; current = m.parent[current] {
		if m.marked[current] {
			return current
		}
	}
	return ""
}

func TestEvaluateRandomTreeProperties(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0x7265616c6d))
	defer func() {
		if t.Failed() {
			t.Logf("seed %d", seed)
		}
	}()
	for round := 0; round < 200 && !t.Failed(); round++ {
		tree, ids := randomTree(random, 24)
		model := newReference(tree)
		unmarked := TreeSnapshot{Tree: tree.Tree}
		for _, entry := range tree.Realms {
			entry.LastLayer = false
			unmarked.Realms = append(unmarked.Realms, entry)
		}
		holdersOf := map[RealmID][]RealmID{}
		for _, y := range ids {
			holders, err := KeyHolders(y, tree)
			if err != nil {
				t.Fatalf("KeyHolders: %v", err)
			}
			holdersOf[y] = holders
		}
		evaluator, err := NewEvaluator(tree)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ids {
			view := model.view(x)
			listed, err := View(x, tree)
			if err != nil {
				t.Fatalf("View: %v", err)
			}
			for _, y := range ids {
				decision := evaluator.Evaluate(x, y)
				if again := Evaluate(x, y, tree); !reflect.DeepEqual(again, decision) {
					t.Fatalf("Evaluator and Evaluate differ: %+v vs %+v", decision, again)
				}
				label := fmt.Sprintf("round %d: Evaluate(%s, %s) = %+v", round, x, y, decision)
				switch {
				case x == y:
					if decision.Tier != TierFullControl || !decision.SameRealm {
						t.Fatal(label, "want member")
					}
				case model.isAncestor(x, y):
					// Control flows only downwards and only through recognition.
					want := TierFullControl
					if !model.recognises(x, y) {
						want = TierInvisible
					}
					if decision.Tier != want || decision.SameRealm {
						t.Fatal(label, "want", want)
					}
				case model.isAncestor(y, x):
					// Forwarding flows upwards; past a last layer only via
					// the nearest last-layer realm, which self reaches directly.
					if model.recognises(y, x) {
						if decision.Tier != TierDirectForward {
							t.Fatal(label, "want direct_forward")
						}
						break
					}
					first := model.nearestMark(x, y)
					if decision.Tier != TierViaForward || decision.FirstHopRealm != first || first == "" {
						t.Fatal(label, "want via_forward through", first)
					}
					if hop := Evaluate(x, first, tree); hop.Tier != TierDirectForward {
						t.Fatal(label, "first hop is not direct_forward from self:", hop.Tier)
					}
				default:
					// Siblings and cousins never get rights.
					if decision.Tier != TierVisible && decision.Tier != TierInvisible {
						t.Fatal(label, "sibling holds rights")
					}
				}
				if (decision.Tier != TierInvisible) != view[y] {
					t.Fatal(label, "disagrees with view formula", view[y])
				}
				if slices.Contains(listed, y) != view[y] {
					t.Fatal(label, "View disagrees with view formula")
				}
				if slices.Contains(holdersOf[y], x) != (decision.Tier == TierFullControl) {
					t.Fatal(label, "KeyHolders disagrees:", holdersOf[y])
				}
				if decision.Tier != TierInvisible {
					if _, err := json.Marshal(decision); err != nil {
						t.Fatal(label, "does not marshal:", err)
					}
				}
				// Clearing every mark restores the unrestricted matrix.
				plain := Evaluate(x, y, unmarked).Tier
				switch {
				case x == y || model.isAncestor(x, y):
					if plain != TierFullControl {
						t.Fatal(label, "unmarked descendant:", plain)
					}
				case model.isAncestor(y, x):
					if plain != TierDirectForward {
						t.Fatal(label, "unmarked ancestor:", plain)
					}
				default:
					if plain != TierVisible {
						t.Fatal(label, "unmarked relative:", plain)
					}
				}
			}
		}
	}
}
