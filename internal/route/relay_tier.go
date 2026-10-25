package route

import "github.com/FrankoonG/x-tier/internal/realm"

// Every segment of a path holds a tier (14 WP5.2). This node's tier over
// each hop is the hop's Membership.Decision. A relay hop also forwards to the
// hop after it, and only to a node it proves with its own credential (13 §5.4
// rule 3), so its tier over that hop must be full control or direct forward
// as well. In a tree a descendant may use an ancestor's node as a relay
// (10 §3.1) and that relay reaches the ancestor's own realm and every realm
// below it that it recognises, but not a sibling branch: S's node does not
// forward P's traffic into C. The relay refuses such a target itself; the
// planner refuses the path before anything is dialled.

// AddTree records this node's view of one tree, so SegmentTier can evaluate
// it. A snapshot that breaks the evaluator's rules is kept as one that fails
// closed on every pair.
func (t *Topology) AddTree(snapshot realm.TreeSnapshot) {
	if t.Trees == nil {
		t.Trees = map[realm.TreeID]*realm.Evaluator{}
	}
	evaluator, _ := realm.NewEvaluator(snapshot)
	t.Trees[snapshot.Tree] = evaluator
}

// SegmentTier is the tier a node of realm from holds over a node of realm to
// in tree, by the one evaluator (10 §4.2) on this node's view of the tree.
// A tree the topology holds no view of fails closed.
func (t Topology) SegmentTier(tree realm.TreeID, from, to realm.RealmID) realm.Decision {
	return t.Trees[tree].Evaluate(from, to)
}

// checkRelaySegments refuses a path one of whose relays, the hops before the
// rendr terminal, does not reach the hop after it.
func checkRelaySegments(t Topology, tree realm.TreeID, path PathIntent, members []Membership, terminal int) error {
	for i := 0; i < terminal; i++ {
		if !usableTier(t.SegmentTier(tree, members[i].Realm, members[i+1].Realm)) {
			return errf(CodeHopRelayTierDenied, path.ID, path.Hops[i], "the node may not forward to the hop after it")
		}
	}
	return nil
}
