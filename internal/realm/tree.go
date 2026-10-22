package realm

import (
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// ErrInvalidTree reports a TreeSnapshot the evaluator refuses to read: a
// non-canonical or duplicate realm, a parent outside the snapshot, a cycle, a
// node listed twice, or a snapshot over the shared size limits.
var ErrInvalidTree = errors.New("realm: invalid tree snapshot")

// treeIndex is a validated, read-only view of a TreeSnapshot. Every walk over
// it is bounded by the number of realms, so a malformed snapshot can never
// loop: validation already rejected cycles, and the walks stop anyway.
type treeIndex struct {
	realms map[RealmID]*TreeRealm
	nodes  map[identity.NodeID]RealmID
}

func (t TreeSnapshot) index() (*treeIndex, error) {
	if len(t.Realms) > MaxTreeRealms {
		return nil, ErrInvalidTree
	}
	index := &treeIndex{
		realms: make(map[RealmID]*TreeRealm, len(t.Realms)),
		nodes:  make(map[identity.NodeID]RealmID),
	}
	for position := range t.Realms {
		entry := &t.Realms[position]
		if !entry.ID.Valid() || entry.Parent == entry.ID || (entry.Parent != "" && !entry.Parent.Valid()) {
			return nil, ErrInvalidTree
		}
		if _, duplicate := index.realms[entry.ID]; duplicate {
			return nil, ErrInvalidTree
		}
		index.realms[entry.ID] = entry
		for _, node := range entry.Members {
			// The directory admits only canonical NodeIDs; the evaluator
			// needs them non-empty and unique, not re-parsed on every call.
			if node == "" {
				return nil, ErrInvalidTree
			}
			if _, duplicate := index.nodes[node]; duplicate {
				return nil, ErrInvalidTree
			}
			index.nodes[node] = entry.ID
		}
	}
	if len(index.nodes) > MaxViewNodes {
		return nil, ErrInvalidTree
	}
	for id, entry := range index.realms {
		if entry.Parent != "" {
			if _, known := index.realms[entry.Parent]; !known {
				return nil, ErrInvalidTree
			}
		}
		if _, ok := index.ancestors(id); !ok {
			return nil, ErrInvalidTree
		}
	}
	return index, nil
}

// ancestors returns the parent chain of id, nearest first. It reports false
// when the chain does not end within len(realms) steps, which means a cycle.
func (x *treeIndex) ancestors(id RealmID) ([]RealmID, bool) {
	var chain []RealmID
	current := x.realms[id]
	for steps := 0; current != nil && current.Parent != ""; steps++ {
		if steps >= len(x.realms) {
			return nil, false
		}
		chain = append(chain, current.Parent)
		current = x.realms[current.Parent]
	}
	return chain, true
}

// marked reports whether r carries a last-layer mark that has an effect: the
// mark is on the parent link, so a top-level realm cannot carry one.
func (x *treeIndex) marked(r RealmID) bool {
	entry := x.realms[r]
	return entry != nil && entry.LastLayer && entry.Parent != ""
}

// between returns the realms strictly between descendant and its ancestor
// above, nearest to descendant first, and whether above is an ancestor of
// descendant at all.
func (x *treeIndex) between(descendant, above RealmID) ([]RealmID, bool) {
	chain, _ := x.ancestors(descendant)
	position := slices.Index(chain, above)
	if position < 0 {
		return nil, false
	}
	return chain[:position], true
}

// recognises reports whether a recognises z (10 §4.2): z is a descendant of a
// and no realm strictly between them is a last layer. A realm is not its own
// descendant; callers treat a == z separately.
func (x *treeIndex) recognises(a, z RealmID) bool {
	between, descendant := x.between(z, a)
	if !descendant {
		return false
	}
	for _, realm := range between {
		if x.marked(realm) {
			return false
		}
	}
	return true
}

// visible applies the view formula of 12 §4.1: view(X) = view(parent(X)) ∪
// {X and the realms X recognises}. Unrolled, target is in view(self) when
// self or one of its ancestors is target or recognises it.
func (x *treeIndex) visible(self, target RealmID) bool {
	chain, _ := x.ancestors(self)
	for _, holder := range append([]RealmID{self}, chain...) {
		if holder == target || x.recognises(holder, target) {
			return true
		}
	}
	return false
}

// Validate reports ErrInvalidTree for a snapshot Evaluate would refuse.
func (t TreeSnapshot) Validate() error {
	_, err := t.index()
	return err
}

// RealmOf returns the realm whose roster lists node. It reports false when the
// node is unknown or, fail-closed, when the snapshot is invalid (which
// includes a node listed in more than one realm).
func (t TreeSnapshot) RealmOf(node identity.NodeID) (RealmID, bool) {
	index, err := t.index()
	if err != nil {
		return "", false
	}
	id, ok := index.nodes[node]
	return id, ok
}

// Realm returns the entry of id, if the snapshot lists it.
func (t TreeSnapshot) Realm(id RealmID) (TreeRealm, bool) {
	for _, entry := range t.Realms {
		if entry.ID == id {
			return entry, true
		}
	}
	return TreeRealm{}, false
}

// View returns the realms visible from self by the view formula of 12 §4.1,
// in snapshot order. It is the address book's membership rule; the tier of
// each listed realm still comes from Evaluate.
func View(self RealmID, tree TreeSnapshot) ([]RealmID, error) {
	index, err := tree.index()
	if err != nil {
		return nil, err
	}
	if _, known := index.realms[self]; !known {
		return nil, ErrInvalidTree
	}
	var view []RealmID
	for _, entry := range tree.Realms {
		if index.visible(self, entry.ID) {
			view = append(view, entry.ID)
		}
	}
	return view, nil
}

// KeyHolders returns the realms whose members hold r's key: r itself and
// every ancestor that recognises r, nearest first (10 §3.1, 11 §10.3). They
// are exactly the realms for which Evaluate(holder, r) is full_control, and
// the realms whose members receive r's rotated keys.
func KeyHolders(r RealmID, tree TreeSnapshot) ([]RealmID, error) {
	index, err := tree.index()
	if err != nil {
		return nil, err
	}
	if _, known := index.realms[r]; !known {
		return nil, ErrInvalidTree
	}
	holders := []RealmID{r}
	chain, _ := index.ancestors(r)
	for _, ancestor := range chain {
		if index.recognises(ancestor, r) {
			holders = append(holders, ancestor)
		}
	}
	return holders, nil
}
