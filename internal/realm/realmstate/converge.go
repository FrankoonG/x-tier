package realmstate

import (
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// outcome is the result of the convergence rule of 11 §10.5 for the records
// of one level (one realm, one from-epoch).
type outcome struct {
	// removed and cut are the final removal and cut sets, sorted.
	removed []identity.NodeID
	cut     []realm.RealmID
	// chosen is the digest of the record whose key everybody adopts, or
	// empty when no record qualifies yet.
	chosen string
	// needResolve is set when no record qualifies and an eligible key
	// holder must write a resolve record.
	needResolve bool
}

type candidate struct {
	record RotationRecord
	digest string
}

// converge applies 11 §10.5 rules 2 to 5 to the verified records of one
// level. cutMembers lists the members of a realm named in a cut. The result
// depends only on the set of records and on cutMembers, never on their
// arrival order, so every node holding the same records reaches the same
// outcome; the caller builds cutMembers so that whether an initiator is in a
// realm does not hang on its view of the tree (realmMembersLocked).
//
//  2. An initiator is disputed when another non-resolve record removes it or
//     cuts its realm; its own removals and cuts do not count.
//  3. Final removal = disputed initiators ∪ removals of undisputed records;
//     final cut = cuts of undisputed records. A disputed initiator in a
//     realm the final cut names is excluded by the cut and not listed as
//     removed as well (the excluded nodes are the same).
//  4. The key comes from the undisputed record whose removal and cut equal
//     the final sets, smallest digest first.
//  5. Otherwise a resolve record decides: it must come from a holder outside
//     the final removal and cut, carry exactly the final sets, and the
//     smallest such digest wins. Resolve records never enter rules 2 and 3.
func converge(records []candidate, cutMembers func(realm.RealmID) []identity.NodeID) outcome {
	var proposals, resolves []candidate
	for _, entry := range records {
		if entry.record.Header.Cause == CauseResolve {
			resolves = append(resolves, entry)
		} else {
			proposals = append(proposals, entry)
		}
	}
	excludedBy := func(other candidate, node identity.NodeID) bool {
		if _, removed := slices.BinarySearch(other.record.Header.Removed, node); removed {
			return true
		}
		for _, cut := range other.record.Header.Cut {
			if slices.Contains(cutMembers(cut), node) {
				return true
			}
		}
		return false
	}
	removed := map[identity.NodeID]bool{}
	cut := map[realm.RealmID]bool{}
	var undisputed []candidate
	var disputed []identity.NodeID
	for position, entry := range proposals {
		initiator := entry.record.Header.Initiator.NodeID
		against := false
		for other, rival := range proposals {
			if other != position && excludedBy(rival, initiator) {
				against = true
				break
			}
		}
		if against {
			disputed = append(disputed, initiator)
			continue
		}
		undisputed = append(undisputed, entry)
	}
	for _, entry := range undisputed {
		for _, node := range entry.record.Header.Removed {
			removed[node] = true
		}
		for _, id := range entry.record.Header.Cut {
			cut[id] = true
		}
	}
	inCut := func(node identity.NodeID) bool {
		for id := range cut {
			if slices.Contains(cutMembers(id), node) {
				return true
			}
		}
		return false
	}
	for _, node := range disputed {
		// A disputed initiator in a realm the final cut leaves out is out
		// already; listing it as removed too would only keep the record
		// that cut it from matching, and send concurrent cascades of one
		// epoch, which cut alike, to a resolve (11 §10.4).
		if !inCut(node) {
			removed[node] = true
		}
	}
	result := outcome{removed: sortedKeys(removed), cut: sortedKeys(cut)}
	matches := func(entry candidate) bool {
		return slices.Equal(entry.record.Header.Removed, result.removed) && slices.Equal(entry.record.Header.Cut, result.cut)
	}
	pick := func(pool []candidate, eligible func(candidate) bool) string {
		best := ""
		for _, entry := range pool {
			if eligible(entry) && (best == "" || entry.digest < best) {
				best = entry.digest
			}
		}
		return best
	}
	if result.chosen = pick(undisputed, matches); result.chosen != "" {
		return result
	}
	excludedNode := func(node identity.NodeID) bool { return removed[node] || inCut(node) }
	result.chosen = pick(resolves, func(entry candidate) bool {
		return matches(entry) && !excludedNode(entry.record.Header.Initiator.NodeID)
	})
	result.needResolve = result.chosen == "" && len(proposals) > 0
	return result
}

func sortedKeys[K ~string](set map[K]bool) []K {
	keys := make([]K, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// excludes reports whether node is in the final removal or a cut realm, so
// it may neither keep the key nor write a resolve record (rule 5).
func (o outcome) excludes(node identity.NodeID, cutMembers func(realm.RealmID) []identity.NodeID) bool {
	if _, removed := slices.BinarySearch(o.removed, node); removed {
		return true
	}
	for _, id := range o.cut {
		if slices.Contains(cutMembers(id), node) {
			return true
		}
	}
	return false
}
