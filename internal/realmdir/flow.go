package realmdir

import (
	"slices"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Records flow over the tree by one formula (12 §4.1): view(X) =
// view(parent(X)) ∪ the records whose home X recognises. Every direction of
// sync is a selection of the same view:
//
//	member to member    the whole view                        Summary, Fetch, PushSet
//	child pulls parent  view(parent), the child merges it      Summary, Fetch (grant)
//	child pushes up     what the parent can verify by MAC      PushSet (grant)
//	parent pushes down  view(parent), less what the child's    DownSet
//	                    own subtree wrote
//
// A parent never pulls a child's view: the child's realm account would
// serve all of view(child), past a last layer too (12 §5.4), and honest
// software keeps only view(self).

// DownSet lists the heads this node pushes to a recognised descendant it
// dialled with the descendant's realm account (12 §5.3, parent to child):
// what PushSet allows for that account, less every record written by a
// member of the descendant's subtree. Those reach the descendant through
// its own sync and are not sent back down. Unlike PushSet it needs no
// summary from the peer, so the parent learns nothing of the child's view.
func (d Directory) DownSet(env Env, p realm.Principal) ([]Head, error) {
	if !d.valid() || !env.valid() {
		return nil, ErrInvalid
	}
	if p.Class != realm.ClassRealm || p.Realm == d.self {
		return nil, ErrForbidden
	}
	a := d.analyze(env, analyzeOptions{})
	to, err := d.dialedAudience(a, p)
	if err != nil {
		return nil, err
	}
	to.skip = map[identity.NodeID]bool{}
	for id, f := range a.facts {
		if id != p.Realm && !slices.Contains(a.ancestors(id), p.Realm) {
			continue
		}
		for node := range f.roster {
			to.skip[node] = true
		}
	}
	return d.shareable(a, to), nil
}

// ForwardGrants returns the forward-grant records in force for grantee, a
// realm whose key this node holds (11 §7): written under grantee's current
// epoch by a member of an ancestor that recognises it, unexpired, ordered by
// ancestor with the newest ancestor epoch first. Several members of one ancestor may each have
// written the same grant; the caller opens them with grantee's key and keeps
// what opens. A realm whose key is not held has none here: its grants are
// not this node's to open.
func (d Directory) ForwardGrants(env Env, grantee realm.RealmID) ([]ForwardGrant, error) {
	if !d.valid() || !env.valid() {
		return nil, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	f, ok := a.facts[grantee]
	if !ok || !f.held || !a.inView[grantee] {
		return nil, nil
	}
	var out []ForwardGrant
	for _, r := range f.records {
		grant, ok := r.payload.(ForwardGrant)
		h := r.view.Header
		if !ok || !a.eligible[h.StreamID] || r.view.Stale || h.RealmEpoch != f.epoch || h.Kind != addressbook.ForwardGrant {
			continue
		}
		out = append(out, grant)
	}
	slices.SortStableFunc(out, func(x, y ForwardGrant) int {
		if x.Ancestor != y.Ancestor {
			return compareString(string(x.Ancestor), string(y.Ancestor))
		}
		if x.AncestorEpoch != y.AncestorEpoch {
			return compareEpoch(y.AncestorEpoch, x.AncestorEpoch)
		}
		return compareString(x.Ciphertext, y.Ciphertext)
	})
	return out, nil
}
