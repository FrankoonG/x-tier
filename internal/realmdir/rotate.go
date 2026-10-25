package realmdir

import (
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Rotation is an accepted rotation of one realm (11 §10), as the realm state
// machine resolved it: the final removed set and cut ancestors of 11 §10.5.
type Rotation struct {
	Realm   realm.RealmID
	From    realm.Epoch
	To      realm.Epoch
	Removed []identity.NodeID
	Cut     []realm.RealmID
}

// ApplyRotations updates the directory for one accepted rotation and its
// cascade (11 §10.4): every realm it re-keys, all sharing the same removed
// set and cut (12 §3.3, §3.4). Call it before the keyring moves those realms
// to their new epochs, in the same committed revision, so the values in
// force are read at From.
//
//   - For every rotated realm, the realm-level values in force at the end of
//     From (display name, the parent link and its last-layer mark) are
//     carried into To, including what removed members wrote while they were
//     members, so kicking the member who wrote the newest mark does not
//     change the tree. A link to a cut ancestor is not carried. All carries
//     are taken before any stream is deleted.
//   - Every stream written by a removed node is deleted, in every realm of
//     the tree; the streams that members of cut ancestors wrote in a rotated
//     realm and its descendants are deleted too.
//   - Above a rotated realm, the first link to a cut ancestor that is not a
//     last-layer mark is voided: that ancestor may have released or lost
//     the realm on the way up (11 §11.3), so it is no ancestor any more. A
//     node that does not hold that realm's key would otherwise keep the
//     link in force and still see the ancestors cut off (15
//     tree/release-detach: d1 kept seeing A and B after C detached). A mark
//     is kept: ancestors above a last layer are cut but stay above it (10
//     §6). The link is voided, not deleted, and the void takes effect only
//     once the realm is seen past the epoch the link was written under
//     (voidedLink): what ends a link rotates the realm itself, a mark does
//     not. A mark that cut the ancestor but reaches this node after the
//     rotation is a newer version of the link and takes effect, and so
//     does the link that lifted it when the mark's rotation arrives late.
//   - Removal and cut events are logged on each rotated realm.
//
// The same epoch may be followed twice, when the convergence rule replaces
// the record first taken with another (11 §10.5): the values first carried
// are kept where newer than those read now.
func (d Directory) ApplyRotations(env Env, rotations []Rotation, at time.Time) (Directory, error) {
	if !d.valid() || !env.valid() || len(rotations) == 0 {
		return d, ErrInvalid
	}
	removed := map[identity.NodeID]bool{}
	cut := map[realm.RealmID]bool{}
	rotated := map[realm.RealmID]bool{}
	for index, r := range rotations {
		if !addressbook.ValidRealmID(r.Realm) || r.From < realm.FirstEpoch || r.To <= r.From || rotated[r.Realm] {
			return d, ErrInvalid
		}
		rotated[r.Realm] = true
		nodes := map[identity.NodeID]bool{}
		for _, node := range r.Removed {
			if _, err := identity.ParseNodeID(string(node)); err != nil {
				return d, ErrInvalid
			}
			nodes[node] = true
		}
		cuts := map[realm.RealmID]bool{}
		for _, id := range r.Cut {
			if !addressbook.ValidRealmID(id) || id == r.Realm {
				return d, ErrInvalid
			}
			cuts[id] = true
		}
		if index == 0 {
			removed, cut = nodes, cuts
		} else if !sameSet(nodes, removed) || !sameSet(cuts, cut) {
			// A cascade copies the removed set and cut of its trigger.
			return d, ErrInvalid
		}
	}
	current := d.analyze(env, analyzeOptions{noLimits: true})
	cutMembers := map[identity.NodeID]bool{}
	for id := range cut {
		if f, ok := current.facts[id]; ok {
			for node := range f.roster {
				cutMembers[node] = true
			}
		}
	}
	next := d.clone()
	for _, r := range rotations {
		ended := d.analyze(env, analyzeOptions{epochAt: map[realm.RealmID]realm.Epoch{r.Realm: r.From}, noLimits: true})
		value := carried{Epoch: r.To}
		if info := ended.info[r.Realm]; info != nil {
			copy := *info
			value.Info = &copy
		}
		if link := ended.link[r.Realm]; link != nil && !cut[link.ParentRealmID] {
			copy := *link
			value.Link = &copy
		}
		if prior, ok := d.carry[r.Realm]; ok && prior.Epoch == r.To {
			// The same epoch followed again, now for the record the
			// convergence rule chose over the one first taken (11 §10.5):
			// what the first carried stays where it is newer, as the
			// records of the members it removed are gone by now.
			if prior.Info != nil && (value.Info == nil || prior.Info.Version > value.Info.Version) {
				copy := *prior.Info
				value.Info = &copy
			}
			if prior.Link != nil && !cut[prior.Link.ParentRealmID] && (value.Link == nil || prior.Link.Version > value.Link.Version) {
				copy := *prior.Link
				value.Link = &copy
			}
		}
		next.carry[r.Realm] = value
	}
	for _, r := range rotations {
		seen := map[realm.RealmID]bool{}
		for x := r.Realm; !seen[x]; {
			seen[x] = true
			link := current.link[x]
			if link == nil || link.LastLayer {
				break
			}
			if cut[link.ParentRealmID] {
				if x != r.Realm {
					next.voided[x] = voidedLink{Link: *link, Epoch: current.linkEpoch[x]}
				}
				break
			}
			x = link.ParentRealmID
		}
	}
	below := map[realm.RealmID]bool{}
	for id := range current.facts {
		if rotated[id] {
			below[id] = true
		}
		for _, ancestor := range current.ancestors(id) {
			if rotated[ancestor] {
				below[id] = true
			}
		}
	}
	for _, id := range next.Realms() {
		state := next.realms[id]
		var drop []addressbook.Digest
		for _, view := range state.Records(env.Now) {
			signer := identity.NodeID(view.Header.SignerNodeID)
			if removed[signer] || below[id] && cutMembers[signer] {
				drop = append(drop, view.Header.StreamID)
			}
		}
		if len(drop) == 0 {
			continue
		}
		trimmed, err := state.Without(drop...)
		if err != nil {
			return d, err
		}
		next.realms[id] = trimmed
	}
	for _, r := range rotations {
		for _, node := range sortedNodes(removed) {
			next.appendEvent(Event{Realm: r.Realm, Kind: EventMemberRemoved, Node: node}, at)
		}
		for _, id := range sortedRealms(cut) {
			next.appendEvent(Event{Realm: r.Realm, Kind: EventParentCut, Other: id}, at)
		}
	}
	return next, nil
}

func sameSet[K comparable](a, b map[K]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for key := range a {
		if !b[key] {
			return false
		}
	}
	return true
}
