package membership

import (
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func (s State) effects(previous State, change Change, now time.Time, emergency bool) Change {
	subjects := map[identity.NodeID]bool{}
	grants := map[GrantRef]bool{}
	for _, subject := range change.Subjects {
		subjects[subject] = true
	}
	for _, grant := range change.Grants {
		grants[grant] = true
	}
	change.Subjects = nil
	change.Grants = nil
	for ref, digest := range s.capabilities {
		old := previous.capabilities[ref]
		if change.BookWide || old != digest || s.revokedGrant(ref) != previous.revokedGrant(ref) {
			grants[ref] = true
			subjects[s.facts[digest].payload.(*CapabilityGrant).Subject] = true
		}
	}
	for ref, digest := range s.memberships {
		old := previous.memberships[ref]
		if change.BookWide || old != digest || s.revokedGrant(ref) != previous.revokedGrant(ref) {
			grants[ref] = true
			subjects[s.facts[digest].payload.(*MembershipGrant).Subject.NodeID] = true
		}
	}
	for node, key := range s.keys {
		old, exists := previous.keys[node]
		if !exists || old.Digest() != key.Digest() {
			subjects[node] = true
		}
	}
	for node, tainted := range s.taintedNodes {
		if tainted && !previous.taintedNodes[node] {
			subjects[node] = true
			emergency = true
		}
	}
	for id, target := range s.revocations {
		old, exists := previous.revocations[id]
		if exists && old == target {
			continue
		}
		emergency = emergency || target.Emergency
		switch target.Kind {
		case RevokeNode:
			subjects[target.Node] = true
		case RevokeKey:
			subjects[target.Node] = true
			change.Keys = append(change.Keys, target)
		case RevokeGrant:
			grants[target.Grant] = true
		}
	}
	// Closure includes memberships sponsored by an affected admit grant or
	// issuer, then capabilities/descendants belonging to affected subjects.
	for pass := 0; pass <= len(s.memberships)+len(s.capabilities); pass++ {
		changed := false
		for ref, digest := range s.memberships {
			p := s.facts[digest].payload.(*MembershipGrant)
			if change.BookWide || grants[ref] || !emptyRef(p.Parent) && grants[p.Parent] || subjects[p.Issuer] {
				if !grants[ref] || !subjects[p.Subject.NodeID] {
					changed = true
				}
				grants[ref] = true
				subjects[p.Subject.NodeID] = true
			}
		}
		for ref, digest := range s.capabilities {
			p := s.facts[digest].payload.(*CapabilityGrant)
			targetAffected := false
			for _, target := range p.Scope.Targets {
				targetAffected = targetAffected || subjects[target]
			}
			if change.BookWide || grants[ref] || subjects[p.Subject] || subjects[p.Issuer] || targetAffected {
				if !grants[ref] || !subjects[p.Subject] {
					changed = true
				}
				grants[ref] = true
				subjects[p.Subject] = true
			}
		}
		if !changed {
			break
		}
	}
	for node := range subjects {
		change.Subjects = append(change.Subjects, node)
	}
	slices.Sort(change.Subjects)
	for ref := range grants {
		change.Grants = append(change.Grants, ref)
	}
	sortRefs(change.Grants)
	slices.SortFunc(change.Keys, func(a, b RevocationTarget) int {
		if revocationID(a) < revocationID(b) {
			return -1
		}
		if revocationID(a) > revocationID(b) {
			return 1
		}
		return 0
	})
	for _, subject := range change.Subjects {
		for _, action := range actions {
			rule := s.parameters.RevocationSLA[action]
			immediate := emergency || rule.Immediate
			deadline := now
			if !immediate {
				deadline = now.Add(rule.Drain)
			}
			change.Runtime = append(change.Runtime, RuntimeEffect{Subject: subject, Action: action, Immediate: immediate, Deadline: deadline})
		}
	}
	return change
}

// ExpiryEffects is called by the owner's existing scheduler. It returns work
// descriptions and starts no timer/daemon. A local clock change cannot revive
// a recorded revocation; ordinary expired grants require a signed renewal.
func ExpiryEffects(state State, previous, now time.Time) Change {
	change := Change{Outcome: addressbook.Applied, Revision: state.revision}
	if !state.initialized || !validStamp(previous) || !validStamp(now) || now.Before(previous) {
		return change
	}
	nodes := map[identity.NodeID]bool{}
	for node, keys := range state.keys {
		for _, key := range keys.Public().Keys {
			if key.ExpiresAt > uint64(previous.Unix()) && key.ExpiresAt <= uint64(now.Unix()) {
				nodes[node] = true
				change.Keys = append(change.Keys, RevocationTarget{Kind: RevokeKey, Node: node, KeyID: key.KeyID})
			}
		}
	}
	for ref, digest := range state.memberships {
		p := state.facts[digest].payload.(*MembershipGrant)
		if p.ExpiresAt > uint64(previous.Unix()) && p.ExpiresAt <= uint64(now.Unix()) {
			change.Grants = append(change.Grants, ref)
			nodes[p.Subject.NodeID] = true
		}
	}
	for ref, digest := range state.capabilities {
		p := state.facts[digest].payload.(*CapabilityGrant)
		if p.ExpiresAt > uint64(previous.Unix()) && p.ExpiresAt <= uint64(now.Unix()) {
			change.Grants = append(change.Grants, ref)
			nodes[p.Subject] = true
		}
	}
	if state.proofReady(previous) == Allowed && state.proofReady(now) != Allowed {
		change.BookWide = true
		for node := range state.roots {
			nodes[node] = true
		}
	}
	for node := range nodes {
		change.Subjects = append(change.Subjects, node)
	}
	change = state.effects(state, change, now, false)
	change.Runtime = nil
	for _, node := range change.Subjects {
		for _, action := range actions {
			rule := state.parameters.ExpirySLA[action]
			deadline := now
			if !rule.Immediate {
				deadline = now.Add(rule.Drain)
			}
			change.Runtime = append(change.Runtime, RuntimeEffect{Subject: node, Action: action, Immediate: rule.Immediate, Deadline: deadline})
		}
	}
	return change
}
