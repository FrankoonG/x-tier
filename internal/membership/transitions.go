package membership

import (
	"bytes"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// Fork evidence is still constrained by the issuer's authority. Only the
// predecessor/monotonic-frontier condition is relaxed for a same-slot branch.
func (s State) validateRevoker(h addressbook.Header, p *Revocation) error {
	admin, ok := s.authorities[p.PolicyEpoch]
	if !ok {
		return reject(DependencyMissing)
	}
	if p.ResourceID == GovernanceRevocations {
		if !governanceSigned(h, admin) {
			return reject(UnknownAuthority)
		}
		return nil
	}
	if p.ResourceID != SponsorRevocations || governanceSigned(h, admin) {
		return reject(ScopeDenied)
	}
	for _, target := range p.Targets {
		if target.Kind != RevokeGrant || target.Grant.Issuer != p.Issuer {
			return reject(ScopeDenied)
		}
		digest, exists := s.memberships[target.Grant]
		if !exists {
			return reject(DependencyMissing)
		}
		member := s.facts[digest].payload.(*MembershipGrant)
		if member.Issuer != p.Issuer || emptyRef(member.Parent) {
			return reject(ScopeDenied)
		}
	}
	return nil
}

func payloadEpoch(value Payload) uint64 {
	switch p := value.(type) {
	case *Policy:
		return p.Epoch
	case *CapabilityGrant:
		return p.PolicyEpoch
	case *MembershipGrant:
		return p.PolicyEpoch
	case *Revocation:
		return p.PolicyEpoch
	case *Checkpoint:
		return p.PolicyEpoch
	}
	return 0
}
func (s State) validateTransition(h addressbook.Header, value Payload, now time.Time, snapshot *snapshotAdmission) (nodekeys.VerifiedKeySet, error) {
	bad := func(r Reason) (nodekeys.VerifiedKeySet, error) { return nodekeys.VerifiedKeySet{}, reject(r) }
	if p, ok := value.(*Policy); ok {
		if snapshot != nil {
			if p.Admin != snapshot.currentAdmin {
				return bad(UnknownAuthority)
			}
			return nodekeys.VerifiedKeySet{}, nil
		}
		current, exists := s.policy()
		if !exists {
			digest, err := PolicyCommitment(*p)
			if err != nil || digest != s.anchor.PolicyCommitment || p.Admin != s.anchor.Admin || p.Epoch != 1 || p.Previous != "" {
				return bad(UntrustedGenesis)
			}
			return nodekeys.VerifiedKeySet{}, nil
		}
		old := s.facts[s.policyDigest]
		if h.KeyEpoch == old.header.KeyEpoch && h.Sequence == old.header.Sequence {
			if p.Epoch != current.Epoch || p.Previous != current.Previous {
				return bad(InvalidTransition)
			}
			return nodekeys.VerifiedKeySet{}, nil
		}
		if p.Epoch != current.Epoch+1 || p.Previous != s.policyDigest || h.SignerNodeID != string(current.Admin.Identity.NodeID) || h.SignerKeyID != current.Admin.KeyID || h.KeyEpoch != current.Admin.Generation {
			return bad(InvalidTransition)
		}
		keyChanged := p.Admin.Identity != current.Admin.Identity || p.Admin.KeyID != current.Admin.KeyID
		if keyChanged && p.Admin.Generation != current.Admin.Generation+1 || !keyChanged && p.Admin.Generation != current.Admin.Generation || p.Admin.NotBefore > h.IssuedAt || p.Admin.ExpiresAt <= h.IssuedAt {
			return bad(InvalidTransition)
		}
		return nodekeys.VerifiedKeySet{}, nil
	}
	policy, ok := s.policy()
	if !ok {
		return bad(DependencyMissing)
	}
	epoch := payloadEpoch(value)
	if epoch > 0 && (snapshot == nil && epoch != policy.Epoch || snapshot != nil && epoch > policy.Epoch) {
		return bad(Stale)
	}
	admin, authorityKnown := s.authorities[epoch]
	if epoch > 0 && !authorityKnown {
		return bad(DependencyMissing)
	}
	switch p := value.(type) {
	case *CapabilityGrant:
		if p.Issuer != admin.Identity.NodeID {
			return bad(UnknownAuthority)
		}
		if _, collision := s.memberships[GrantRef{p.Issuer, p.ID}]; collision {
			return bad(ScopeDenied)
		}
		if snapshot == nil && s.revokedGrant(GrantRef{p.Issuer, p.ID}) {
			return bad(Revoked)
		}
		if _, known := s.roots[p.Subject]; !known {
			return bad(DependencyMissing)
		}
		// The trusted current checkpoint may retain an invalidated prior-policy
		// fact after its old membership prerequisite was renewed in place. Its
		// pinned signature/admin authority still verify, but it can never enter
		// a current-policy authorization chain. Do not require unlimited old
		// membership history merely to retain this inert committed leaf.
		if snapshot != nil && p.PolicyEpoch < policy.Epoch {
			return nodekeys.VerifiedKeySet{}, nil
		}
		window, reason := s.memberWindow(p.Subject, epoch, h.IssuedAt, map[GrantRef]bool{}, snapshot != nil)
		if reason != Allowed {
			return bad(reason)
		}
		if p.NotBefore < window.start || p.ExpiresAt > window.end {
			return bad(ScopeDenied)
		}
		if previous, exists := s.capabilities[GrantRef{p.Issuer, p.ID}]; exists {
			old := s.facts[previous].payload.(*CapabilityGrant)
			if p.Subject != old.Subject || p.Action != old.Action || p.Parent != old.Parent {
				return bad(ScopeDenied)
			}
		}
	case *MembershipGrant:
		if root, known := s.roots[p.Subject.NodeID]; known && root != p.Subject {
			return bad(UnknownAuthority)
		}
		if _, collision := s.capabilities[GrantRef{p.Issuer, p.ID}]; collision {
			return bad(ScopeDenied)
		}
		if snapshot != nil && p.PolicyEpoch < policy.Epoch {
			if governanceSigned(h, admin) && !emptyRef(p.Parent) || !governanceSigned(h, admin) && emptyRef(p.Parent) {
				return bad(ScopeDenied)
			}
			return nodekeys.VerifiedKeySet{}, nil
		}
		if snapshot == nil && (s.revokedGrant(GrantRef{p.Issuer, p.ID}) || s.revokedNode(p.Subject.NodeID)) {
			return bad(Revoked)
		}
		if governanceSigned(h, admin) {
			if !emptyRef(p.Parent) {
				return bad(ScopeDenied)
			}
		} else {
			if emptyRef(p.Parent) {
				return bad(UnknownAuthority)
			}
			parentDigest, exists := s.capabilities[p.Parent]
			if !exists {
				return bad(DependencyMissing)
			}
			parent := s.facts[parentDigest].payload.(*CapabilityGrant)
			if parent.Action != Admit || parent.Subject != p.Issuer || parent.PolicyEpoch != p.PolicyEpoch || parent.Issuer != admin.Identity.NodeID || parent.MaxDelegationDepth != 0 || !scopeSubset(p.Scope, parent.Scope) || p.NotBefore < parent.NotBefore || p.ExpiresAt > parent.ExpiresAt {
				return bad(ScopeDenied)
			}
			if snapshot == nil && s.revokedGrant(p.Parent) {
				return bad(Revoked)
			}
			window, reason := s.memberWindow(p.Issuer, epoch, h.IssuedAt, map[GrantRef]bool{}, snapshot != nil)
			if reason != Allowed {
				return bad(reason)
			}
			if p.NotBefore < window.start || p.ExpiresAt > window.end {
				return bad(ScopeDenied)
			}
		}
		if previous, exists := s.memberships[GrantRef{p.Issuer, p.ID}]; exists {
			old := s.facts[previous].payload.(*MembershipGrant)
			if p.Subject != old.Subject || p.Parent != old.Parent {
				return bad(ScopeDenied)
			}
		}
	case *Revocation:
		if old, exists := s.frontiers[h.StreamID]; exists {
			for _, target := range old.Targets {
				found := false
				for _, newTarget := range p.Targets {
					if revocationID(target) == revocationID(newTarget) && (!target.Emergency || newTarget.Emergency) {
						found = true
						break
					}
				}
				if !found {
					return bad(InvalidTransition)
				}
			}
		}
		if err := s.validateRevoker(h, p); err != nil {
			return nodekeys.VerifiedKeySet{}, err
		}
	case *KeySet:
		node := p.claims.NodeID
		root, known := s.roots[node]
		if !known {
			return bad(DependencyMissing)
		}
		view := nodekeys.VerificationContext{TrustedRoot: root, ExpectedBookID: string(s.anchor.BookID), ExpectedNodeID: node, Now: now}
		if current, exists := s.keys[node]; exists {
			view.AcceptedEpoch = current.Public().Epoch
			view.AcceptedDigest = current.Digest()
		}
		if snapshot != nil {
			// The trusted joining anchor supplies already verified accepted key
			// dependencies. The raw committed payload must match exactly; its
			// own epoch/digest claims never bootstrap an accepted head.
			found := false
			for _, known := range snapshot.keys {
				if known.Public().NodeID != node || known.Public().Epoch != h.KeyEpoch {
					continue
				}
				if !bytes.Equal(known.Bytes(), p.raw) {
					return bad(Quarantined)
				}
				view.AcceptedEpoch = known.Public().Epoch
				view.AcceptedDigest = known.Digest()
				found = true
			}
			if !found && h.KeyEpoch != 1 {
				return bad(DependencyMissing)
			}
		}
		verified, err := nodekeys.Verify(p.raw, view)
		if err != nil || verified.Public().Epoch != h.KeyEpoch {
			return bad(InvalidTransition)
		}
		return verified, nil
	case *Checkpoint:
		if p.PolicyEpoch != policy.Epoch || p.PolicyDigest != s.policyDigest {
			return bad(InvalidTransition)
		}
		policyHead := s.facts[s.policyDigest].head
		if !slices.Contains(p.Heads, policyHead) {
			return bad(InsufficientProof)
		}
		if snapshot == nil {
			old, exists := s.checkpoint()
			if !exists {
				if p.Sequence != 1 || p.Previous != "" {
					return bad(InvalidTransition)
				}
			} else {
				oldFact := s.facts[s.checkpointDigest]
				if h.KeyEpoch == oldFact.header.KeyEpoch && h.Sequence == oldFact.header.Sequence {
					if p.Sequence != old.Sequence || p.Previous != old.Previous {
						return bad(InvalidTransition)
					}
					return nodekeys.VerifiedKeySet{}, nil
				}
				if p.Sequence != old.Sequence+1 || p.Previous != s.checkpointDigest {
					return bad(InvalidTransition)
				}
				for _, previous := range old.Heads {
					found := false
					for _, next := range p.Heads {
						if next.StreamID != previous.StreamID {
							continue
						}
						found = true
						if next.KeyEpoch < previous.KeyEpoch || next.KeyEpoch == previous.KeyEpoch && (next.Sequence < previous.Sequence || next.Sequence == previous.Sequence && next.Digest != previous.Digest) {
							return bad(InvalidTransition)
						}
					}
					if !found {
						return bad(InsufficientProof)
					}
				}
			}
		}
	default:
		return bad(Unsupported)
	}
	return nodekeys.VerifiedKeySet{}, nil
}
