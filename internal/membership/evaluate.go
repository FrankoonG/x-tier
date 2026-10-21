package membership

import (
	"bytes"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type leaseWindow struct {
	start, end uint64
	grants     []GrantRef
}

func intersect(a, b leaseWindow) leaseWindow {
	return leaseWindow{start: max(a.start, b.start), end: min(a.end, b.end), grants: append(append([]GrantRef(nil), a.grants...), b.grants...)}
}
func (w leaseWindow) at(stamp uint64) bool {
	return w.start <= stamp && stamp < w.end && w.start < w.end
}
func (s State) liveFact(f fact, stamp uint64, ignoreRevocations bool) Reason {
	if !ignoreRevocations && s.revokedKey(identity.NodeID(f.header.SignerNodeID), f.header.SignerKeyID) {
		return Revoked
	}
	if f.header.IssuedAt > stamp || f.header.ValidUntil <= stamp {
		return Expired
	}
	return Allowed
}
func (s State) memberWindow(node identity.NodeID, epoch, stamp uint64, seen map[GrantRef]bool, ignoreRevocations bool) (leaseWindow, Reason) {
	budget := s.parameters.MaxDependencies
	return s.memberWindowBound(node, epoch, stamp, seen, ignoreRevocations, &budget)
}
func (s State) memberWindowBound(node identity.NodeID, epoch, stamp uint64, seen map[GrantRef]bool, ignoreRevocations bool, budget *int) (leaseWindow, Reason) {
	if *budget <= 0 {
		return leaseWindow{}, LimitExceeded
	}
	*budget = *budget - 1
	if len(seen) > s.parameters.MaxDependencies {
		return leaseWindow{}, LimitExceeded
	}
	if !ignoreRevocations && (s.revokedNode(node) || s.taintedNodes[node]) {
		return leaseWindow{}, Revoked
	}
	admin, ok := s.authorities[epoch]
	if !ok {
		return leaseWindow{}, DependencyMissing
	}
	if node == admin.Identity.NodeID {
		w := leaseWindow{start: admin.NotBefore, end: admin.ExpiresAt}
		if !w.at(stamp) {
			return leaseWindow{}, Expired
		}
		return w, Allowed
	}
	reason := DependencyMissing
	refs := make([]GrantRef, 0, len(s.memberships))
	for ref := range s.memberships {
		refs = append(refs, ref)
	}
	sortRefs(refs)
	for _, ref := range refs {
		f := s.facts[s.memberships[ref]]
		p := f.payload.(*MembershipGrant)
		if p.Subject.NodeID != node || p.PolicyEpoch != epoch {
			continue
		}
		if *budget <= 0 {
			return leaseWindow{}, LimitExceeded
		}
		*budget = *budget - 1
		if seen[ref] {
			reason = InvalidTransition
			continue
		}
		if !ignoreRevocations && s.revokedGrant(ref) {
			reason = Revoked
			continue
		}
		if r := s.liveFact(f, stamp, ignoreRevocations); r != Allowed {
			reason = r
			continue
		}
		w := leaseWindow{start: max(p.NotBefore, f.header.IssuedAt), end: min(p.ExpiresAt, f.header.ValidUntil), grants: []GrantRef{ref}}
		if !w.at(stamp) {
			reason = Expired
			continue
		}
		if governanceSigned(f.header, admin) && emptyRef(p.Parent) {
			return w, Allowed
		}
		if emptyRef(p.Parent) {
			reason = ScopeDenied
			continue
		}
		parentDigest, exists := s.capabilities[p.Parent]
		if !exists {
			reason = DependencyMissing
			continue
		}
		pf := s.facts[parentDigest]
		parent := pf.payload.(*CapabilityGrant)
		if parent.Subject != p.Issuer || parent.Action != Admit || parent.PolicyEpoch != epoch || parent.Issuer != admin.Identity.NodeID || parent.MaxDelegationDepth != 0 || !scopeSubset(p.Scope, parent.Scope) {
			reason = ScopeDenied
			continue
		}
		if !ignoreRevocations && s.revokedGrant(p.Parent) {
			reason = Revoked
			continue
		}
		if r := s.liveFact(pf, stamp, ignoreRevocations); r != Allowed {
			reason = r
			continue
		}
		path := cloneMap(seen)
		path[ref] = true
		issuer, ir := s.memberWindowBound(p.Issuer, epoch, stamp, path, ignoreRevocations, budget)
		if ir != Allowed {
			reason = ir
			continue
		}
		w = intersect(w, leaseWindow{start: parent.NotBefore, end: parent.ExpiresAt, grants: []GrantRef{p.Parent}})
		w = intersect(w, issuer)
		if w.at(stamp) {
			return w, Allowed
		}
		reason = Expired
	}
	return leaseWindow{}, reason
}

func sortRefs(refs []GrantRef) {
	slices.SortFunc(refs, func(a, b GrantRef) int {
		if a.Issuer != b.Issuer {
			return strings.Compare(string(a.Issuer), string(b.Issuer))
		}
		return strings.Compare(a.ID, b.ID)
	})
}
func uniqueRefs(refs []GrantRef) []GrantRef { sortRefs(refs); return slices.Compact(refs) }
func (s State) proofReady(now time.Time) Reason {
	if !s.initialized || !validStamp(now) {
		return Invalid
	}
	if s.quarantined {
		return Quarantined
	}
	policy, ok := s.policy()
	if !ok {
		return DependencyMissing
	}
	cp, ok := s.checkpoint()
	if !ok {
		return CheckpointMissing
	}
	stamp := uint64(now.Unix())
	cf := s.facts[s.checkpointDigest]
	pf := s.facts[s.policyDigest]
	if cf.header.IssuedAt > stamp || cf.header.ValidUntil <= stamp || stamp-cf.header.IssuedAt > seconds(s.parameters.MaxCheckpointAge) {
		return CheckpointStale
	}
	if pf.header.ValidUntil <= stamp || pf.header.IssuedAt > stamp {
		return Expired
	}
	if cp.PolicyEpoch != policy.Epoch || cp.PolicyDigest != s.policyDigest {
		return InsufficientProof
	}
	root, err := ControlRoot(cp.Heads)
	if err != nil || root != cp.ControlRoot {
		return InsufficientProof
	}
	for _, head := range cp.Heads {
		f, found := s.facts[head.Digest]
		if !found || f.head != head {
			return InsufficientProof
		}
	}
	return Allowed
}

func matchesScope(scope Scope, request Request) bool {
	if request.Action == Admit {
		return (scope.AnyAdmitSubject || slices.Contains(scope.AdmitSubjects, request.Target)) && slices.Contains(scope.Groups, request.Group)
	}
	return slices.Contains(scope.Targets, request.Target) && slices.Contains(scope.Resources, request.Resource) && (len(scope.Groups) == 0 || slices.Contains(scope.Groups, request.Group)) && (request.Action != Admin || slices.Contains(scope.Operations, request.Operation))
}
func adminOperationAllowed(policy *Policy, r Request) bool {
	if !slices.Contains(r.LocalAdminResources, r.Resource) {
		return false
	}
	switch r.Operation {
	case NodeInboundOperation, NodeOutboundOperation:
		return r.PrincipalClass == "node" && token(r.Resource)
	case CommonSettingOperation:
		return r.PrincipalClass == "common" && slices.Contains(commonSettings, r.Resource) && slices.Contains(policy.Rules.CommonSettings, r.Resource)
	default:
		return false
	}
}

func Evaluate(state State, request Request, now time.Time) Decision {
	d := Decision{BookID: state.anchor.BookID, State: Unknown, Reason: Invalid}
	finish := func(reason Reason) Decision {
		d.Reason = reason
		switch reason {
		case Revoked, ScopeDenied, Unsupported, Quarantined, Expired:
			d.State = Denied
		default:
			d.State = Unknown
		}
		return d
	}
	if !state.initialized || !validStamp(now) || !validNode(request.Subject) || request.Action != Membership && !validAction(request.Action) {
		return finish(Invalid)
	}
	if state.revokedNode(request.Subject) || state.taintedNodes[request.Subject] {
		return finish(Revoked)
	}
	policy, known := state.policy()
	if !known {
		return finish(DependencyMissing)
	}
	d.PolicyDigest = state.policyDigest
	d.PolicyEpoch = policy.Epoch
	d.CheckpointDigest = state.checkpointDigest
	if cp, ok := state.checkpoint(); ok {
		d.Revision = cp.Sequence
	}
	if request.Action == Admin && !adminOperationAllowed(policy, request) {
		return finish(ScopeDenied)
	}
	stamp := uint64(now.Unix())
	member, reason := state.memberWindow(request.Subject, policy.Epoch, stamp, map[GrantRef]bool{}, false)
	if reason != Allowed {
		return finish(reason)
	}
	keys, ok := state.keys[request.Subject]
	if !ok {
		return finish(DependencyMissing)
	}
	if keys.ValidAt(now) != nil {
		return finish(Expired)
	}
	for _, key := range keys.Public().Keys {
		if state.revokedKey(request.Subject, key.KeyID) {
			return finish(Revoked)
		}
	}
	d.SubjectKeyEpoch = keys.Public().Epoch
	d.SubjectKeySetDigest = keys.Digest()
	// A caller must learn a known local denial before considering the absence
	// of a fresh checkpoint. Missing proof can never overwrite revocation.
	window := member
	grantDigests := make([]addressbook.Digest, 0)
	if request.Action != Membership {
		if !validNode(request.Target) {
			return finish(Invalid)
		}
		if state.revokedNode(request.Target) || state.taintedNodes[request.Target] {
			return finish(Revoked)
		}
		found := false
		bestReason := ScopeDenied
		refs := make([]GrantRef, 0, len(state.capabilities))
		for ref := range state.capabilities {
			refs = append(refs, ref)
		}
		sortRefs(refs)
		for _, ref := range refs {
			f := state.facts[state.capabilities[ref]]
			grant := f.payload.(*CapabilityGrant)
			if grant.Subject != request.Subject || grant.Action != request.Action || grant.PolicyEpoch != policy.Epoch || !matchesScope(grant.Scope, request) {
				continue
			}
			if state.revokedGrant(ref) {
				bestReason = Revoked
				continue
			}
			if r := state.liveFact(f, stamp, false); r != Allowed {
				bestReason = r
				continue
			}
			candidate := intersect(member, leaseWindow{start: grant.NotBefore, end: grant.ExpiresAt, grants: []GrantRef{ref}})
			if !candidate.at(stamp) {
				bestReason = Expired
				continue
			}
			window = candidate
			grantDigests = append(grantDigests, f.head.Digest)
			found = true
			break
		}
		if !found {
			return finish(bestReason)
		}
		if request.Action != Admit {
			target, reason := state.memberWindow(request.Target, policy.Epoch, stamp, map[GrantRef]bool{}, false)
			if reason != Allowed {
				return finish(reason)
			}
			targetKeys, exists := state.keys[request.Target]
			if !exists {
				return finish(DependencyMissing)
			}
			if targetKeys.ValidAt(now) != nil {
				return finish(Expired)
			}
			for _, key := range targetKeys.Public().Keys {
				if state.revokedKey(request.Target, key.KeyID) {
					return finish(Revoked)
				}
				window.end = min(window.end, key.ExpiresAt)
			}
			d.TargetKeyEpoch = targetKeys.Public().Epoch
			d.TargetKeySetDigest = targetKeys.Digest()
			window = intersect(window, target)
		}
	}
	if reason := state.proofReady(now); reason != Allowed {
		return finish(reason)
	}
	checkpoint, _ := state.checkpoint()
	// Uncommitted additions cannot grant rights. Known revocations already
	// dominated above; unrelated locally newer facts do not erase a complete,
	// still-fresh checkpoint view for this request.
	for _, ref := range window.grants {
		digest, ok := state.memberships[ref]
		if !ok {
			digest = state.capabilities[ref]
		}
		if !slices.Contains(checkpoint.Heads, state.facts[digest].head) {
			return finish(InsufficientProof)
		}
		fact := state.facts[digest]
		issuer := identity.NodeID(fact.header.SignerNodeID)
		governance := state.authorities[payloadEpoch(fact.payload)]
		if issuer == governance.Identity.NodeID && fact.header.SignerKeyID == governance.KeyID && fact.header.KeyEpoch == governance.Generation {
			continue
		}
		issuerKeys, known := state.keys[issuer]
		issuerHead, present := state.Head(addressbook.NodeKeySet, string(issuer), "")
		if !known || !present || !slices.Contains(checkpoint.Heads, issuerHead) {
			return finish(InsufficientProof)
		}
		key, _ := issuerKeys.Key(nodekeys.PurposeRecordSigning)
		public, _ := issuerKeys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
		if issuerKeys.Public().Epoch != fact.header.KeyEpoch || key.KeyID != fact.header.SignerKeyID || !bytes.Equal(public, fact.witness.PublicKey) {
			return finish(InsufficientProof)
		}
		if issuerKeys.ValidAt(now) != nil {
			return finish(Expired)
		}
		for _, key := range issuerKeys.Public().Keys {
			if state.revokedKey(issuer, key.KeyID) {
				return finish(Revoked)
			}
			window.end = min(window.end, key.ExpiresAt)
		}
	}
	for _, node := range []identity.NodeID{request.Subject, request.Target} {
		if node == "" || node == request.Target && request.Action == Admit {
			continue
		}
		head, exists := state.Head(addressbook.NodeKeySet, string(node), "")
		if !exists || !slices.Contains(checkpoint.Heads, head) {
			return finish(InsufficientProof)
		}
	}
	cp := state.facts[state.checkpointDigest]
	window.end = min(window.end, cp.header.ValidUntil, cp.header.IssuedAt+seconds(state.parameters.MaxCheckpointAge), state.facts[state.policyDigest].header.ValidUntil)
	for _, key := range keys.Public().Keys {
		window.end = min(window.end, key.ExpiresAt)
	}
	if !window.at(stamp) {
		return finish(Expired)
	}
	d.Grants = uniqueRefs(window.grants)
	for _, ref := range d.Grants {
		if digest, ok := state.memberships[ref]; ok {
			grantDigests = append(grantDigests, digest)
		} else if digest, ok := state.capabilities[ref]; ok {
			grantDigests = append(grantDigests, digest)
		}
	}
	slices.Sort(grantDigests)
	grantDigests = slices.Compact(grantDigests)
	d.CapabilityDigest, _ = commitment("xtier/membership/authorization-scope/v1", struct {
		Book       addressbook.BookID   `json:"book_id"`
		Subject    identity.NodeID      `json:"subject"`
		Target     identity.NodeID      `json:"target"`
		Action     Action               `json:"action"`
		Group      string               `json:"group"`
		Resource   string               `json:"resource"`
		Operation  Operation            `json:"operation"`
		Class      string               `json:"principal_class"`
		Policy     addressbook.Digest   `json:"policy"`
		Checkpoint addressbook.Digest   `json:"checkpoint"`
		Grants     []addressbook.Digest `json:"grants"`
		KeyEpoch   uint64               `json:"key_epoch"`
		KeyDigest  string               `json:"key_digest"`
		ValidUntil uint64               `json:"valid_until"`
	}{state.anchor.BookID, request.Subject, request.Target, request.Action, request.Group, request.Resource, request.Operation, request.PrincipalClass, d.PolicyDigest, d.CheckpointDigest, grantDigests, d.SubjectKeyEpoch, d.SubjectKeySetDigest, window.end})
	d.State = Ready
	d.Reason = Allowed
	d.ValidUntil = time.Unix(int64(window.end), 0)
	d.MaxSessionLifetime = state.parameters.MaxSessionLifetime
	return d
}
func Authorize(state State, request Request, now time.Time) (Authorization, Decision) {
	d := Evaluate(state, request, now)
	if d.State != Ready {
		return Authorization{}, d
	}
	captured := d
	captured.Grants = append([]GrantRef(nil), d.Grants...)
	return Authorization{decision: captured, subject: request.Subject, action: request.Action, initialized: true}, d
}

// KeySet returns a detached cryptographically verified fact. Governance
// readiness still requires Evaluate; a known public key is not admission.
func (s State) KeySet(node identity.NodeID) (nodekeys.VerifiedKeySet, bool) {
	key, ok := s.keys[node]
	return key, ok
}
