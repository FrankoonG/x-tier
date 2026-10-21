package bookstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/nodesession"
)

// NodeSessionAuthority is a generation-owned view of already accepted public
// governance. The owner must cancel/rebuild it before any book mutation becomes
// active. Each use rechecks actual time, revocation, checkpoint and key leases.
type NodeSessionAuthority struct {
	book      addressbook.BookID
	state     membership.State
	local     identity.NodeID
	localKeys nodekeys.VerifiedKeySet
	material  *nodekeys.KeyMaterial
	until     time.Time
	lifetime  time.Duration
}

func (NodeSessionAuthority) String() string               { return "[REDACTED node session authority]" }
func (NodeSessionAuthority) GoString() string             { return "[REDACTED node session authority]" }
func (NodeSessionAuthority) MarshalJSON() ([]byte, error) { return nil, ErrSecretExport }

func (m *Manager) NodeSessionAuthority(ctx context.Context, bookID string) (*NodeSessionAuthority, error) {
	if !validDigest(bookID) {
		return nil, ErrInvalid
	}
	var out *NodeSessionAuthority
	err := m.locked(ctx, func() error {
		inventory, err := m.loadLocked(true)
		if err != nil {
			return err
		}
		book, ok := inventory.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		state, err := restoreGovernance(book)
		if err != nil || state.HasQuarantine() {
			return ErrIntegrity
		}
		now := time.Now().UTC()
		trust, err := VerifyGovernanceTrust(bookID, book.Genesis, book.Governance.TrustBinding, now)
		if err != nil {
			return err
		}
		keys, err := m.verifiedKeys(book, now)
		if err != nil {
			return err
		}
		accepted, ok := state.KeySet(m.root.NodeID())
		if !ok || accepted.Digest() != keys.Digest() {
			return ErrIntegrity
		}
		material, err := nodekeys.ImportFromSecretStore(book.Material, keys)
		if err != nil {
			return err
		}
		out = &NodeSessionAuthority{book: state.BookID(), state: state, local: m.root.NodeID(), localKeys: keys, material: material, until: bookAuthorizationUntil(book, trust.ValidUntil()), lifetime: min(book.Governance.Parameters.MaxSessionLifetime, nodesession.MaxSessionLifetime)}
		return nil
	})
	return out, err
}

func (a *NodeSessionAuthority) LocalNodeID() identity.NodeID {
	if a == nil {
		return ""
	}
	return a.local
}

// AuthorizeOperation evaluates an actual operation against this generation's
// accepted public state. It does not replace manifest, replay, source-tuple or
// target-local configuration checks and never accepts peer-supplied decisions.
func (a *NodeSessionAuthority) AuthorizeOperation(ctx context.Context, request membership.Request, now time.Time) (membership.Decision, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || !validTime(now) || !a.until.After(now) || a.state.HasQuarantine() {
		return membership.Decision{}, nodesession.ErrAuthorization
	}
	permit, decision := membership.AuthorizeUntil(a.state, request, now, a.until)
	if !permit.Valid() || decision.State != membership.Ready {
		return decision, nodesession.ErrAuthorization
	}
	return decision, nil
}
func (a *NodeSessionAuthority) Prepare(binding nodesession.ExpectedBinding, owner *nodesession.Owner, revocation context.Context) (nodesession.Config, error) {
	if a == nil || binding.BookID != string(a.book) || revocation == nil || owner == nil || a.local != binding.SourceNodeID && a.local != binding.TargetNodeID {
		return nodesession.Config{}, ErrInvalid
	}
	peer := binding.TargetNodeID
	if a.local == peer {
		peer = binding.SourceNodeID
	}
	peerKeys, ok := a.state.KeySet(peer)
	if !ok {
		return nodesession.Config{}, ErrInvalid
	}
	cfg := nodesession.Config{Binding: binding, LocalKeySet: a.localKeys.Bytes(), PeerKeySet: peerKeys.Bytes(), LocalMaterial: a.material, Owner: owner, Revocation: revocation, SessionLifetime: a.lifetime}
	cfg.IndependentViews = binding.Service == nodesession.AddressSync
	cfg.Authorize = func(ctx context.Context, requested nodesession.ExpectedBinding, _ nodesession.Phase) (nodesession.VerificationView, error) {
		if ctx == nil || ctx.Err() != nil || revocation.Err() != nil || requested != binding {
			return nodesession.VerificationView{}, nodesession.ErrAuthorization
		}
		return a.authorize(requested, time.Now().UTC())
	}
	if _, err := a.authorize(binding, time.Now().UTC()); err != nil {
		return nodesession.Config{}, err
	}
	return cfg, nil
}

// PrepareRendr authorizes one direct Rendr operation against an explicitly
// configured target inbound. The service uses UserEgress capability scope;
// neither Sync nor Relay grants authorize it. The terminal wire binding omits
// hop-local fields, so targetInbound must come from the trusted frozen route
// descriptor, not an unverified peer assertion. Actual destination/network
// egress policy remains a separate per-flow check in the dataplane.
//
// Terminal servers must still supply ServerIngress and ValidateIngress from
// their actual verified HopSession after this call. This method deliberately
// does not construct an ingress assertion or relax nodesession validation.
func (a *NodeSessionAuthority) PrepareRendr(binding nodesession.ExpectedBinding, targetInbound string, owner *nodesession.Owner, revocation context.Context) (nodesession.Config, error) {
	if a == nil || !validRendrSessionScope(binding, targetInbound) || binding.BookID != string(a.book) || revocation == nil || owner == nil || revocation.Err() != nil || a.local != binding.SourceNodeID && a.local != binding.TargetNodeID {
		return nodesession.Config{}, ErrInvalid
	}
	peer := binding.TargetNodeID
	if peer == a.local {
		peer = binding.SourceNodeID
	}
	peerKeys, ok := a.state.KeySet(peer)
	if !ok {
		return nodesession.Config{}, ErrInvalid
	}
	cfg := nodesession.Config{Binding: binding, LocalKeySet: a.localKeys.Bytes(), PeerKeySet: peerKeys.Bytes(), LocalMaterial: a.material, Owner: owner, Revocation: revocation, SessionLifetime: a.lifetime, RequireTerminalProof: binding.Mode == nodesession.Terminal}
	// Direct Rendr deliberately keeps the existing exact-view v1 profile.
	// Address-sync's independently accepted views are not silently reused.
	cfg.Authorize = func(ctx context.Context, requested nodesession.ExpectedBinding, _ nodesession.Phase) (nodesession.VerificationView, error) {
		if ctx == nil || ctx.Err() != nil || revocation.Err() != nil || requested != binding {
			return nodesession.VerificationView{}, nodesession.ErrAuthorization
		}
		return a.authorizeRendr(requested, targetInbound, time.Now().UTC())
	}
	if _, err := a.authorizeRendr(binding, targetInbound, time.Now().UTC()); err != nil {
		return nodesession.Config{}, err
	}
	return cfg, nil
}

func validRendrSessionScope(binding nodesession.ExpectedBinding, targetInbound string) bool {
	if binding.Service != nodesession.Rendr || !configstore.ValidInboundID(targetInbound) || binding.SourceNodeID == binding.TargetNodeID {
		return false
	}
	switch binding.Mode {
	case nodesession.Hop:
		return binding.InboundID == targetInbound && binding.PrincipalClass == "node" && binding.ClaimedNodeID == binding.SourceNodeID && binding.ClaimedPrincipal != ""
	case nodesession.Terminal:
		return binding.InboundID == "" && binding.PrincipalClass == "" && binding.ClaimedNodeID == "" && binding.ClaimedPrincipal == ""
	default:
		return false
	}
}

func (a *NodeSessionAuthority) authorizeRendr(binding nodesession.ExpectedBinding, targetInbound string, now time.Time) (nodesession.VerificationView, error) {
	if a == nil || binding.BookID != string(a.book) || !validRendrSessionScope(binding, targetInbound) || a.local != binding.SourceNodeID && a.local != binding.TargetNodeID {
		return nodesession.VerificationView{}, nodesession.ErrAuthorization
	}
	return a.authorizeRequest(binding, membership.Request{Subject: binding.SourceNodeID, Action: membership.UserEgress, Target: binding.TargetNodeID, Resource: targetInbound, PrincipalClass: "node"}, now)
}

func (a *NodeSessionAuthority) authorize(binding nodesession.ExpectedBinding, now time.Time) (nodesession.VerificationView, error) {
	deny := func() (nodesession.VerificationView, error) {
		return nodesession.VerificationView{}, nodesession.ErrAuthorization
	}
	if !a.until.After(now) || a.state.HasQuarantine() || binding.Mode != nodesession.Hop {
		return deny()
	}
	var action membership.Action
	switch binding.Service {
	case nodesession.AddressSync:
		action = membership.Sync
	case nodesession.Credentials:
		action = membership.CredentialDelivery
	case nodesession.Relay:
		action = membership.Relay
	case nodesession.Forward:
		action = membership.Forward
	default:
		return deny()
	}
	request := membership.Request{Subject: binding.SourceNodeID, Action: action, Target: binding.TargetNodeID, Resource: binding.InboundID, PrincipalClass: "node"}
	return a.authorizeRequest(binding, request, now)
}

func (a *NodeSessionAuthority) authorizeRequest(binding nodesession.ExpectedBinding, request membership.Request, now time.Time) (nodesession.VerificationView, error) {
	deny := func() (nodesession.VerificationView, error) {
		return nodesession.VerificationView{}, nodesession.ErrAuthorization
	}
	if !a.until.After(now) || a.state.HasQuarantine() {
		return deny()
	}
	permit, decision := membership.AuthorizeUntil(a.state, request, now, a.until)
	if !permit.Valid() || decision.State != membership.Ready {
		return deny()
	}
	until := decision.ValidUntil
	for _, node := range []identity.NodeID{binding.SourceNodeID, binding.TargetNodeID} {
		member, view := membership.AuthorizeUntil(a.state, membership.Request{Subject: node, Action: membership.Membership}, now, a.until)
		if !member.Valid() || view.State != membership.Ready {
			return deny()
		}
		if view.ValidUntil.Before(until) {
			until = view.ValidUntil
		}
	}
	local, ok := a.state.KeySet(a.local)
	if !ok {
		return deny()
	}
	peer := binding.TargetNodeID
	if peer == a.local {
		peer = binding.SourceNodeID
	}
	remote, ok := a.state.KeySet(peer)
	if !ok {
		return deny()
	}
	cp, ok := a.state.Head(addressbook.BookCheckpoint, string(a.book), "")
	if !ok || cp.Sequence == 0 {
		return deny()
	}
	policy, err := currentGovernancePolicy(a.state)
	if err != nil {
		return deny()
	}
	raw, err := json.Marshal(struct {
		Request    membership.Request `json:"request"`
		Policy     addressbook.Digest `json:"policy"`
		Checkpoint addressbook.Digest `json:"checkpoint"`
	}{request, decision.PolicyDigest, decision.CheckpointDigest})
	if err != nil {
		return deny()
	}
	scope := sha256.Sum256(append([]byte("xtier/node-operation-scope/v1\x00"), raw...))
	snapshot := nodesession.AuthorizationSnapshot{Authority: policy.Admin.Identity.NodeID, Revision: cp.Sequence, ScopeDigest: hex.EncodeToString(scope[:]), CapabilityDigest: string(decision.CapabilityDigest), ValidUntil: until}
	verify := func(keys nodekeys.VerifiedKeySet) nodekeys.VerificationContext {
		return nodekeys.VerificationContext{TrustedRoot: keys.Root(), ExpectedBookID: string(a.book), ExpectedNodeID: keys.Public().NodeID, AcceptedEpoch: keys.Public().Epoch, AcceptedDigest: keys.Digest(), Now: now}
	}
	return nodesession.VerificationView{Local: verify(local), Peer: verify(remote), LocalAuthorization: snapshot, PeerAuthorization: snapshot}, nil
}
