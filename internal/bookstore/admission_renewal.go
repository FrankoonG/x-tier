package bookstore

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

type admissionRenewal struct {
	AcceptedAt uint64                        `json:"accepted_at"`
	ValidUntil uint64                        `json:"valid_until"`
	Grant      membership.Head               `json:"grant"`
	Checkpoint membership.Head               `json:"checkpoint"`
	Snapshot   []byte                        `json:"snapshot"`
	Fence      membership.LocalSnapshotFence `json:"fence"`
}

type AdmissionRenewalResult struct {
	BookID           string             `json:"book_id"`
	BeforeRevision   int64              `json:"before_revision"`
	AfterRevision    int64              `json:"after_revision"`
	RevisionScope    string             `json:"revision_scope"`
	Changed          bool               `json:"changed"`
	DryRun           bool               `json:"dry_run"`
	ValidUntil       uint64             `json:"valid_until"`
	GrantDigest      addressbook.Digest `json:"grant_digest"`
	CheckpointDigest addressbook.Digest `json:"checkpoint_digest"`
}

func originalAdmissionGrant(entry bookEntry) (addressbook.Header, membership.MembershipGrant, error) {
	if entry.Admission == nil {
		return addressbook.Header{}, membership.MembershipGrant{}, ErrInvalid
	}
	var envelope struct {
		addressbook.Header
		Payload membership.MembershipGrant `json:"canonical_payload"`
	}
	if json.Unmarshal(entry.Admission.Result.Membership, &envelope) != nil || envelope.Kind != addressbook.MembershipGrant {
		return addressbook.Header{}, membership.MembershipGrant{}, ErrIntegrity
	}
	return envelope.Header, envelope.Payload, nil
}

func validateAdmissionRenewal(entry bookEntry) error {
	renewal := entry.AdmissionRenewal
	if renewal == nil {
		return nil
	}
	if entry.Admission == nil || entry.Governance == nil || renewal.AcceptedAt == 0 || renewal.ValidUntil <= renewal.AcceptedAt || renewal.ValidUntil >= 253402300799 || len(renewal.Snapshot) > MaxSnapshotBytes {
		return ErrIntegrity
	}
	original, member, err := originalAdmissionGrant(entry)
	if err != nil {
		return err
	}
	if renewal.Grant.Kind != addressbook.MembershipGrant || renewal.Grant.StreamID != original.StreamID || renewal.Grant.Sequence <= original.Sequence || renewal.Checkpoint.Kind != addressbook.BookCheckpoint {
		return ErrIntegrity
	}
	state, err := membership.RestoreLocalSnapshot(renewal.Snapshot, renewal.Fence, entry.Governance.Anchor, entry.Governance.Parameters)
	if err != nil {
		return ErrIntegrity
	}
	at := time.Unix(int64(renewal.AcceptedAt), 0)
	trust, err := VerifyGovernanceTrust(entry.Genesis.Genesis.BookID, entry.Genesis, entry.Governance.TrustBinding, at)
	if err != nil {
		return ErrIntegrity
	}
	grant, ok := state.Head(addressbook.MembershipGrant, member.Issuer.String(), member.ID)
	if !ok || grant != renewal.Grant {
		return ErrIntegrity
	}
	cp, ok := state.Head(addressbook.BookCheckpoint, entry.Genesis.Genesis.BookID, "")
	if !ok || cp != renewal.Checkpoint {
		return ErrIntegrity
	}
	permit, decision := membership.AuthorizeUntil(state, membership.Request{Subject: member.Subject.NodeID, Action: membership.Membership}, at, trust.ValidUntil())
	if !permit.Valid() || decision.State != membership.Ready || !slices.Contains(decision.Grants, membership.GrantRef{Issuer: member.Issuer, ID: member.ID}) || uint64(decision.ValidUntil.Unix()) < renewal.ValidUntil {
		return ErrIntegrity
	}
	return nil
}

// RenewAdmission requires a genuinely newer signed renewal of the same grant
// and a fresh complete accepted checkpoint. The immutable first-join receipt
// remains unchanged; this separately fenced lease never erases revocation.
func (m *Manager) RenewAdmission(ctx context.Context, expected int64, bookID string, now time.Time, dryRun bool) (AdmissionRenewalResult, error) {
	if !validDigest(bookID) || !validTime(now) {
		return AdmissionRenewalResult{}, ErrInvalid
	}
	var result AdmissionRenewalResult
	err := m.locked(ctx, func() error {
		current, err := m.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		entry, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		original, member, err := originalAdmissionGrant(entry)
		if err != nil {
			return err
		}
		if member.Subject != m.root.Public() {
			return ErrIntegrity
		}
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		trust, err := VerifyGovernanceTrust(bookID, entry.Genesis, entry.Governance.TrustBinding, now)
		if err != nil {
			return err
		}
		permit, decision := membership.AuthorizeUntil(state, membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, now, trust.ValidUntil())
		if !permit.Valid() || decision.State != membership.Ready || state.CheckpointReady(now) != nil || !slices.Contains(decision.Grants, membership.GrantRef{Issuer: member.Issuer, ID: member.ID}) {
			return ErrCarrierCredential
		}
		head, ok := state.Head(addressbook.MembershipGrant, member.Issuer.String(), member.ID)
		if !ok {
			return ErrIntegrity
		}
		cp, ok := state.Head(addressbook.BookCheckpoint, bookID, "")
		if !ok {
			return ErrIntegrity
		}
		previousSequence := original.Sequence
		previousUntil := entry.Admission.Result.ValidUntil
		if prior := entry.AdmissionRenewal; prior != nil {
			previousSequence = prior.Grant.Sequence
			previousUntil = prior.ValidUntil
		}
		result = AdmissionRenewalResult{BookID: bookID, BeforeRevision: current.Revision, AfterRevision: current.Revision, RevisionScope: RevisionScope, DryRun: dryRun, ValidUntil: previousUntil, GrantDigest: head.Digest, CheckpointDigest: cp.Digest}
		if head.Sequence == previousSequence {
			return nil
		}
		if head.Sequence < previousSequence || uint64(decision.ValidUntil.Unix()) <= previousUntil {
			return ErrInvalid
		}
		snapshot, fence, err := membership.EncodeLocalSnapshot(state)
		if err != nil {
			return err
		}
		entry.AdmissionRenewal = &admissionRenewal{AcceptedAt: uint64(now.Unix()), ValidUntil: uint64(decision.ValidUntil.Unix()), Grant: head, Checkpoint: cp, Snapshot: snapshot, Fence: fence}
		if err := validateAdmissionRenewal(entry); err != nil {
			return err
		}
		result.Changed = true
		result.AfterRevision++
		result.ValidUntil = entry.AdmissionRenewal.ValidUntil
		if dryRun {
			return nil
		}
		next := advancedInventory(current)
		next.Books[bookID] = entry
		if err := ctx.Err(); err != nil {
			return err
		}
		return m.commitLocked(current, next)
	})
	if err != nil {
		return AdmissionRenewalResult{}, err
	}
	return result, nil
}

// RenewMembership publishes an administrator-owned signed successor of one
// existing membership stream and its covering checkpoint in the same books
// transaction. It preserves subject, issuer, parent and scope exactly.
func (m *Manager) RenewMembership(ctx context.Context, expected int64, bookID string, subject identity.NodeID, grantID string, lifetimeSeconds int64, now time.Time, dryRun bool) (GovernanceResult, error) {
	return m.changeGovernance(ctx, expected, bookID, "renew-membership", now, dryRun, func(entry *bookEntry) (membership.State, *membership.Change, error) {
		state, err := restoreGovernance(*entry)
		if err != nil {
			return state, nil, err
		}
		policy, err := currentGovernancePolicy(state)
		if err != nil {
			return state, nil, err
		}
		head, ok := state.Head(addressbook.MembershipGrant, m.root.NodeID().String(), grantID)
		if !ok {
			return state, nil, ErrInvalid
		}
		wire, ok := state.Record(head)
		if !ok {
			return state, nil, ErrIntegrity
		}
		var envelope struct {
			Payload membership.MembershipGrant `json:"canonical_payload"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			return state, nil, ErrIntegrity
		}
		grant := envelope.Payload
		if grant.Subject.NodeID != subject || grant.Issuer != m.root.NodeID() || grant.Parent != (membership.GrantRef{}) {
			return state, nil, ErrInvalid
		}
		grant.PolicyEpoch = policy.Epoch
		grant.NotBefore, grant.ExpiresAt = 0, 0
		_, err = grantPublicationWindow(&grant.NotBefore, &grant.ExpiresAt, now, lifetimeSeconds)
		if err != nil {
			return state, nil, err
		}
		signed, err := m.signGovernance(state, entry.Governance.Anchor, entry.Governance.Parameters, addressbook.MembershipGrant, m.root.NodeID().String(), grantID, &grant, now, lifetimeSeconds, policy.Admin)
		if err != nil {
			return state, nil, err
		}
		state, change, err := membership.Apply(ctx, state, signed.Bytes(), now)
		if err != nil {
			return state, nil, err
		}
		cp, err := membership.CheckpointCandidate(state)
		if err != nil {
			return state, nil, err
		}
		checkpoint, err := m.signGovernance(state, entry.Governance.Anchor, entry.Governance.Parameters, addressbook.BookCheckpoint, bookID, "", cp, now, entry.Governance.Options.CheckpointLifetimeSeconds, policy.Admin)
		if err != nil {
			return state, nil, err
		}
		state, _, err = membership.Apply(ctx, state, checkpoint.Bytes(), now)
		return state, &change, err
	})
}
