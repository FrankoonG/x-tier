package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

var ErrJoinCompleted = errors.New("bookstore: completed enrollment cannot be canceled or replaced")

// All result artifacts are public. These fields remain protected by the book
// inventory fence; no peer-provided timestamp/digest is an acceptance anchor.
type joinCompletion struct {
	Invite      []byte             `json:"invite"`
	Membership  []byte             `json:"membership"`
	Proof       []byte             `json:"proof"`
	AcceptedAt  uint64             `json:"accepted_at"`
	ValidUntil  uint64             `json:"valid_until"`
	GrantDigest addressbook.Digest `json:"grant_digest"`
	ProofDigest addressbook.Digest `json:"proof_digest"`
}
type admissionBinding struct {
	RequestID string         `json:"request_id"`
	Join      []byte         `json:"join"`
	Baseline  []byte         `json:"baseline"`
	Result    joinCompletion `json:"result"`
}

type JoinAcceptanceResult struct {
	Action           string             `json:"action"`
	BookID           string             `json:"book_id"`
	RequestID        string             `json:"request_id"`
	BeforeRevision   int64              `json:"before_revision"`
	AfterRevision    int64              `json:"after_revision"`
	RevisionScope    string             `json:"revision_scope"`
	Changed          bool               `json:"changed"`
	State            string             `json:"state"`
	MembershipDigest addressbook.Digest `json:"membership_digest"`
	ProofDigest      addressbook.Digest `json:"proof_digest"`
	ValidUntil       uint64             `json:"valid_until"`
}

// bookAuthorizationUntil retains the extra acceptance lease across restoration
// of public membership facts. Historical validation never renews this bound.
func bookAuthorizationUntil(book bookEntry, upper time.Time) time.Time {
	if book.Admission != nil {
		accepted := time.Unix(int64(book.Admission.Result.ValidUntil), 0)
		if book.AdmissionRenewal != nil {
			accepted = time.Unix(int64(book.AdmissionRenewal.ValidUntil), 0)
		}
		if accepted.Before(upper) {
			return accepted
		}
	}
	return upper
}
func sameCompletion(a, b joinCompletion) bool {
	return a.AcceptedAt == b.AcceptedAt && a.ValidUntil == b.ValidUntil && a.GrantDigest == b.GrantDigest && a.ProofDigest == b.ProofDigest && bytes.Equal(a.Invite, b.Invite) && bytes.Equal(a.Membership, b.Membership) && bytes.Equal(a.Proof, b.Proof)
}
func resultMatches(c joinCompletion, invite, member, proof []byte) bool {
	return bytes.Equal(c.Invite, invite) && bytes.Equal(c.Membership, member) && bytes.Equal(c.Proof, proof)
}
func completionBounds(c joinCompletion) bool {
	return len(c.Invite) > 0 && len(c.Invite) <= MaxDirectBootstrapInviteBytes && len(c.Membership) > 0 && len(c.Membership) <= bootstrapauth.MaxMembershipArtifactBytes && len(c.Proof) > 0 && len(c.Proof) <= bootstrapauth.MaxAdmissionProofBytes && c.AcceptedAt > 0 && c.ValidUntil > c.AcceptedAt && c.ValidUntil < 253402300799 && validDigest(string(c.GrantDigest)) && validDigest(string(c.ProofDigest))
}

func verifyJoinAcceptance(ctx context.Context, book string, join enrollment.VerifiedJoin, baselineWire, inviteWire, memberWire, proofWire []byte, now time.Time) (VerifiedAdmissionResult, error) {
	if join.Version() != enrollment.OperationalJoinVersion {
		return VerifiedAdmissionResult{}, ErrAdmissionResult
	}
	baseline, err := VerifyInitialCheckpointProof(ctx, book, baselineWire, now)
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	// The untrusted header selects only a helper to verify against the exact
	// protected baseline. VerifyInvite authenticates every field before use.
	var preview struct {
		Header enrollment.InviteHeader `json:"header"`
	}
	if len(inviteWire) > MaxDirectBootstrapInviteBytes || json.Unmarshal(inviteWire, &preview) != nil || len(preview.Header.Helpers) != 1 {
		return VerifiedAdmissionResult{}, ErrAdmissionResult
	}
	authority, err := baseline.EnrollmentAuthority(preview.Header.Helpers[0])
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	invite, err := enrollment.VerifyInvite(ctx, inviteWire, join, preview.Header.Helpers[0].NodeID, authority, now, enrollmentLimits())
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	approval, err := authority.Authorize(ctx, invite.Header(), enrollment.VerifyPhase, now)
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	recipe, err := admissionRecipe(join, invite, approval)
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	return VerifyAdmissionResult(ctx, baseline, join, invite, recipe, memberWire, proofWire, now)
}

func (manager *Manager) validateJoinCompletion(entry joinEntry, join enrollment.VerifiedJoin) error {
	c := entry.Completed
	if c == nil || entry.Operational == nil || !completionBounds(*c) {
		return ErrIntegrity
	}
	v, err := verifyJoinAcceptance(context.Background(), entry.BookID, join, entry.Operational.Proof, c.Invite, c.Membership, c.Proof, time.Unix(int64(c.AcceptedAt), 0))
	if err != nil || v.GrantDigest() != c.GrantDigest || v.ProofDigest() != c.ProofDigest || uint64(v.ValidUntil().Unix()) != c.ValidUntil {
		return ErrIntegrity
	}
	return nil
}

func (manager *Manager) validateBookOrigin(book bookEntry) error {
	if book.Genesis.Genesis.AdminRoot == manager.root.Public() {
		if book.Admission != nil {
			return ErrIntegrity
		}
		return manager.validateGenesis(book.Genesis)
	}
	b := book.Admission
	if b == nil || !validRequestID(b.RequestID) || !completionBounds(b.Result) || len(b.Join) > enrollmentLimits().MaxJoinBytes || len(b.Baseline) > MaxInitialCheckpointProofBytes || book.Governance == nil || len(book.Invites) != 0 {
		return ErrIntegrity
	}
	if verifyPublicGenesis(book.Genesis.Genesis.BookID, book.Genesis) != nil {
		return ErrIntegrity
	}
	at := time.Unix(int64(b.Result.AcceptedAt), 0)
	join, err := enrollment.VerifyJoin(b.Join, addressbook.BookID(book.Genesis.Genesis.BookID), manager.root.NodeID(), at, enrollmentLimits())
	if err != nil || join.Body().RequestID != b.RequestID || join.Body().Identity != manager.root.Public() {
		return ErrIntegrity
	}
	v, err := verifyJoinAcceptance(context.Background(), book.Genesis.Genesis.BookID, join, b.Baseline, b.Result.Invite, b.Result.Membership, b.Result.Proof, at)
	if err != nil || v.GrantDigest() != b.Result.GrantDigest || v.ProofDigest() != b.Result.ProofDigest || uint64(v.ValidUntil().Unix()) != b.Result.ValidUntil {
		return ErrIntegrity
	}
	var doc InitialCheckpointProof
	if json.Unmarshal(b.Result.Proof, &doc) != nil || doc.Genesis != book.Genesis {
		return ErrIntegrity
	}
	binding, err := proofWireDecode(doc.GenesisBindingWireBase64URL)
	if err != nil || !bytes.Equal(binding, book.Governance.TrustBinding) {
		return ErrIntegrity
	}
	trust, err := VerifyGovernanceTrust(doc.BookID, doc.Genesis, binding, at)
	if err != nil || book.Governance.Anchor != trust.Anchor() {
		return ErrIntegrity
	}
	for _, pair := range [][2]any{{book.Governance.Parameters, trust.Parameters()}, {book.Governance.Options, trust.Options()}} {
		a, _ := json.Marshal(pair[0])
		other, _ := json.Marshal(pair[1])
		if !bytes.Equal(a, other) {
			return ErrIntegrity
		}
	}
	state, err := restoreGovernance(book)
	if err != nil {
		return ErrIntegrity
	}
	// The exact admitted checkpoint must remain in the protected history. A
	// later local key rotation can add a new head, but cannot roll this anchor back.
	// Once a newer checkpoint is accepted the admitted one is no longer a
	// current fact, so look in the retained accepted history and require the
	// current head to descend from it through accepted predecessor digests.
	expected, has := v.post.state.Record(v.post.checkpoint)
	if !has || !state.HasAcceptedRecord(expected) || !state.CoversCheckpoint(v.post.checkpoint.Digest, v.post.checkpoint.Sequence) {
		return ErrIntegrity
	}
	head, ok := state.Head(addressbook.BookCheckpoint, string(v.BookID()), "")
	if !ok || head.Sequence < v.post.checkpoint.Sequence {
		return ErrIntegrity
	}
	return nil
}

// AcceptJoinResult installs only a verified reply for this locally prepared
// Join v2. It atomically transfers own operational material to the foreign book
// and clears pending secrets. Exact repeats reconcile the original installation;
// they never refresh its lease or recreate private enrollment material.
func (manager *Manager) AcceptJoinResult(ctx context.Context, requestID string, inviteWire, membershipWire, proofWire []byte, now time.Time) (JoinAcceptanceResult, error) {
	return manager.acceptJoinResult(ctx, nil, requestID, inviteWire, membershipWire, proofWire, now)
}

// AcceptJoinResultAtRevision gives an explicit operator command the same books
// CAS contract as other inventory writes. Automatic owned-runtime acceptance
// uses AcceptJoinResult's exact pending-request transaction instead.
func (manager *Manager) AcceptJoinResultAtRevision(ctx context.Context, expected int64, requestID string, inviteWire, membershipWire, proofWire []byte, now time.Time) (JoinAcceptanceResult, error) {
	return manager.acceptJoinResult(ctx, &expected, requestID, inviteWire, membershipWire, proofWire, now)
}

func (manager *Manager) acceptJoinResult(ctx context.Context, expected *int64, requestID string, inviteWire, membershipWire, proofWire []byte, now time.Time) (JoinAcceptanceResult, error) {
	if ctx == nil || !validRequestID(requestID) || !validTime(now) || len(inviteWire) == 0 || len(inviteWire) > MaxDirectBootstrapInviteBytes || len(membershipWire) == 0 || len(membershipWire) > bootstrapauth.MaxMembershipArtifactBytes || len(proofWire) == 0 || len(proofWire) > bootstrapauth.MaxAdmissionProofBytes {
		return JoinAcceptanceResult{}, ErrInvalid
	}
	inviteWire, membershipWire, proofWire = bytes.Clone(inviteWire), bytes.Clone(membershipWire), bytes.Clone(proofWire)
	started := time.Now()
	clock := func() time.Time { return now.Add(time.Since(started)) }
	var result JoinAcceptanceResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		if expected != nil {
			if err := checkRevision(current, *expected); err != nil {
				return err
			}
		}
		pending, ok := current.JoinRequests[requestID]
		if !ok || pending.Canceled || pending.Operational == nil {
			return ErrInvalid
		}
		result = JoinAcceptanceResult{Action: "accept-join-result", BookID: pending.BookID, RequestID: requestID, BeforeRevision: current.Revision, AfterRevision: current.Revision, RevisionScope: RevisionScope, State: "completed"}
		if pending.Completed != nil {
			if !resultMatches(*pending.Completed, inviteWire, membershipWire, proofWire) {
				return ErrJoinCompleted
			}
			result.MembershipDigest = pending.Completed.GrantDigest
			result.ProofDigest = pending.Completed.ProofDigest
			result.ValidUntil = pending.Completed.ValidUntil
			return nil
		}
		if _, exists := current.Books[pending.BookID]; exists {
			return ErrInvalid
		}
		if len(current.Books) >= MaxBooks {
			return ErrLimit
		}
		at := clock()
		join, err := enrollment.VerifyJoin(pending.Wire, addressbook.BookID(pending.BookID), manager.root.NodeID(), at, enrollmentLimits())
		if err != nil {
			return err
		}
		verified, err := verifyJoinAcceptance(ctx, pending.BookID, join, pending.Operational.Proof, inviteWire, membershipWire, proofWire, at)
		if err != nil {
			return err
		}
		p := pending.Operational
		keys := verified.LocalKeys()
		if !bytes.Equal(p.KeySet, keys.Bytes()) || p.KeySetDigest != keys.Digest() || p.Profile != verified.Profile() {
			return ErrIntegrity
		}
		if _, err := nodekeys.ImportFromSecretStore(p.Material, keys); err != nil {
			return ErrIntegrity
		}
		var doc InitialCheckpointProof
		if json.Unmarshal(proofWire, &doc) != nil {
			return ErrIntegrity
		}
		binding, err := proofWireDecode(doc.GenesisBindingWireBase64URL)
		if err != nil {
			return err
		}
		trust, err := VerifyGovernanceTrust(pending.BookID, doc.Genesis, binding, at)
		if err != nil {
			return err
		}
		g := &governanceEntry{Anchor: trust.Anchor(), Parameters: trust.Parameters(), Options: trust.Options(), TrustBinding: binding}
		g.Snapshot, g.Fence, err = membership.EncodeLocalSnapshot(verified.post.state)
		if err != nil {
			return err
		}
		completed := joinCompletion{Invite: inviteWire, Membership: membershipWire, Proof: proofWire, AcceptedAt: uint64(at.Unix()), ValidUntil: uint64(verified.ValidUntil().Unix()), GrantDigest: verified.GrantDigest(), ProofDigest: verified.ProofDigest()}
		book := bookEntry{Genesis: doc.Genesis, KeySet: bytes.Clone(p.KeySet), KeyEpoch: 1, KeySetDigest: p.KeySetDigest, Material: bytes.Clone(p.Material), Snapshot: addressbook.Snapshot{Data: bytes.Clone(p.Snapshot.Data), Fence: p.Snapshot.Fence}, Profile: p.Profile, Governance: g, Admission: &admissionBinding{RequestID: requestID, Join: bytes.Clone(pending.Wire), Baseline: bytes.Clone(p.Proof), Result: completed}}
		defer clear(book.Material)
		publicPending := *p
		publicPending.Material = nil
		pending.Operational = &publicPending
		pending.Material = nil
		pending.Completed = &completed
		next := advancedInventory(current)
		next.Books[pending.BookID] = book
		next.JoinRequests[requestID] = pending
		if err := manager.validateInventory(next); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !verified.ValidUntil().After(clock()) {
			return ErrAdmissionResult
		}
		if err := manager.commitLocked(current, next); err != nil {
			return err
		}
		result.AfterRevision = next.Revision
		result.Changed = true
		result.MembershipDigest = completed.GrantDigest
		result.ProofDigest = completed.ProofDigest
		result.ValidUntil = completed.ValidUntil
		return nil
	})
	if err != nil {
		return JoinAcceptanceResult{}, err
	}
	return result, nil
}
