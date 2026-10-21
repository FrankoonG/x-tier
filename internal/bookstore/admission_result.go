package bookstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

var ErrAdmissionResult = errors.New("bookstore: admission result does not match the pending join and initial checkpoint")

// VerifiedAdmissionResult is one checked direct successor of a closed initial
// checkpoint. It is neither an installed book nor a general state-update API.
// The protected local importer must recheck its pending request and local key
// material, and retain validUntil when it commits this result.
type VerifiedAdmissionResult struct {
	post                     VerifiedInitialCheckpoint
	keys                     nodekeys.VerifiedKeySet
	profile                  Profile
	proof                    []byte
	grant, proofDigest       addressbook.Digest
	joinDigest, inviteDigest addressbook.Digest
	validUntil               time.Time
}

func (v VerifiedAdmissionResult) BookID() addressbook.BookID         { return v.post.book }
func (v VerifiedAdmissionResult) GrantDigest() addressbook.Digest    { return v.grant }
func (v VerifiedAdmissionResult) ProofDigest() addressbook.Digest    { return v.proofDigest }
func (v VerifiedAdmissionResult) ValidUntil() time.Time              { return v.validUntil }
func (v VerifiedAdmissionResult) LocalKeys() nodekeys.VerifiedKeySet { return v.keys }
func (v VerifiedAdmissionResult) Profile() Profile                   { return v.profile }
func (VerifiedAdmissionResult) MarshalJSON() ([]byte, error)         { return nil, ErrAdmissionResult }
func (*VerifiedAdmissionResult) UnmarshalJSON([]byte) error          { return ErrAdmissionResult }

type admissionResultVerifier struct{ baseline VerifiedInitialCheckpoint }

// AdmissionVerifier retains only the already verified public starting view.
// It performs no store/network access and cannot install received state.
func (v VerifiedInitialCheckpoint) AdmissionVerifier() bootstrapauth.AdmissionVerifier {
	return admissionResultVerifier{baseline: v}
}

func (v admissionResultVerifier) Verify(ctx context.Context, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, recipe bootstrapauth.GrantRecipe, memberWire, proofWire []byte, now time.Time) error {
	_, err := VerifyAdmissionResult(ctx, v.baseline, join, invite, recipe, memberWire, proofWire, now)
	return err
}

type admissionCheckpoint struct {
	addressbook.Header
	Payload membership.Checkpoint `json:"canonical_payload"`
}

func closedAdmissionCheckpoint(v VerifiedInitialCheckpoint) (admissionCheckpoint, []byte, error) {
	if !validDigest(string(v.book)) || v.state.BookID() != v.book || v.state.HasQuarantine() {
		return admissionCheckpoint{}, nil, ErrAdmissionResult
	}
	head, ok := v.state.Head(addressbook.BookCheckpoint, string(v.book), "")
	if !ok || head != v.checkpoint {
		return admissionCheckpoint{}, nil, ErrAdmissionResult
	}
	wire, ok := v.state.Record(head)
	var cp admissionCheckpoint
	if !ok || json.Unmarshal(wire, &cp) != nil || cp.Payload.Sequence != head.Sequence || !slices.Equal(cp.Payload.Heads, v.state.ControlHeads()) {
		return admissionCheckpoint{}, nil, ErrInitialCheckpointIncomplete
	}
	return cp, wire, nil
}

func admissionRecipe(join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, approval enrollment.Approval) (bootstrapauth.GrantRecipe, error) {
	j, i := join.Body(), invite.Header()
	stream, err := addressbook.StreamID(i.BookID, addressbook.MembershipGrant, string(i.Sponsor), approval.MembershipGrantID)
	if err != nil {
		return bootstrapauth.GrantRecipe{}, err
	}
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: i.BookID, Kind: addressbook.MembershipGrant, LogicalOwner: string(i.Sponsor), SignerNodeID: string(i.Sponsor), SignerKeyID: approval.KeyID, KeyEpoch: approval.KeyEpoch, StreamID: stream, Sequence: 1, IssuedAt: i.IssuedAt, ValidUntil: approval.MembershipExpiresAt}
	p := membership.MembershipGrant{Version: membership.Version, BookID: i.BookID, ResourceID: approval.MembershipGrantID, ID: approval.MembershipGrantID, Parent: approval.MembershipParent, Issuer: i.Sponsor, Subject: j.Identity, Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{j.Identity.NodeID}, Groups: []string{j.Group}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, NotBefore: approval.MembershipNotBefore, ExpiresAt: approval.MembershipExpiresAt, PolicyEpoch: approval.MembershipPolicyEpoch}
	return bootstrapauth.GrantRecipe{Header: h, Payload: p}, nil
}

// VerifyAdmissionResult accepts only the original-administrator epoch-1 direct
// admission: the exact frozen membership grant and the Join-v2 applicant's
// initial keyset are the only new control leaves. Every previous control leaf,
// including revocation frontiers, must remain identical. NodeProfile is checked
// separately and is never promoted to a governance checkpoint leaf.
func VerifyAdmissionResult(ctx context.Context, baseline VerifiedInitialCheckpoint, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, recipe bootstrapauth.GrantRecipe, memberWire, proofWire []byte, now time.Time) (VerifiedAdmissionResult, error) {
	fail := func(err error) (VerifiedAdmissionResult, error) {
		return VerifiedAdmissionResult{}, errors.Join(ErrAdmissionResult, err)
	}
	if ctx == nil || !validTime(now) || join.Version() != enrollment.OperationalJoinVersion || !baseline.validUntil.After(now) || !validDigest(string(baseline.trustBindingDigest)) {
		return fail(ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := bootstrapauth.ValidateAdmissionArtifactsSize(join, memberWire, proofWire); err != nil {
		return fail(err)
	}
	preCP, _, err := closedAdmissionCheckpoint(baseline)
	if err != nil {
		return fail(err)
	}
	prePolicy, err := currentGovernancePolicy(baseline.state)
	if err != nil || prePolicy.Epoch != 1 || prePolicy.Admin.Generation != 1 {
		return fail(ErrInitialCheckpointUnsupported)
	}
	join, err = enrollment.VerifyJoin(join.Bytes(), baseline.book, join.Body().Identity.NodeID, now, enrollmentLimits())
	if err != nil {
		return fail(err)
	}
	records, ok := join.OperationalRecords()
	if !ok {
		return fail(ErrInvalid)
	}
	if _, exists := baseline.state.Head(addressbook.NodeKeySet, join.Body().Identity.NodeID.String(), ""); exists {
		return fail(ErrInvalid)
	}
	i := invite.Header()
	if len(i.Helpers) != 1 || i.Sponsor != prePolicy.Admin.Identity.NodeID {
		return fail(ErrInitialCheckpointUnsupported)
	}
	authority, err := baseline.EnrollmentAuthority(i.Helpers[0])
	if err != nil {
		return fail(err)
	}
	invite, err = enrollment.VerifyInvite(ctx, invite.Bytes(), join, i.Sponsor, authority, now, enrollmentLimits())
	if err != nil {
		return fail(err)
	}
	approval, err := authority.Authorize(ctx, invite.Header(), enrollment.VerifyPhase, now)
	if err != nil {
		return fail(err)
	}
	want, err := admissionRecipe(join, invite, approval)
	actualPayload, actualErr := canonicalPublic(recipe.Payload)
	wantPayload, wantErr := canonicalPublic(want.Payload)
	if err != nil || actualErr != nil || wantErr != nil || recipe.Header != want.Header || !bytes.Equal(actualPayload, wantPayload) {
		return fail(ErrInvalid)
	}
	if _, exists := baseline.state.Head(addressbook.MembershipGrant, recipe.Header.LogicalOwner, recipe.Payload.ID); exists {
		return fail(ErrInvalid)
	}
	post, err := VerifyInitialCheckpointProof(ctx, string(baseline.book), proofWire, now)
	if err != nil || post.trustBindingDigest != baseline.trustBindingDigest {
		return fail(err)
	}
	var document InitialCheckpointProof
	if json.Unmarshal(proofWire, &document) != nil {
		return fail(ErrInvalid)
	}
	bindingWire, err := proofWireDecode(document.GenesisBindingWireBase64URL)
	if err != nil {
		return fail(err)
	}
	trust, err := VerifyGovernanceTrust(string(baseline.book), document.Genesis, bindingWire, now)
	if err != nil || trust.Anchor().Admin != prePolicy.Admin || trust.InitialPolicy().Epoch != 1 {
		return fail(ErrInitialCheckpointUnsupported)
	}
	prePolicyHead, preHasPolicy := baseline.state.Head(addressbook.BookPolicy, string(baseline.book), "")
	postPolicyHead, postHasPolicy := post.state.Head(addressbook.BookPolicy, string(baseline.book), "")
	if !preHasPolicy || !postHasPolicy || prePolicyHead != postPolicyHead {
		return fail(ErrInitialCheckpointUnsupported)
	}
	postCP, cpWire, err := closedAdmissionCheckpoint(post)
	if err != nil || postCP.Sequence != preCP.Sequence+1 || postCP.PreviousDigest != baseline.checkpoint.Digest || postCP.Payload.Previous != baseline.checkpoint.Digest || postCP.Payload.PolicyEpoch != 1 || postCP.IssuedAt < preCP.IssuedAt {
		return fail(ErrInvalid)
	}
	var member struct {
		addressbook.Header
		Payload json.RawMessage `json:"canonical_payload"`
	}
	if json.Unmarshal(memberWire, &member) != nil || member.Header != want.Header || !bytes.Equal(member.Payload, wantPayload) {
		return fail(ErrInvalid)
	}
	// Apply against the trusted baseline as well as verifying the independent
	// complete proof. This preserves its accepted streams, roots and transitions.
	expected, _, err := membership.Apply(ctx, baseline.state, memberWire, now)
	if err != nil || expected.HasQuarantine() {
		return fail(err)
	}
	expected, _, err = membership.Apply(ctx, expected, records.KeySet, now)
	if err != nil || expected.HasQuarantine() {
		return fail(err)
	}
	if !slices.Equal(expected.ControlHeads(), post.ControlHeads()) || len(post.ControlHeads()) != len(baseline.ControlHeads())+2 {
		return fail(ErrInvalid)
	}
	for _, item := range []struct {
		kind            addressbook.Kind
		owner, resource string
		wire            []byte
	}{{addressbook.MembershipGrant, want.Header.LogicalOwner, want.Payload.ID, memberWire}, {addressbook.NodeKeySet, join.Body().Identity.NodeID.String(), "", records.KeySet}} {
		head, ok := post.state.Head(item.kind, item.owner, item.resource)
		wire, hasWire := post.state.Record(head)
		if !ok || !hasWire || !bytes.Equal(wire, item.wire) {
			return fail(ErrInvalid)
		}
	}
	expected, _, err = membership.Apply(ctx, expected, cpWire, now)
	if err != nil || expected.HasQuarantine() {
		return fail(err)
	}
	if head, ok := expected.Head(addressbook.BookCheckpoint, string(baseline.book), ""); !ok || head != post.checkpoint {
		return fail(ErrInvalid)
	}
	keys, ok := post.KeySet(join.Body().Identity.NodeID)
	if !ok || keys.Root() != join.Body().Identity || keys.Public().Epoch != 1 || keys.ValidAt(now) != nil {
		return fail(ErrInvalid)
	}
	set := keys.Public()
	if set.NotAfter-set.NotBefore > uint64(document.Genesis.Genesis.Policy.KeyLifetimeSeconds) {
		return fail(ErrInvalid)
	}
	profile, err := verifyAdmissionProfile(ctx, records.Profile, keys, trust.Parameters().Records, now)
	if err != nil {
		return fail(err)
	}
	decision := post.Evaluate(membership.Request{Subject: join.Body().Identity.NodeID, Action: membership.Membership}, now)
	if decision.State != membership.Ready || decision.Reason != membership.Allowed {
		return fail(ErrInvalid)
	}
	until := baseline.validUntil
	for _, end := range []time.Time{post.validUntil, decision.ValidUntil, approval.Sponsor.Decision().ValidUntil, approval.Helpers[0].Decision().ValidUntil} {
		if end.Before(until) {
			until = end
		}
	}
	if !until.After(now) || ctx.Err() != nil {
		return fail(ctx.Err())
	}
	grant, _ := post.state.Head(addressbook.MembershipGrant, want.Header.LogicalOwner, want.Payload.ID)
	sum := sha256.Sum256(proofWire)
	return VerifiedAdmissionResult{post: post, keys: keys, profile: profile, proof: bytes.Clone(proofWire), grant: grant.Digest, proofDigest: addressbook.Digest(hex.EncodeToString(sum[:])), joinDigest: join.Digest(), inviteDigest: invite.Digest(), validUntil: until}, nil
}

func verifyAdmissionProfile(ctx context.Context, wire []byte, keys nodekeys.VerifiedKeySet, limits addressbook.Limits, now time.Time) (Profile, error) {
	key, ok := keys.Key(nodekeys.PurposeRecordSigning)
	public, err := keys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
	if !ok || err != nil {
		return Profile{}, ErrAdmissionResult
	}
	scope := addressbook.SigningScope{BookID: addressbook.BookID(keys.Public().BookID), Kind: addressbook.NodeProfile, LogicalOwner: keys.Public().NodeID.String(), SignerNodeID: keys.Public().NodeID.String(), SignerKeyID: key.KeyID, KeyEpoch: 1, Purpose: addressbook.Purpose}
	var profile Profile
	_, err = addressbook.VerifyRecord(ctx, scope.BookID, wire, addressbook.AuthorizerFunc(func(_ context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		if request.Scope != scope || request.Tombstone || request.Header.Sequence != 1 || request.Header.PreviousDigest != "" {
			return addressbook.AuthorizedKey{}, ErrAdmissionResult
		}
		return addressbook.AuthorizedKey{Scope: scope, PublicKey: ed25519.PublicKey(public), NotBefore: key.NotBefore, ExpiresAt: key.ExpiresAt, MaxSequenceAdvance: 1}, nil
	}), addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, raw json.RawMessage, tombstone bool) error {
		if tombstone || strictDecode(raw, &profile) != nil || !validName(profile.DisplayName) {
			return ErrAdmissionResult
		}
		want, err := canonicalPublic(profile)
		if err != nil || !bytes.Equal(want, raw) {
			return ErrAdmissionResult
		}
		return nil
	}), now, limits)
	return profile, err
}
