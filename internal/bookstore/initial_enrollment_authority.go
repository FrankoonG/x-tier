package bookstore

import (
	"context"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/membership"
)

// EnrollmentAuthority is a first-contact adapter for the explicitly supported
// direct original-admin helper. It reevaluates the exact applicant/group and
// helper inbound on every call; verifying the public proof alone grants none
// of these operations. The temporary binding lease remains part of the permit.
func (v VerifiedInitialCheckpoint) EnrollmentAuthority(helper enrollment.Helper) (enrollment.Authority, error) {
	policy, err := currentGovernancePolicy(v.state)
	if err != nil || policy.Epoch != 1 || helper.NodeID != policy.Admin.Identity.NodeID || helper.InboundID == "" {
		return nil, ErrInitialCheckpointUnsupported
	}
	return initialEnrollmentAuthority{proof: v, helper: helper}, nil
}

type initialEnrollmentAuthority struct {
	proof  VerifiedInitialCheckpoint
	helper enrollment.Helper
}

func (a initialEnrollmentAuthority) Authorize(ctx context.Context, header enrollment.InviteHeader, _ enrollment.Phase, now time.Time) (enrollment.Approval, error) {
	deny := func() (enrollment.Approval, error) {
		return enrollment.Approval{}, &enrollment.Error{Reason: enrollment.Unauthorized}
	}
	if ctx == nil || ctx.Err() != nil || !validTime(now) || header.BookID != a.proof.BookID() || header.Sponsor != a.helper.NodeID || len(header.Helpers) != 1 || header.Helpers[0] != a.helper || len(header.Services) != 1 || header.Services[0] != enrollment.BootstrapService || !validRequestID(header.InviteID) {
		return deny()
	}
	policy, err := currentGovernancePolicy(a.proof.state)
	if err != nil || policy.Epoch != 1 || policy.Admin.Identity.NodeID != header.Sponsor || header.SignerKeyID != policy.Admin.KeyID || header.SignerEpoch != policy.Admin.Generation {
		return deny()
	}
	sponsor, decision := a.proof.Authorize(membership.Request{Subject: header.Sponsor, Action: membership.Admit, Target: header.IntendedNode, Group: header.Group}, now)
	if !sponsor.Valid() || decision.State != membership.Ready {
		return deny()
	}
	helper, helperDecision := a.proof.Authorize(membership.Request{Subject: a.helper.NodeID, Action: membership.BootstrapAction, Target: header.Sponsor, Resource: a.helper.InboundID}, now)
	if !helper.Valid() || helperDecision.State != membership.Ready || header.ExpiresAt <= uint64(now.Unix()) || header.IssuedAt > uint64(now.Unix()) || header.ExpiresAt > uint64(decision.ValidUntil.Unix()) || header.ExpiresAt > uint64(helperDecision.ValidUntil.Unix()) {
		return deny()
	}
	public, err := proofRootPublic(policy.Admin.Identity)
	if err != nil {
		return deny()
	}
	binding, err := enrollment.BindingDigest(header)
	if err != nil {
		return deny()
	}
	return enrollment.Approval{TrustBindingDigest: a.proof.trustBindingDigest, Binding: binding, Sponsor: sponsor, Helpers: []membership.Authorization{helper}, PublicKey: public, KeyID: policy.Admin.KeyID, KeyEpoch: policy.Admin.Generation,
		MembershipGrantID: "enroll-" + header.InviteID, MembershipPolicyEpoch: 1, MembershipNotBefore: header.IssuedAt, MembershipExpiresAt: header.ExpiresAt}, nil
}
