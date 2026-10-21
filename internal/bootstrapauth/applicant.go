package bootstrapauth

import (
	"context"

	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// ApplicantAuthenticator holds opaque purpose-specific handles. It has no
// exported arbitrary-message Sign or raw-ciphertext Decrypt method. Only
// RunClient can invoke it after checking the full authenticated TLS context.
type ApplicantAuthenticator struct {
	root    *identity.Identity
	private *enrollment.PrivateKey
}

func NewApplicantAuthenticator(root *identity.Identity, private *enrollment.PrivateKey) (*ApplicantAuthenticator, error) {
	if root == nil || private == nil || root.Public().Validate() != nil {
		return nil, ErrConfig
	}
	return &ApplicantAuthenticator{root: root, private: private}, nil
}
func (ApplicantAuthenticator) String() string { return "[REDACTED bootstrap applicant authenticator]" }
func (ApplicantAuthenticator) GoString() string {
	return "[REDACTED bootstrap applicant authenticator]"
}
func (ApplicantAuthenticator) MarshalJSON() ([]byte, error) { return nil, ErrConfig }
func (a *ApplicantAuthenticator) prove(ctx context.Context, join enrollment.VerifiedJoin, c challengeContext, sealed enrollment.LiveChallenge, t2 [32]byte) (applicantProof, error) {
	if ctx == nil || a == nil || a.root == nil || a.private == nil {
		return applicantProof{}, ErrConfig
	}
	if ctx.Err() != nil {
		return applicantProof{}, ctx.Err()
	}
	if a.root.Public() != join.Body().Identity {
		return applicantProof{}, ErrAuthority
	}
	raw, err := canon(c)
	if err != nil {
		return applicantProof{}, err
	}
	secret, err := enrollment.OpenLiveChallenge(join, a.private, raw, sealed)
	if err != nil {
		return applicantProof{}, ErrAuthority
	}
	defer secret.Destroy()
	r, err := secret.CopyForBootstrap()
	if err != nil {
		return applicantProof{}, ErrAuthority
	}
	defer clear(r)
	if len(r) != 32 {
		return applicantProof{}, ErrProtocol
	}
	h := digest("xtier/bootstrap/recipient-challenge/v1", r)
	input, _ := canon(signInput{1, "applicant", c.Instance, hexHash(t2), hexHash(h)})
	if ctx.Err() != nil {
		return applicantProof{}, ctx.Err()
	}
	signature, err := a.root.Sign(proofPurpose, input)
	if err != nil {
		return applicantProof{}, ErrAuthority
	}
	return applicantProof{Instance: c.Instance, Response: b64(r), Signature: b64(signature)}, nil
}
