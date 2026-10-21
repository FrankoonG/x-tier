package bootstrapauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
)

const MaxMembershipArtifactBytes = 16 << 10
const MaxAdmissionProofBytes = 64 << 10

const legacyResultLimit = 64 << 10
const admissionResultLimit = 128 << 10

// ValidateAdmissionArtifactsSize checks the version-specific artifact presence
// and byte budget before a protected consume transaction claims its receipt.
// It establishes no signature, policy, checkpoint or membership authenticity.
// The existing bounded nonce/digest fields need less than 4096 further bytes,
// so an accepted pair always fits its Result frame after base64url encoding.
func ValidateAdmissionArtifactsSize(join enrollment.VerifiedJoin, membershipWire, proofWire []byte) error {
	if len(join.Bytes()) == 0 || len(membershipWire) == 0 || len(membershipWire) > MaxMembershipArtifactBytes {
		return ErrProtocol
	}
	limit := legacyResultLimit
	switch join.Version() {
	case enrollment.Version:
		if len(proofWire) != 0 {
			return ErrProtocol
		}
	case enrollment.OperationalJoinVersion:
		if len(proofWire) == 0 || len(proofWire) > MaxAdmissionProofBytes {
			return ErrProtocol
		}
		limit = admissionResultLimit
	default:
		return ErrProtocol
	}
	if base64.RawURLEncoding.EncodedLen(len(membershipWire))+base64.RawURLEncoding.EncodedLen(len(proofWire))+4096 > limit {
		return ErrProtocol
	}
	return nil
}

func admissionVerifierRequired(join enrollment.VerifiedJoin, verifier AdmissionVerifier) error {
	switch join.Version() {
	case enrollment.Version:
		return nil
	case enrollment.OperationalJoinVersion:
		if verifier != nil {
			return nil
		}
	}
	return ErrConfig
}

func admissionDigest(proof []byte) addressbook.Digest {
	if len(proof) == 0 {
		return ""
	}
	return addressbook.Digest(hexHash(sha256.Sum256(proof)))
}

func verifyAdmission(ctx context.Context, verifier AdmissionVerifier, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, recipe GrantRecipe, membershipWire, proofWire []byte, now time.Time, budget time.Duration) error {
	if err := ValidateAdmissionArtifactsSize(join, membershipWire, proofWire); err != nil {
		return err
	}
	if err := admissionVerifierRequired(join, verifier); err != nil {
		return err
	}
	if join.Version() == enrollment.Version {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if check.Err() != nil {
		return ErrAuthority
	}
	err := verifier.Verify(check, join, invite, clone(recipe), append([]byte(nil), membershipWire...), append([]byte(nil), proofWire...), now)
	if err != nil || check.Err() != nil {
		return ErrAuthority
	}
	return nil
}
