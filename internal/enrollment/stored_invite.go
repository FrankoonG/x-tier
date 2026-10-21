package enrollment

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// VerifyStoredInvite checks historical artifact integrity only. Every expected
// value, including the exact accepted digest and issuance time, must come from
// the caller's independently protected transaction. A peer cannot establish
// those expectations by sending them beside its wire. This returns public
// Invite facts, never a VerifiedInvite or a current authority permit.
func VerifyStoredInvite(raw []byte, join VerifiedJoin, sponsor identity.NodeID, keyID string, keyEpoch uint64, publicKey ed25519.PublicKey, expectedDigest addressbook.Digest, issuedAt time.Time, limits Limits) (Invite, error) {
	if !join.verified || !limits.valid() || !validTime(issuedAt) || !validNode(sponsor) || !token(keyID) || keyEpoch == 0 || keyEpoch > 1<<53-1 || len(publicKey) != ed25519.PublicKeySize || !validHex(string(expectedDigest), 32) {
		return Invite{}, fail(WrongBinding)
	}
	var wire inviteWire
	if err := strict(raw, &wire, limits.MaxInviteBytes); err != nil {
		return Invite{}, err
	}
	if err := validateJoin(join.body, issuedAt, limits); err != nil {
		return Invite{}, err
	}
	if err := validateHeader(wire.Header, join, issuedAt, limits); err != nil {
		return Invite{}, err
	}
	if wire.Header.Sponsor != sponsor || wire.Header.SignerKeyID != keyID || wire.Header.SignerEpoch != keyEpoch || wire.Header.IssuedAt != uint64(issuedAt.Unix()) || digest("xtier/enrollment/signed-invite/v1", raw) != expectedDigest {
		return Invite{}, fail(WrongBinding)
	}
	if _, err := raw64(wire.Encapsulated, 32); err != nil {
		return Invite{}, err
	}
	if len(wire.Ciphertext) > base64.RawURLEncoding.EncodedLen(limits.MaxBootstrapBytes+16) {
		return Invite{}, fail(LimitExceeded)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(wire.Ciphertext)
	if err != nil || base64.RawURLEncoding.EncodeToString(ciphertext) != wire.Ciphertext || len(ciphertext) < 17 || len(ciphertext) > limits.MaxBootstrapBytes+16 {
		return Invite{}, fail(LimitExceeded)
	}
	signature, err := raw64(wire.Signature, ed25519.SignatureSize)
	if err != nil {
		return Invite{}, err
	}
	frame, err := inviteFrame(unsignedInvite{wire.Header, wire.Encapsulated, wire.Ciphertext})
	if err != nil {
		return Invite{}, err
	}
	framed, err := identity.AddressBookRecordSigningPayload(frame)
	if err != nil || !ed25519.Verify(publicKey, framed, signature) {
		return Invite{}, fail(WrongSponsor)
	}
	return Invite{header: cloneHeader(wire.Header), wire: append([]byte(nil), raw...), digest: expectedDigest}, nil
}
