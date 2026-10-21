package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/cloudflare/circl/hpke"
)

type inviteWire struct {
	Header       InviteHeader `json:"header"`
	Encapsulated string       `json:"encapsulated_key"`
	Ciphertext   string       `json:"ciphertext"`
	Signature    string       `json:"signature"`
}
type unsignedInvite struct {
	Header       InviteHeader `json:"header"`
	Encapsulated string       `json:"encapsulated_key"`
	Ciphertext   string       `json:"ciphertext"`
}

func hpkeSuite() hpke.Suite {
	return hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
}
func inviteFrame(value unsignedInvite) ([]byte, error) {
	raw, err := canonical(value)
	if err != nil {
		return nil, err
	}
	return append([]byte(inviteDomain+"\x00"), raw...), nil
}
func approved(ctx context.Context, authority Authority, header InviteHeader, phase Phase, now time.Time) (Approval, error) {
	if ctx == nil || authority == nil {
		return Approval{}, fail(Unauthorized)
	}
	if err := ctx.Err(); err != nil {
		return Approval{}, err
	}
	approval, err := authority.Authorize(ctx, cloneHeader(header), phase, now)
	if err != nil || ctx.Err() != nil {
		return Approval{}, fail(Unauthorized)
	}
	binding, _ := BindingDigest(header)
	if !validHex(string(approval.TrustBindingDigest), 32) || approval.Binding != binding || len(approval.PublicKey) != ed25519.PublicKeySize || approval.KeyID != header.SignerKeyID || approval.KeyEpoch != header.SignerEpoch || !approval.Sponsor.Valid() || approval.Sponsor.Subject() != header.Sponsor || approval.Sponsor.Action() != membership.Admit {
		return Approval{}, fail(Unauthorized)
	}
	check := func(a membership.Authorization) bool {
		d := a.Decision()
		return d.State == membership.Ready && d.Reason == membership.Allowed && d.BookID == header.BookID && d.Revision > 0 && validHex(string(d.CapabilityDigest), 32) && d.ValidUntil.After(now) && !time.Unix(int64(header.ExpiresAt), 0).After(d.ValidUntil)
	}
	if !check(approval.Sponsor) || len(approval.Helpers) != len(header.Helpers) {
		return Approval{}, fail(Unauthorized)
	}
	decision := approval.Sponsor.Decision()
	if !token(approval.MembershipGrantID) || approval.MembershipPolicyEpoch != decision.PolicyEpoch || approval.MembershipPolicyEpoch == 0 || approval.MembershipNotBefore > uint64(now.Unix()) || approval.MembershipExpiresAt <= uint64(now.Unix()) || approval.MembershipExpiresAt > uint64(decision.ValidUntil.Unix()) {
		return Approval{}, fail(Unauthorized)
	}
	if approval.MembershipParent != (membership.GrantRef{}) && !slices.Contains(decision.Grants, approval.MembershipParent) {
		return Approval{}, fail(Unauthorized)
	}
	for i, helper := range header.Helpers {
		a := approval.Helpers[i]
		if !a.Valid() || a.Subject() != helper.NodeID || a.Action() != membership.BootstrapAction || !check(a) {
			return Approval{}, fail(Unauthorized)
		}
	}
	approval.PublicKey = append(ed25519.PublicKey(nil), approval.PublicKey...)
	approval.Helpers = append([]membership.Authorization(nil), approval.Helpers...)
	return approval, nil
}
func buildInvite(ctx context.Context, cfg Config, join VerifiedJoin, helpers []Helper, expires time.Time, bootstrap *Secret) (Invite, error) {
	if !cfg.Limits.valid() || cfg.Clock == nil || cfg.Signer == nil || cfg.Authority == nil || !join.verified || !validTime(expires) {
		return Invite{}, fail(Invalid)
	}
	now := cfg.Clock()
	if err := validateJoin(join.body, now, cfg.Limits); err != nil {
		return Invite{}, err
	}
	id, err := randomHex(16)
	if err != nil {
		return Invite{}, err
	}
	nonce, err := randomHex(32)
	if err != nil {
		return Invite{}, err
	}
	helpers = append([]Helper(nil), helpers...)
	slices.SortFunc(helpers, func(a, b Helper) int {
		return strings.Compare(string(a.NodeID)+"/"+a.InboundID, string(b.NodeID)+"/"+b.InboundID)
	})
	header := InviteHeader{Version: Version, Suite: fixedSuite, BookID: join.body.BookID, InviteID: id, Nonce: nonce, JoinDigest: join.digest, RequestID: join.body.RequestID, IntendedNode: join.body.Identity.NodeID, EnrollmentKey: join.body.EnrollmentKey, Sponsor: cfg.Sponsor, SignerKeyID: cfg.KeyID, SignerEpoch: cfg.KeyEpoch, Group: join.body.Group, Helpers: helpers, Services: []string{BootstrapService}, IssuedAt: uint64(now.Unix()), ExpiresAt: uint64(expires.Unix())}
	if err := validateHeader(header, join, now, cfg.Limits); err != nil {
		return Invite{}, err
	}
	approval, err := approved(ctx, cfg.Authority, header, IssuePhase, now)
	if err != nil {
		return Invite{}, err
	}
	if !bytes.Equal(approval.PublicKey, cfg.Signer.PublicKey()) {
		return Invite{}, fail(WrongSponsor)
	}
	plaintext, err := bootstrap.CopyForBootstrap()
	if err != nil {
		return Invite{}, err
	}
	defer clear(plaintext)
	if len(plaintext) > cfg.Limits.MaxBootstrapBytes {
		return Invite{}, fail(LimitExceeded)
	}
	publicRaw, _ := raw64(header.EnrollmentKey, 32)
	public, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(publicRaw)
	if err != nil {
		return Invite{}, fail(WrongRecipient)
	}
	sender, err := hpkeSuite().NewSender(public, []byte(encryptionInfo))
	if err != nil {
		return Invite{}, fail(Invalid)
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return Invite{}, fail(Invalid)
	}
	aad, _ := canonical(header)
	ciphertext, err := sealer.Seal(plaintext, aad)
	if err != nil {
		return Invite{}, fail(Invalid)
	}
	unsigned := unsignedInvite{Header: header, Encapsulated: base64.RawURLEncoding.EncodeToString(enc), Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext)}
	frame, _ := inviteFrame(unsigned)
	signature, err := cfg.Signer.SignRecord(frame)
	if err != nil {
		return Invite{}, fail(Invalid)
	}
	framed, _ := identity.AddressBookRecordSigningPayload(frame)
	if !ed25519.Verify(approval.PublicKey, framed, signature) {
		return Invite{}, fail(WrongSponsor)
	}
	wire, err := canonical(inviteWire{header, unsigned.Encapsulated, unsigned.Ciphertext, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil || len(wire) > cfg.Limits.MaxInviteBytes {
		return Invite{}, fail(LimitExceeded)
	}
	return Invite{header: header, wire: wire, digest: digest("xtier/enrollment/signed-invite/v1", wire)}, nil
}

// VerifyInvite checks exact directed binding and current externally supplied
// authority before touching encrypted bootstrap plaintext.
func VerifyInvite(ctx context.Context, raw []byte, join VerifiedJoin, sponsor identity.NodeID, authority Authority, now time.Time, limits Limits) (VerifiedInvite, error) {
	var wire inviteWire
	if err := strict(raw, &wire, limits.MaxInviteBytes); err != nil {
		return VerifiedInvite{}, err
	}
	if err := validateJoin(join.body, now, limits); err != nil {
		return VerifiedInvite{}, err
	}
	if err := validateHeader(wire.Header, join, now, limits); err != nil {
		return VerifiedInvite{}, err
	}
	if wire.Header.Sponsor != sponsor {
		return VerifiedInvite{}, fail(WrongSponsor)
	}
	if _, err := raw64(wire.Encapsulated, 32); err != nil {
		return VerifiedInvite{}, err
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(wire.Ciphertext)
	if err != nil || base64.RawURLEncoding.EncodeToString(ciphertext) != wire.Ciphertext || len(ciphertext) < 17 || len(ciphertext) > limits.MaxBootstrapBytes+16 {
		return VerifiedInvite{}, fail(LimitExceeded)
	}
	approval, err := approved(ctx, authority, wire.Header, VerifyPhase, now)
	if err != nil {
		return VerifiedInvite{}, err
	}
	signature, err := raw64(wire.Signature, ed25519.SignatureSize)
	if err != nil {
		return VerifiedInvite{}, err
	}
	frame, _ := inviteFrame(unsignedInvite{wire.Header, wire.Encapsulated, wire.Ciphertext})
	framed, _ := identity.AddressBookRecordSigningPayload(frame)
	if !ed25519.Verify(approval.PublicKey, framed, signature) {
		return VerifiedInvite{}, fail(WrongSponsor)
	}
	return VerifiedInvite{Invite: Invite{header: cloneHeader(wire.Header), wire: append([]byte(nil), raw...), digest: digest("xtier/enrollment/signed-invite/v1", raw)}, join: join, verified: true}, nil
}

// OpenBootstrap re-verifies current sponsor authority before decryption and
// uses a fresh one-message HPKE recipient context. It is not invite consumption
// or live proof of possession on a network channel.
func OpenBootstrap(ctx context.Context, invite VerifiedInvite, private *PrivateKey, authority Authority, now time.Time, limits Limits) (*Secret, error) {
	if private == nil || private.privateState == nil || !invite.verified {
		return nil, fail(WrongRecipient)
	}
	verified, err := VerifyInvite(ctx, invite.wire, invite.join, invite.header.Sponsor, authority, now, limits)
	if err != nil {
		return nil, err
	}
	private.mu.Lock()
	defer private.mu.Unlock()
	if !private.live || private.book != verified.header.BookID || private.node != verified.header.IntendedNode || private.request != verified.header.RequestID || private.public != verified.header.EnrollmentKey {
		return nil, fail(WrongRecipient)
	}
	var wire inviteWire
	_ = strict(verified.wire, &wire, limits.MaxInviteBytes)
	key, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(private.seed[:])
	if err != nil {
		return nil, fail(WrongRecipient)
	}
	receiver, err := hpkeSuite().NewReceiver(key, []byte(encryptionInfo))
	if err != nil {
		return nil, fail(DecryptionFailed)
	}
	enc, _ := raw64(wire.Encapsulated, 32)
	opener, err := receiver.Setup(enc)
	if err != nil {
		return nil, fail(DecryptionFailed)
	}
	ciphertext, _ := base64.RawURLEncoding.DecodeString(wire.Ciphertext)
	aad, _ := canonical(wire.Header)
	plaintext, err := opener.Open(ciphertext, aad)
	if err != nil {
		return nil, fail(DecryptionFailed)
	}
	defer clear(plaintext)
	return NewBootstrapSecret(plaintext, limits)
}
