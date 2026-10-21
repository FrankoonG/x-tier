package bootstrapauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func minTime(a time.Time, values ...time.Time) time.Time {
	for _, v := range values {
		if v.Before(a) {
			a = v
		}
	}
	return a
}
func validLimits(l Limits) bool {
	return l.MaxSessions > 0 && l.MaxSessions <= 128 && l.SessionBudget > 0 && l.SessionBudget <= time.Minute && l.AuthorizationBudget > 0 && l.AuthorizationBudget <= time.Second && l.MonitorInterval > 0 && l.MonitorInterval <= time.Second
}
func keysetFor(book addressbook.BookID, node identity.NodeID, keys nodekeys.VerifiedKeySet) bool {
	return keys.Public().BookID == string(book) && keys.Public().NodeID == node && len(keys.Bytes()) > 0 && keys.Root().NodeID == node
}
func snapshot(ctx context.Context, provider AuthProvider, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, phase Phase, now time.Time, budget time.Duration, book addressbook.BookID, node identity.NodeID, keys nodekeys.VerifiedKeySet, ingress ActualIngress) (securityView, time.Time, error) {
	if provider == nil || ctx == nil {
		return securityView{}, time.Time{}, ErrAuthority
	}
	check, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	header := invite.Header()
	s, err := provider.Snapshot(check, join, header, phase, now)
	if err != nil || check.Err() != nil {
		return securityView{}, time.Time{}, ErrAuthority
	}
	if s.Admin != node || s.PolicyEpoch != 1 || header.Sponsor != node || ingress.Helper != node || ingress.Service != enrollment.BootstrapService || !slices.Contains(header.Helpers, enrollment.Helper{NodeID: node, InboundID: ingress.InboundID}) || !keysetFor(book, node, keys) || s.KeyContext.ExpectedBookID != string(book) || s.KeyContext.ExpectedNodeID != node || s.KeyContext.TrustedRoot != keys.Root() || s.KeyContext.AcceptedEpoch != keys.Public().Epoch || s.KeyContext.AcceptedDigest != keys.Digest() || !s.TrustValidUntil.After(now) || !isDigest(string(s.TrustBindingDigest)) {
		return securityView{}, time.Time{}, ErrAuthority
	}
	s.KeyContext.Now = now
	verified, err := nodekeys.Verify(keys.Bytes(), s.KeyContext)
	if err != nil || verified.Digest() != keys.Digest() {
		return securityView{}, time.Time{}, ErrAuthority
	}
	admit, helper := s.Admit.Decision(), s.Helper.Decision()
	valid := func(a membership.Authorization, action membership.Action) bool {
		d := a.Decision()
		return a.Valid() && a.Subject() == node && a.Action() == action && d.State == membership.Ready && d.Reason == membership.Allowed && d.BookID == book && d.PolicyEpoch == 1 && d.Revision > 0 && isDigest(string(d.PolicyDigest)) && isDigest(string(d.CheckpointDigest)) && isDigest(string(d.CapabilityDigest)) && d.ValidUntil.After(now)
	}
	if !valid(s.Admit, membership.Admit) || !valid(s.Helper, membership.BootstrapAction) || admit.PolicyDigest != helper.PolicyDigest || admit.CheckpointDigest != helper.CheckpointDigest || admit.Revision != helper.Revision {
		return securityView{}, time.Time{}, ErrAuthority
	}
	end := minTime(s.TrustValidUntil, admit.ValidUntil, helper.ValidUntil, time.Unix(int64(join.Body().ExpiresAt), 0), time.Unix(int64(header.ExpiresAt), 0))
	for _, key := range verified.Public().Keys {
		end = minTime(end, time.Unix(int64(key.ExpiresAt), 0))
	}
	view := securityView{Trust: s.TrustBindingDigest, Policy: admit.PolicyDigest, Checkpoint: admit.CheckpointDigest, Sequence: admit.Revision, KeyDigest: keys.Digest(), KeyEpoch: keys.Public().Epoch, Admit: decisionWire{node, admit.Revision, admit.CapabilityDigest, uint64(minTime(admit.ValidUntil, s.TrustValidUntil).Unix())}, Helper: decisionWire{node, helper.Revision, helper.CapabilityDigest, uint64(minTime(helper.ValidUntil, s.TrustValidUntil).Unix())}}
	raw, err := canon(view)
	if err != nil || len(raw) > 2048 {
		return securityView{}, time.Time{}, ErrAuthority
	}
	return view, end, nil
}
func makeCertificate(material *nodekeys.KeyMaterial, keys nodekeys.VerifiedKeySet, now time.Time) (tls.Certificate, error) {
	key, ok := keys.Key(nodekeys.PurposeNodeSession)
	if !ok || keys.ValidAt(now) != nil || material == nil {
		return tls.Certificate{}, ErrAuthority
	}
	signer, err := material.Signer(nodekeys.PurposeNodeSession, keys, now)
	if err != nil {
		return tls.Certificate{}, ErrAuthority
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, ErrAuthority
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "X-Tier bootstrap"}, NotBefore: time.Unix(int64(key.NotBefore), 0), NotAfter: time.Unix(int64(key.ExpiresAt), 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil || len(der) > 4096 {
		return tls.Certificate{}, ErrAuthority
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, ErrAuthority
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf}, nil
}
func verifyServerTLS(state tls.ConnectionState, keys nodekeys.VerifiedKeySet, now time.Time) error {
	if state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != ALPN || len(state.PeerCertificates) != 1 || keys.ValidAt(now) != nil {
		return ErrPeer
	}
	cert := state.PeerCertificates[0]
	key, ok := keys.Key(nodekeys.PurposeNodeSession)
	public, err := keys.PublicKeyBytes(nodekeys.PurposeNodeSession)
	if !ok || err != nil || cert.IsCA || !cert.BasicConstraintsValid || len(cert.Raw) > 4096 || cert.PublicKeyAlgorithm != x509.Ed25519 || cert.SignatureAlgorithm != x509.PureEd25519 || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(cert.UnknownExtKeyUsage) > 0 || len(cert.UnhandledCriticalExtensions) > 0 || !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.NotBefore.Before(time.Unix(int64(key.NotBefore), 0)) || cert.NotAfter.After(time.Unix(int64(key.ExpiresAt), 0)) || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return ErrPeer
	}
	peer, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || subtle.ConstantTimeCompare(public, peer) != 1 || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return ErrPeer
	}
	return nil
}
func recipeValid(r GrantRecipe, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, view securityView, now time.Time) bool {
	h, p, i := r.Header, r.Payload, invite.Header()
	stream, err := addressbook.StreamID(i.BookID, addressbook.MembershipGrant, string(i.Sponsor), p.ID)
	return err == nil && h.Version == addressbook.Version && h.Suite == addressbook.Suite && h.Purpose == addressbook.Purpose && h.BookID == i.BookID && h.Kind == addressbook.MembershipGrant && h.LogicalOwner == string(i.Sponsor) && h.SignerNodeID == string(i.Sponsor) && h.SignerKeyID == i.SignerKeyID && h.KeyEpoch == i.SignerEpoch && h.StreamID == stream && h.Sequence == 1 && h.PreviousDigest == "" && h.IssuedAt > 0 && h.IssuedAt <= uint64(now.Unix()) && h.ValidUntil > uint64(now.Unix()) && p.Version == membership.Version && p.BookID == i.BookID && p.Issuer == i.Sponsor && p.Subject == join.Body().Identity && p.ID == p.ResourceID && p.Action == membership.Admit && p.PolicyEpoch == 1 && p.NotBefore >= h.IssuedAt && p.NotBefore <= uint64(now.Unix()) && p.ExpiresAt == h.ValidUntil && p.ExpiresAt <= view.Admit.ValidUntil && !p.Scope.AnyAdmitSubject && len(p.Scope.AdmitSubjects) == 1 && p.Scope.AdmitSubjects[0] == i.IntendedNode && len(p.Scope.Groups) == 1 && p.Scope.Groups[0] == i.Group && p.Scope.Targets != nil && len(p.Scope.Targets) == 0 && p.Scope.Resources != nil && len(p.Scope.Resources) == 0 && p.Scope.Operations != nil && len(p.Scope.Operations) == 0
}
func verifyArtifact(ctx context.Context, wire []byte, r GrantRecipe, invite enrollment.VerifiedInvite, authority enrollment.Authority, now time.Time) (addressbook.VerifiedRecord, error) {
	if len(wire) > 16384 {
		return addressbook.VerifiedRecord{}, ErrProtocol
	}
	approval, err := recipeApproval(ctx, r, invite, authority, now)
	if err != nil {
		return addressbook.VerifiedRecord{}, ErrAuthority
	}
	p := r.Payload
	expected := addressbook.SigningScope{BookID: r.Header.BookID, Kind: addressbook.MembershipGrant, LogicalOwner: r.Header.LogicalOwner, ResourceID: p.ID, SignerNodeID: r.Header.SignerNodeID, SignerKeyID: r.Header.SignerKeyID, KeyEpoch: r.Header.KeyEpoch, Purpose: addressbook.Purpose}
	limits := addressbook.DefaultLimits()
	limits.MaxEnvelopeBytes = 16384
	limits.MaxPayloadBytes = 8192
	return addressbook.VerifyRecord(ctx, r.Header.BookID, wire, addressbook.AuthorizerFunc(func(_ context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		if request.Scope != expected || request.Header != r.Header || request.Tombstone {
			return addressbook.AuthorizedKey{}, ErrProtocol
		}
		return addressbook.AuthorizedKey{Scope: expected, PublicKey: approval.PublicKey, NotBefore: r.Header.IssuedAt, ExpiresAt: r.Header.ValidUntil, MaxSequenceAdvance: 1}, nil
	}), addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, payload json.RawMessage, _ bool) error {
		want, _ := canon(p)
		if !bytes.Equal(payload, want) {
			return ErrProtocol
		}
		return nil
	}), now, limits)
}

// Check the exact terms before asking the applicant to sign, and again when
// validating the durable result. Public challenge fields are not authority.
func recipeApproval(ctx context.Context, r GrantRecipe, invite enrollment.VerifiedInvite, authority enrollment.Authority, now time.Time) (enrollment.Approval, error) {
	approval, err := authority.Authorize(ctx, invite.Header(), enrollment.ConsumePhase, now)
	if err != nil || ctx.Err() != nil {
		return enrollment.Approval{}, ErrAuthority
	}
	p := r.Payload
	binding, err := enrollment.BindingDigest(invite.Header())
	if err != nil || approval.Binding != binding || approval.KeyID != r.Header.SignerKeyID || approval.KeyEpoch != r.Header.KeyEpoch || approval.MembershipGrantID != p.ID || approval.MembershipParent != p.Parent || approval.MembershipPolicyEpoch != p.PolicyEpoch || approval.MembershipNotBefore != p.NotBefore || approval.MembershipExpiresAt != p.ExpiresAt {
		return enrollment.Approval{}, ErrAuthority
	}
	return approval, nil
}
