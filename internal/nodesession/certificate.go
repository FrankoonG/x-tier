package nodesession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type verifiedView struct {
	local, peer                           nodekeys.VerifiedKeySet
	localPublic, peerPublic               []byte
	localKey, peerKey                     nodekeys.PublicKey
	localAuthorization, peerAuthorization AuthorizationSnapshot
	expires                               time.Time
}

func verifyView(parent context.Context, cfg Config, side role, phase Phase) (verifiedView, error) {
	checkCtx, cancel := context.WithTimeout(parent, AuthorizationTimeout)
	defer cancel()
	view, err := cfg.Authorize(checkCtx, cfg.Binding, phase)
	if err != nil || checkCtx.Err() != nil {
		return verifiedView{}, ErrAuthorization
	}
	localAuthorization, err := normalizeAuthorization(view.LocalAuthorization)
	if err != nil {
		return verifiedView{}, err
	}
	peerAuthorization, err := normalizeAuthorization(view.PeerAuthorization)
	if err != nil {
		return verifiedView{}, err
	}
	if cfg.Binding.Mode == Terminal && side == serverRole {
		if cfg.ServerIngress == nil || cfg.ValidateIngress == nil || !validIngress(*cfg.ServerIngress, cfg.Binding) ||
			cfg.ValidateIngress(checkCtx, cfg.Binding, *cfg.ServerIngress, phase) != nil || checkCtx.Err() != nil {
			return verifiedView{}, ErrIngress
		}
	}
	now := time.Now().UTC()
	if !localAuthorization.ValidUntil.After(now) || !peerAuthorization.ValidUntil.After(now) {
		return verifiedView{}, ErrExpired
	}
	localID, peerID := cfg.Binding.SourceNodeID, cfg.Binding.TargetNodeID
	if side == serverRole {
		localID, peerID = peerID, localID
	}
	if !verificationScope(view.Local, cfg.Binding.BookID, localID) || !verificationScope(view.Peer, cfg.Binding.BookID, peerID) {
		return verifiedView{}, ErrAuthorization
	}
	view.Local.Now, view.Peer.Now = now, now
	local, err := nodekeys.Verify(cfg.LocalKeySet, view.Local)
	if err != nil {
		return verifiedView{}, ErrAuthorization
	}
	peer, err := nodekeys.Verify(cfg.PeerKeySet, view.Peer)
	if err != nil {
		return verifiedView{}, ErrAuthorization
	}
	// Verify also supports validating the next signed keyset transition. A
	// handshake must not accept that transition on its own: both exact heads
	// must already be recognized by this fresh authorization view.
	if view.Local.AcceptedEpoch != local.Public().Epoch || view.Local.AcceptedDigest != local.Digest() ||
		view.Peer.AcceptedEpoch != peer.Public().Epoch || view.Peer.AcceptedDigest != peer.Digest() {
		return verifiedView{}, ErrAuthorization
	}
	localKey, ok := local.Key(nodekeys.PurposeNodeSession)
	if !ok {
		return verifiedView{}, ErrAuthorization
	}
	peerKey, ok := peer.Key(nodekeys.PurposeNodeSession)
	if !ok {
		return verifiedView{}, ErrAuthorization
	}
	localPublic, err := local.PublicKeyBytes(nodekeys.PurposeNodeSession)
	if err != nil {
		return verifiedView{}, ErrAuthorization
	}
	peerPublic, err := peer.PublicKeyBytes(nodekeys.PurposeNodeSession)
	if err != nil {
		return verifiedView{}, ErrAuthorization
	}
	lifetime := MaxSessionLifetime
	if cfg.SessionLifetime > 0 {
		lifetime = cfg.SessionLifetime
	}
	expires := minTime(localAuthorization.ValidUntil, peerAuthorization.ValidUntil,
		time.Unix(int64(localKey.ExpiresAt), 0), time.Unix(int64(peerKey.ExpiresAt), 0), now.Add(lifetime))
	return verifiedView{local: local, peer: peer, localPublic: localPublic, peerPublic: peerPublic,
		localKey: localKey, peerKey: peerKey, localAuthorization: localAuthorization, peerAuthorization: peerAuthorization, expires: expires}, nil
}

func normalizeAuthorization(snapshot AuthorizationSnapshot) (AuthorizationSnapshot, error) {
	if _, err := identity.ParseNodeID(string(snapshot.Authority)); err != nil || snapshot.Revision == 0 ||
		!canonicalHex(snapshot.ScopeDigest, 32) || !canonicalHex(snapshot.CapabilityDigest, 32) || snapshot.ValidUntil.IsZero() {
		return AuthorizationSnapshot{}, ErrAuthorization
	}
	// Canonical JSON must not depend on a caller's timezone or monotonic clock.
	snapshot.ValidUntil = snapshot.ValidUntil.UTC().Round(0)
	if snapshot.ValidUntil.Year() < 1 || snapshot.ValidUntil.Year() > 9999 {
		return AuthorizationSnapshot{}, ErrAuthorization
	}
	return snapshot, nil
}

func sameAuthorization(a, b AuthorizationSnapshot) bool {
	// Validity can only tighten a live session. It is bound into the original
	// transcript, but shortening it later does not require a new identity.
	return a.Authority == b.Authority && a.Revision == b.Revision && a.ScopeDigest == b.ScopeDigest && a.CapabilityDigest == b.CapabilityDigest
}

func sameVerifiedAuthority(a, b verifiedView) bool {
	return a.local.Digest() == b.local.Digest() && a.peer.Digest() == b.peer.Digest() &&
		sameAuthorization(a.localAuthorization, b.localAuthorization) && sameAuthorization(a.peerAuthorization, b.peerAuthorization)
}
func verificationScope(view nodekeys.VerificationContext, book string, node identity.NodeID) bool {
	return view.ExpectedBookID == book && view.ExpectedNodeID == node && view.TrustedRoot.NodeID == node
}
func minTime(values ...time.Time) time.Time {
	result := values[0]
	for _, value := range values[1:] {
		if value.Before(result) {
			result = value
		}
	}
	return result
}
func certificateFor(cfg Config, view verifiedView) (tls.Certificate, error) {
	now := time.Now().UTC()
	signer, err := cfg.LocalMaterial.Signer(nodekeys.PurposeNodeSession, view.local, now)
	if err != nil {
		return tls.Certificate{}, ErrAuthorization
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || subtle.ConstantTimeCompare(public, view.localPublic) != 1 {
		return tls.Certificate{}, ErrAuthorization
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, ErrHandshake
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	notBefore := now.Add(-time.Minute)
	keyStart := time.Unix(int64(view.localKey.NotBefore), 0)
	if keyStart.After(notBefore) {
		notBefore = keyStart
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "X-Tier node-session"},
		NotBefore: notBefore, NotAfter: view.expires,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil || len(der) > MaxCertificateBytes {
		return tls.Certificate{}, ErrHandshake
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, ErrHandshake
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf}, nil
}

// PKI chain discovery is deliberately replaced by a complete, current-keyset
// pin. No identity-root private key is used in this online TLS handshake.
func verifyPeer(state tls.ConnectionState, view verifiedView, side role) error {
	return verifyPeerWithALPN(state, view, side, ALPN)
}
func verifyPeerWithALPN(state tls.ConnectionState, view verifiedView, side role, alpn string) error {
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != alpn || state.DidResume || len(state.PeerCertificates) != 1 {
		return ErrPeer
	}
	cert := state.PeerCertificates[0]
	if len(cert.Raw) > MaxCertificateBytes || cert.IsCA || !cert.BasicConstraintsValid || cert.PublicKeyAlgorithm != x509.Ed25519 ||
		cert.SignatureAlgorithm != x509.PureEd25519 || cert.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(cert.UnhandledCriticalExtensions) != 0 || len(cert.UnknownExtKeyUsage) != 0 ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return ErrPeer
	}
	public, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(public, view.peerPublic) != 1 {
		return ErrPeer
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		cert.NotBefore.Before(time.Unix(int64(view.peerKey.NotBefore), 0)) ||
		cert.NotAfter.After(time.Unix(int64(view.peerKey.ExpiresAt), 0)) {
		return ErrPeer
	}
	want := x509.ExtKeyUsageServerAuth
	if side == serverRole {
		want = x509.ExtKeyUsageClientAuth
	}
	allowed := false
	for _, usage := range cert.ExtKeyUsage {
		if usage != x509.ExtKeyUsageClientAuth && usage != x509.ExtKeyUsageServerAuth {
			return ErrPeer
		}
		if usage == want {
			allowed = true
		}
	}
	if !allowed || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return ErrPeer
	}
	return nil
}
