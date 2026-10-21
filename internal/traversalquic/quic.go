// Package traversalquic consumes one exact nominated UDP PacketLease and
// exposes bounded reliable encrypted streams. It never binds a replacement socket.
package traversalquic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

const ALPN = "xtier-traversal-quic/1"
const CertificateName = "xtier-traversal.invalid"

var ErrIdentity = errors.New("traversal QUIC: signed certificate binding is invalid")
var ErrClosed = errors.New("traversal QUIC: carrier closed")

// Identity's certificate DER is included in the separately node-signed offer;
// its private key remains in the local daemon and is never exported in a file.
type Identity struct {
	certificate tls.Certificate
	expires     time.Time
}

func (Identity) String() string               { return "[private traversal QUIC identity]" }
func (Identity) GoString() string             { return "[private traversal QUIC identity]" }
func (Identity) MarshalJSON() ([]byte, error) { return nil, ErrIdentity }
func (i Identity) Certificate() []byte {
	if len(i.certificate.Certificate) != 1 {
		return nil
	}
	return bytes.Clone(i.certificate.Certificate[0])
}
func NewIdentity(expires time.Time) (Identity, error) {
	now := time.Now().UTC()
	if !expires.After(now) || expires.After(now.Add(time.Minute)) {
		return Identity{}, ErrIdentity
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Identity{}, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: CertificateName}, DNSNames: []string{CertificateName}, NotBefore: now.Add(-time.Minute), NotAfter: expires.UTC().Truncate(time.Second), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return Identity{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Identity{}, err
	}
	return Identity{certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}, expires: leaf.NotAfter}, nil
}

type Config struct {
	Identity Identity
	// PeerCertificate must come from a successfully verified node-signed offer.
	PeerCertificate []byte
	TicketDigest    [32]byte
	Deadline        time.Time
	Revocation      context.Context
	Authorize       func(context.Context) error
	Peer            PeerIdentity
}

func tlsConfig(ctx context.Context, c Config) (*tls.Config, error) {
	if c.Authorize == nil || c.Revocation == nil || c.Revocation.Err() != nil || c.TicketDigest == ([32]byte{}) || !c.Deadline.After(time.Now()) || c.Deadline.After(c.Identity.expires) || len(c.Identity.Certificate()) == 0 || len(c.PeerCertificate) > 4096 {
		return nil, ErrIdentity
	}
	peer, err := x509.ParseCertificate(c.PeerCertificate)
	if err != nil || peer.IsCA || peer.PublicKeyAlgorithm != x509.Ed25519 || peer.KeyUsage != x509.KeyUsageDigitalSignature || !peer.BasicConstraintsValid || !bytes.Equal(peer.RawSubject, peer.RawIssuer) || peer.CheckSignature(peer.SignatureAlgorithm, peer.RawTBSCertificate, peer.Signature) != nil || peer.VerifyHostname(CertificateName) != nil || c.Deadline.After(peer.NotAfter) {
		return nil, ErrIdentity
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	pin := sha256.Sum256(peer.Raw)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: CertificateName, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{c.Identity.certificate}, RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != ALPN || state.DidResume || len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin || c.Revocation.Err() != nil {
			return ErrIdentity
		}
		check, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		return c.Authorize(check)
	}
	return tlsConfig, nil
}
