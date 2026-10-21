package nodesession

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func mutatedCertificate(t *testing.T, cfg Config, view verifiedView, variant string) tls.Certificate {
	t.Helper()
	base, err := certificateFor(cfg, view)
	if err != nil {
		t.Fatal(err)
	}
	template := *base.Leaf
	template.SerialNumber = big.NewInt(7)
	template.Raw = nil
	template.RawTBSCertificate = nil
	template.RawSubjectPublicKeyInfo = nil
	template.RawSubject = nil
	template.RawIssuer = nil
	switch variant {
	case "expired":
		template.NotBefore = time.Now().Add(-2 * time.Hour)
		template.NotAfter = time.Now().Add(-time.Hour)
	case "not-yet-valid":
		template.NotBefore = time.Now().Add(time.Hour)
		template.NotAfter = time.Now().Add(90 * time.Minute)
	case "ca":
		template.IsCA = true
	case "wrong-eku":
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case "wrong-key-usage":
		template.KeyUsage = x509.KeyUsageKeyEncipherment
	case "critical-extension":
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{1, 2, 3}}}
	case "oversized":
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Value: bytes.Repeat([]byte{1}, MaxCertificateBytes)}}
	}
	purpose := nodekeys.PurposeNodeSession
	if variant == "record-signing-key" {
		purpose = nodekeys.PurposeRecordSigning
	}
	signer, err := cfg.LocalMaterial.Signer(purpose, view.local, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	template.PublicKey = signer.Public()
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if variant == "bad-signature" {
		leaf.Signature[0] ^= 1
		der = append([]byte(nil), leaf.Raw...)
		der[len(der)-1] ^= 1
		leaf, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf}
}

func TestPeerPinChecksSignatureValidityUsageAndBoundedCertificate(t *testing.T) {
	f := newPairFixture(t)
	clientView, err := verifyView(context.Background(), f.client, clientRole, HandshakePhase)
	if err != nil {
		t.Fatal(err)
	}
	serverView, err := verifyView(context.Background(), f.server, serverRole, HandshakePhase)
	if err != nil {
		t.Fatal(err)
	}
	good, err := certificateFor(f.server, serverView)
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{good.Leaf}}
	if err := verifyPeer(state, clientView, clientRole); err != nil {
		t.Fatal("baseline pin failed", err)
	}
	for _, variant := range []string{"expired", "not-yet-valid", "ca", "wrong-eku", "wrong-key-usage", "critical-extension", "oversized", "record-signing-key", "bad-signature"} {
		t.Run(variant, func(t *testing.T) {
			cert := mutatedCertificate(t, f.server, serverView, variant)
			bad := state
			bad.PeerCertificates = []*x509.Certificate{cert.Leaf}
			if verifyPeer(bad, clientView, clientRole) == nil {
				t.Fatal("invalid pinned certificate accepted")
			}
		})
	}
	for _, mutate := range []func(*tls.ConnectionState){
		func(state *tls.ConnectionState) { state.Version = tls.VersionTLS12 },
		func(state *tls.ConnectionState) { state.NegotiatedProtocol = "other-service" },
		func(state *tls.ConnectionState) { state.DidResume = true },
		func(state *tls.ConnectionState) { state.PeerCertificates = append(state.PeerCertificates, good.Leaf) },
	} {
		bad := state
		mutate(&bad)
		if verifyPeer(bad, clientView, clientRole) == nil {
			t.Fatal("TLS mode or certificate-chain boundary bypassed")
		}
	}
}

func TestRealTLSServerRejectsMissingOrWrongSessionCertificateAndDowngrade(t *testing.T) {
	for _, variant := range []string{"no-certificate", "record-signing-key", "wrong-eku", "wrong-alpn", "tls12"} {
		t.Run(variant, func(t *testing.T) {
			f := newPairFixture(t)
			view, err := verifyView(context.Background(), f.client, clientRole, HandshakePhase)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := certificateFor(f.client, view)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "record-signing-key" || variant == "wrong-eku" {
				cert = mutatedCertificate(t, f.client, view, variant)
			}
			a, b := net.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			server := make(chan connectResult, 1)
			go func() { conn, err := Server(ctx, b, f.server); server <- connectResult{conn, err} }()
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
				InsecureSkipVerify: true, NextProtos: []string{ALPN}, SessionTicketsDisabled: true}
			if variant == "no-certificate" {
				cfg.Certificates = nil
			}
			if variant == "wrong-alpn" {
				cfg.NextProtos = []string{"wrong-alpn"}
			}
			if variant == "tls12" {
				cfg.MinVersion = tls.VersionTLS12
				cfg.MaxVersion = tls.VersionTLS12
			}
			peer := tls.Client(a, cfg)
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			if peer.HandshakeContext(ctx) == nil {
				_, _ = peer.Read(make([]byte, 1))
			}
			_ = a.Close()
			result := <-server
			if result.connection != nil || result.err == nil {
				t.Fatal("unverified TLS client became ready")
			}
			if f.server.Owner.InUse() != 0 {
				t.Fatal("rejected certificate leaked owner slot")
			}
		})
	}
}

type countedReader struct {
	io.Reader
	bytes int
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.bytes += n
	return n, err
}
func TestBindingFrameRejectsOversizeBeforeReadingPayload(t *testing.T) {
	for _, length := range []uint32{0, MaxBindingBytes + 2, ^uint32(0)} {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], length)
		reader := &countedReader{Reader: bytes.NewReader(prefix[:])}
		if _, err := readFrame(reader, 1); !errors.Is(err, ErrBinding) || reader.bytes != 4 {
			t.Fatal("invalid frame length reached payload allocation/read")
		}
	}
}

func TestOwnerCloseStopsPendingAndReadySessions(t *testing.T) {
	f := newPairFixture(t)
	ready, _ := connectedFixture(t, f)
	a, b := net.Pipe()
	defer b.Close()
	pending := make(chan error, 1)
	go func() { _, err := Client(context.Background(), a, f.client); pending <- err }()
	deadline := time.Now().Add(time.Second)
	for f.client.Owner.InUse() != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.client.Owner.Close(ctx); err != nil {
		t.Fatal("service owner did not close its sessions", err)
	}
	awaitDone(t, ready.Done())
	select {
	case err := <-pending:
		if err == nil {
			t.Fatal("pending session became ready after owner close")
		}
	case <-ctx.Done():
		t.Fatal("pending handshake outlived owner")
	}
	if f.client.Owner.InUse() != 0 {
		t.Fatal("closed owner retained capacity")
	}
}
