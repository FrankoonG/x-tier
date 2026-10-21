package dataplane

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
	"golang.org/x/net/proxy"
)

type tlsTestSource map[string]statestore.TLSCertificateRecord

func (source tlsTestSource) LoadCertificate(id string) ([]byte, []byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM), nil
}
func (source tlsTestSource) LoadTrustAnchors(id string) ([]byte, error) {
	record, ok := source[id]
	if !ok {
		return nil, errors.New("missing certificate")
	}
	return []byte(record.CertificatePEM), nil
}

func newTLSRecord(t *testing.T, id string) statestore.TLSCertificateRecord {
	t.Helper()
	record, err := statestore.GenerateTLSCertificate(id, id, []string{"node.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// These are two actual Xray/Rendr planes in one process/kernel, not two hosts.
func TestTLSPlanesCarryBytesAndRejectWrongPeerCertificates(t *testing.T) {
	source := tlsTestSource{"node": newTLSRecord(t, "node"), "other": newTLSRecord(t, "other")}
	root, signed := newCATLSRecords(t)
	source["root"], source["signed-node"] = root, signed
	for _, test := range []struct {
		name, certificate, serverName, trust string
		accepted                             bool
	}{
		{"trusted self-signed server", "node", "node.example", "node", true},
		{"trusted CA-signed chain", "signed-node", "node.example", "root", true},
		{"wrong SAN", "node", "other.example", "node", false},
		{"untrusted certificate", "node", "node.example", "other", false},
		{"system roots reject private self-signed server", "node", "node.example", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			origin := startEchoOrigin(t)
			carrier, socks := reserveAddress(t), reserveAddress(t)
			terminal := terminalConfig(carrier)
			terminal.NodeInbound[0].CertificateID = test.certificate
			b, err := StartWithCertificates(context.Background(), terminal, source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, b) })
			entry := entryConfig(socks, carrier)
			profile := entry.XrayProfiles["carrier-b"]
			profile.VLESS.Security = "tls"
			profile.VLESS.AllowInsecurePlaintext = false
			profile.VLESS.ServerName = test.serverName
			profile.VLESS.CACertificateID = test.trust
			entry.XrayProfiles["carrier-b"] = profile
			a, err := StartWithCertificates(context.Background(), entry, source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, a) })
			dialer, err := proxy.SOCKS5("tcp", socks, &proxy.Auth{User: "terminal", Password: "entry-secret"}, &net.Dialer{Timeout: 4 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, dialErr := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", origin)
			if dialErr == nil {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				payload := bytes.Repeat([]byte("verified-vless-tls-byte-path\x00"), 2048)
				_, dialErr = conn.Write(payload)
				if dialErr == nil {
					response := make([]byte, len(payload))
					_, dialErr = io.ReadFull(conn, response)
					if dialErr == nil && !bytes.Equal(payload, response) {
						dialErr = errors.New("payload mismatch")
					}
				}
			}
			if test.accepted && dialErr != nil {
				t.Fatalf("verified TLS byte path failed: %v", dialErr)
			}
			if !test.accepted && dialErr == nil {
				t.Fatal("unverified TLS peer delivered application bytes")
			}
			if !test.accepted && b.Status().Rendr.TotalAccepted != 0 {
				t.Fatal("rejected TLS handshake reached the Rendr carrier")
			}
		})
	}
}

func newCATLSRecords(t *testing.T) (statestore.TLSCertificateRecord, statestore.TLSCertificateRecord) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node.example"}, DNSNames: []string{"node.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	return statestore.TLSCertificateRecord{ID: "root", Name: "Test root", CertificatePEM: rootPEM}, statestore.TLSCertificateRecord{ID: "signed-node", Name: "Signed node", CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + rootPEM, PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))}
}

func TestTLSInboundRebindingChangesNewHandshakeCertificate(t *testing.T) {
	source := tlsTestSource{"old": newTLSRecord(t, "old"), "new": newTLSRecord(t, "new")}
	carrier := reserveAddress(t)
	cfg := terminalConfig(carrier)
	cfg.NodeInbound[0].CertificateID = "old"
	plane, err := StartWithCertificates(context.Background(), cfg, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	probe := func(id string) error {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(source[id].CertificatePEM)) {
			return errors.New("invalid test roots")
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", carrier, &tls.Config{RootCAs: roots, ServerName: "node.example", MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		defer conn.Close()
		if !conn.ConnectionState().HandshakeComplete {
			return errors.New("TLS handshake was not completed")
		}
		return nil
	}
	if err := probe("old"); err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	cfg.NodeInbound[0].CertificateID = "new"
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := probe("new"); err != nil {
		t.Fatal("new binding did not serve its certificate:", err)
	}
	if err := probe("old"); err == nil {
		t.Fatal("old certificate still authenticated a fresh handshake")
	}
	before := plane.Status().Xray.Current
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	after := plane.Status().Xray.Current
	if before == nil || after == nil || before.Generation != after.Generation {
		t.Fatal("unchanged healthy TLS revision created a new generation")
	}
}
