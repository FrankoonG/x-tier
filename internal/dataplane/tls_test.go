package dataplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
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

