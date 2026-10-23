package statestore

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var tlsTestHosts = []string{"localhost", "127.0.0.1", "::1"}

func tlsTestStore(t *testing.T) *Store {
	t.Helper()
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "tls.json"))
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsurePanelTLS(tlsTestHosts, tlsTestHosts); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestTLSCertificateValidationAndPublicTrust(t *testing.T) {
	record, err := GenerateTLSCertificate("cert-a", "Certificate A", tlsTestHosts, 30)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := TLSRecordForServer(record, tlsTestHosts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TLSRecordForServer(record, []string{"unexpected.example"}); !errors.Is(err, ErrTLSInvalid) {
		t.Fatal("wrong hostname accepted")
	}
	second, err := GenerateTLSCertificate("cert-b", "Certificate B", tlsTestHosts, 30)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := record
	mismatched.PrivateKeyPEM = second.PrivateKeyPEM
	if ValidateTLSCertificate(mismatched) == nil {
		t.Fatal("certificate/private key mismatch accepted")
	}
	block, _ := pem.Decode([]byte(record.PrivateKeyPEM))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, future := range []bool{false, true} {
		template := *pair.Leaf
		if future {
			template.NotBefore = time.Now().Add(time.Hour)
			template.NotAfter = time.Now().Add(2 * time.Hour)
		} else {
			template.NotBefore = time.Now().Add(-2 * time.Hour)
			template.NotAfter = time.Now().Add(-time.Hour)
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.(*ecdsa.PrivateKey).PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		invalid := record
		invalid.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if ValidateTLSCertificate(invalid) == nil {
			t.Fatal("not-current certificate accepted")
		}
	}
	public := record
	public.PrivateKeyPEM = ""
	if ValidateTLSCertificate(public) != nil {
		t.Fatal("public-only self-signed trust anchor rejected")
	}
	if _, err := TLSRecordForServer(public, tlsTestHosts); err == nil {
		t.Fatal("public-only trust anchor bound as server")
	}
	metadata, err := TLSCertificateMetadata(record)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.CertificatePEM != record.CertificatePEM || !metadata.HasPrivateKey || !metadata.SelfSigned {
		t.Fatal("public metadata invalid")
	}
}

func TestTLSInventoryCASDryRunAssignmentAndDelete(t *testing.T) {
	store := tlsTestStore(t)
	record, err := GenerateTLSCertificate("new-panel", "New panel", tlsTestHosts, 30)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := store.UpdateTLSInventory(0, true, func(inventory *TLSInventory) error { return inventory.AddCertificate(record) })
	if err != nil || preview.Revision != 1 {
		t.Fatal("dry run failed")
	}
	current, _ := store.ReadTLSInventory()
	if current.Revision != 0 || len(current.Certificates) != 1 {
		t.Fatal("dry run wrote state")
	}
	current, err = store.UpdateTLSInventory(0, false, func(inventory *TLSInventory) error { return inventory.AddCertificate(record) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateTLSInventory(0, false, func(inventory *TLSInventory) error { return inventory.BindPanel(record.ID) }); !errors.Is(err, ErrTLSRevisionConflict) {
		t.Fatal("stale inventory write accepted")
	}
	if _, err := store.UpdateTLSInventory(current.Revision, false, func(inventory *TLSInventory) error { return inventory.AddCertificate(record) }); !errors.Is(err, ErrTLSExists) {
		t.Fatal("ID replacement accepted")
	}
	if _, err := store.UpdateTLSInventory(current.Revision, false, func(inventory *TLSInventory) error { return inventory.DeleteCertificate("panel-default") }); !errors.Is(err, ErrTLSInUse) {
		t.Fatal("in-use panel deleted")
	}
	current, err = store.UpdateTLSInventory(current.Revision, false, func(inventory *TLSInventory) error { return inventory.BindPanel(record.ID) })
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadTLSBinding("panel", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := TLSRecordForServer(record, nil)
	if !loaded.Leaf.Equal(expected.Leaf) {
		t.Fatal("binding did not select new certificate")
	}
	_, err = store.UpdateTLSInventory(current.Revision, false, func(inventory *TLSInventory) error { return inventory.DeleteCertificate("panel-default") })
	if err != nil {
		t.Fatal("unused certificate deletion failed")
	}
	if _, _, err := store.LoadCertificate("panel-default"); !errors.Is(err, ErrTLSUnknown) {
		t.Fatal("deleted certificate remained available")
	}
}

func TestTLSInventoryMissingOrDamagedDoesNotRegenerate(t *testing.T) {
	for _, scenario := range []string{"missing-inventory", "missing-marker", "duplicate", "corrupt"} {
		t.Run(scenario, func(t *testing.T) {
			store := tlsTestStore(t)
			switch scenario {
			case "missing-inventory", "missing-marker":
				object := TLSCertificates
				if scenario == "missing-marker" {
					object = TLSEnrollment
				}
				path, _ := store.DiagnosticPath(object)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				payload, err := store.Read(TLSCertificates, tlsInventoryLimit)
				if err != nil {
					t.Fatal(err)
				}
				payload = append([]byte(`{"revision":99,`), payload[1:]...)
				if err := store.Replace(TLSCertificates, payload); err != nil {
					t.Fatal(err)
				}
			default:
				if err := store.Replace(TLSCertificates, []byte("broken")); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.ReadTLSInventory(); !errors.Is(err, ErrTLSUnavailable) {
				t.Fatal("damaged inventory read succeeded")
			}
			if err := store.EnsurePanelTLS(tlsTestHosts, tlsTestHosts); !errors.Is(err, ErrTLSUnavailable) {
				t.Fatal("damaged inventory silently regenerated")
			}
		})
	}
}

func TestTLSIdentifiersAndHostNamesNeverBecomePaths(t *testing.T) {
	for _, id := range []string{"../key", "a/b", "a\\b", "", strings.Repeat("x", 65)} {
		if _, err := GenerateTLSCertificate(id, "name", tlsTestHosts, 30); err == nil {
			t.Fatal("invalid certificate ID accepted")
		}
	}
	for _, host := range []string{"https://example.com", "example.com:443", "../x", "*.example.com", "0.0.0.0", "::", " space"} {
		if _, err := NormalizeTLSHosts([]string{host}); err == nil {
			t.Fatal("invalid authority accepted")
		}
	}
}

// A node whose panel never started stores the certificates generated for
// its own node inbounds in an inventory without a panel binding; the panel
// binds its own certificate when it first starts, and a damaged
// enrollment still never regenerates.
func TestGeneratedCertificatesWithoutAPanel(t *testing.T) {
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "tls.json"))
	t.Cleanup(func() { _ = store.Close() })
	first, err := GenerateTLSCertificate("inbound-a", "Inbound a", []string{"203.0.113.5"}, 825)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddGeneratedCertificates([]TLSCertificateRecord{first}); err != nil {
		t.Fatalf("first generated certificate: %v", err)
	}
	inventory, err := store.ReadTLSInventory()
	if err != nil || inventory == nil || len(inventory.Bindings) != 0 || inventory.Revision != 0 {
		t.Fatalf("panel-less inventory = %+v, %v", inventory, err)
	}
	if certificate, key, err := store.LoadCertificate("inbound-a"); err != nil || len(certificate) == 0 || len(key) == 0 {
		t.Fatalf("generated certificate is not loadable: %v", err)
	}
	second, _ := GenerateTLSCertificate("inbound-b", "Inbound b", []string{"x-tier.invalid"}, 825)
	if err := store.AddGeneratedCertificates([]TLSCertificateRecord{second}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddGeneratedCertificates([]TLSCertificateRecord{second}); !errors.Is(err, ErrTLSExists) {
		t.Fatalf("a generated certificate replaced an existing ID: %v", err)
	}
	if err := store.EnsurePanelTLS(tlsTestHosts, tlsTestHosts); err != nil {
		t.Fatalf("first panel start on a panel-less inventory: %v", err)
	}
	inventory, _ = store.ReadTLSInventory()
	if inventory.Bindings["panel"] != "panel-default" || len(inventory.Certificates) != 3 || inventory.Revision != 2 {
		t.Fatalf("panel binding not added: %+v", inventory.Bindings)
	}
	if _, err := store.LoadTLSBinding("panel", "localhost"); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePanelTLS(tlsTestHosts, tlsTestHosts); err != nil {
		t.Fatal(err)
	}

	path, _ := store.DiagnosticPath(TLSCertificates)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	third, _ := GenerateTLSCertificate("inbound-c", "Inbound c", []string{"x-tier.invalid"}, 825)
	if err := store.AddGeneratedCertificates([]TLSCertificateRecord{third}); !errors.Is(err, ErrTLSUnavailable) {
		t.Fatalf("a missing enrolled inventory was silently recreated: %v", err)
	}
}
