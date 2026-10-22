package configstore

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestTLSCertificateMaterialAndReferences(t *testing.T) {
	record, err := statestore.GenerateTLSCertificate("node-cert", "Node", []string{"node.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	other, err := statestore.GenerateTLSCertificate("other-cert", "Other", []string{"other.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := []byte(record.CertificatePEM), []byte(record.PrivateKeyPEM)
	if err := ValidateServerCertificate(certificate, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTrustCertificates(certificate, time.Now()); err != nil {
		t.Fatal("explicit self-signed leaf trust:", err)
	}
	if ValidateServerCertificate(certificate, []byte(other.PrivateKeyPEM), time.Now()) == nil {
		t.Fatal("mismatched private key accepted")
	}
	if ValidateServerCertificate(certificate, key, time.Now().Add(40*24*time.Hour)) == nil {
		t.Fatal("expired certificate accepted")
	}
	if ValidateTrustCertificates(certificate, time.Now().Add(-24*time.Hour)) == nil {
		t.Fatal("future trust certificate accepted")
	}
	if _, err := ParseCertificatesPEM(append([]byte("unexpected prefix"), certificate...)); err == nil {
		t.Fatal("malformed PEM prefix accepted")
	}
	cfg := DefaultConfig()
	cfg.Inbounds = []InboundConfig{{Kind: "node-vless", Purpose: "node", CertificateID: "node-cert", Enabled: false}}
	if got := CertificateReferences(cfg, "node-cert"); !reflect.DeepEqual(got, []string{"inbound:node-vless"}) {
		t.Fatalf("references=%v", got)
	}
	encoded, err := EncodeDocument(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, certificate) || bytes.Contains(encoded, key) || bytes.Contains(encoded, []byte("PRIVATE KEY")) {
		t.Fatal("TLS key material appeared in configuration")
	}
	if err := ValidateCertificateReferences(cfg, nil); err == nil {
		t.Fatal("missing certificate source accepted")
	}
}

func TestTLSConfigPublicationRejectsMissingInventoryReference(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsurePanelTLS([]string{"localhost"}, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	if err := SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	_, err = UpdateStoreCAS(store, cfg.Revision, func(next *Config) error {
		next.Inbounds = []InboundConfig{{Kind: "node-vless", Purpose: "node", CertificateID: "missing", Enabled: false}}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "config.certificate_invalid") {
		t.Fatal("missing certificate was published:", err)
	}
	current, err := LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Inbounds) != 0 || current.Revision != cfg.Revision {
		t.Fatal("refused reference modified configuration")
	}
	cfg.Inbounds = []InboundConfig{{Kind: "socks", Purpose: "user", CertificateID: "panel-default", Enabled: false}}
	if Validate(cfg) == nil {
		t.Fatal("SOCKS accepted an unused TLS certificate")
	}
}

func TestTLSConfigPublicationSerializesWithCertificateDeletion(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsurePanelTLS([]string{"localhost"}, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	record, err := statestore.GenerateTLSCertificate("protocol", "Protocol", []string{"localhost"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateTLSInventory(0, false, func(inventory *statestore.TLSInventory) error { return inventory.AddCertificate(record) }); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	if err := SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	if err := WithStoreLock(store, func() error {
		go func() {
			_, err := UpdateStoreCAS(store, cfg.Revision, func(next *Config) error {
				next.Inbounds = []InboundConfig{{Kind: "node-vless", Purpose: "node", CertificateID: "protocol", Enabled: false}}
				return nil
			})
			finished <- err
		}()
		_, err := store.UpdateTLSInventory(1, false, func(inventory *statestore.TLSInventory) error { return inventory.DeleteCertificate("protocol") })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err == nil || errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
			t.Fatal("deletion race must refuse the config publication:", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("config lock did not settle")
	}
	current, err := LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Inbounds) != 0 {
		t.Fatal("dangling certificate reference was published")
	}
}
