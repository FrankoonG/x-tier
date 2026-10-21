package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func webCertificateTestState(t *testing.T) (globals, *statestore.Store) {
	t.Helper()
	path := seedConfig(t, configstore.DefaultConfig())
	path, err := configstore.CanonicalPath(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return globals{configPath: path, offline: true, revision: -1, json: true}, store
}

func webCertificateTestRun(t *testing.T, g globals, args ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runWebCertificateCommand(g, append([]string{"web", "certificate"}, args...), &stdout, &stderr)
	output := stdout.String() + stderr.String()
	if strings.Contains(output, "-----BEGIN") || strings.Contains(output, "synthetic-secret-input") {
		t.Fatal("certificate CLI exposed PEM or reflected secret input")
	}
	return code, output
}

func webCertificateTestRead(t *testing.T, store *statestore.Store) *statestore.TLSInventory {
	t.Helper()
	inventory, err := store.ReadTLSInventory()
	if err != nil || inventory == nil {
		t.Fatal("certificate inventory read failed")
	}
	return inventory
}

func TestWebCertificateCommandLocalOfflineBoundary(t *testing.T) {
	if !isWebCertificateCommand([]string{"web", "certificate", "bind"}) || isWebCertificateCommand([]string{"web", "account", "set"}) {
		t.Fatal("certificate command dispatch mismatch")
	}
	args := []string{"generate", "--id", "recovery", "--name", "Recovery", "--hosts", "localhost", "--panel"}
	for _, g := range []globals{{daemon: true}, {}, {offline: true, dryRun: true}, {offline: true, revision: 0}} {
		if code, _ := webCertificateTestRun(t, g, args...); code == 0 {
			t.Fatal("unsafe certificate CLI boundary accepted")
		}
	}
	g, store := webCertificateTestState(t)
	for _, invalid := range [][]string{
		{}, {"delete", "--id", "anything"},
		{"generate", "--id", "id", "--name", "Name", "--hosts", "localhost", "--private-key=synthetic-secret-input"},
		{"generate", "--id", "id", "--name", "Name", "--hosts", "localhost", "--days", "826"},
		{"import", "--id", "id", "--name", "Name", "--certificate-file", "absent", "--hosts", "localhost"},
	} {
		if code, _ := webCertificateTestRun(t, g, invalid...); code == 0 {
			t.Fatal("invalid certificate flags accepted")
		}
	}
	inventory, err := store.ReadTLSInventory()
	if err != nil || inventory != nil {
		t.Fatal("rejected command initialized TLS state")
	}
	lease, err := maintenancelease.Acquire(g.configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if code, output := webCertificateTestRun(t, g, args...); code == 0 || !strings.Contains(output, "web.certificate_lease_unavailable") {
		t.Fatal("held daemon lifetime lease did not block certificate mutation")
	}
}

func TestWebCertificateCLIRecoversExpiredPanelAndPreservesProtocolReferences(t *testing.T) {
	g, store := webCertificateTestState(t)
	if code, output := webCertificateTestRun(t, g, "generate", "--id", "old-panel", "--name", "Old panel", "--hosts", "localhost,127.0.0.1", "--panel"); code != 0 {
		t.Fatal("initial panel generation failed: " + output)
	}
	initial := webCertificateTestRead(t, store)
	if initial.Revision != 1 || initial.Bindings["panel"] != "old-panel" {
		t.Fatal("first user panel binding was not one inventory transition")
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound = []configstore.InboundConfig{{Kind: "node-vless", Purpose: "node", Enabled: false, CertificateID: "old-panel"}}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	if err := configstore.SaveStoreLastKnownGood(store, cfg); err != nil {
		t.Fatal(err)
	}
	expired := webCertificateExpired(t, initial.Certificates["old-panel"])
	initial.Certificates["old-panel"] = expired
	payload, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Replace(statestore.TLSCertificates, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadTLSBinding("panel", "localhost"); err == nil {
		t.Fatal("expired test panel remained usable")
	}

	if code, output := webCertificateTestRun(t, g, "generate", "--id", "recovered-panel", "--name", "Recovered panel",
		"--hosts", "localhost,127.0.0.1,new.example.test", "--days", "90", "--panel"); code != 0 {
		t.Fatal("expired panel recovery failed: " + output)
	}
	after := webCertificateTestRead(t, store)
	if after.Revision != initial.Revision+1 || after.Bindings["panel"] != "recovered-panel" {
		t.Fatal("recovery failed to atomically publish the replacement binding")
	}
	if after.Certificates["old-panel"] != expired {
		t.Fatal("recovery modified an existing protocol certificate")
	}
	if _, err := store.LoadTLSBinding("panel", "new.example.test"); err != nil {
		t.Fatal("replacement panel SAN was not usable")
	}
	current, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	lastGood, err := configstore.LoadStoreLastKnownGood(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(configstore.CertificateReferences(current, "old-panel")) != 1 || len(configstore.CertificateReferences(lastGood, "old-panel")) != 1 {
		t.Fatal("recovery lost current or last-known-good protocol references")
	}
	if code, output := webCertificateTestRun(t, g, "list"); code != 0 || !strings.Contains(output, "last-known-good:inbound:node-vless") {
		t.Fatal("public inventory did not report protected recovery references")
	}
	if code, _ := webCertificateTestRun(t, g, "generate", "--id", "recovered-panel", "--name", "Overwrite", "--hosts", "localhost", "--panel"); code == 0 {
		t.Fatal("certificate ID was overwritten")
	}
	if webCertificateTestRead(t, store).Revision != after.Revision {
		t.Fatal("rejected overwrite advanced inventory revision")
	}
}

func TestWebCertificateCLIImportAndRebind(t *testing.T) {
	g, store := webCertificateTestState(t)
	record, err := statestore.GenerateTLSCertificate("source", "Source", []string{"localhost", "new.example.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "certificate.pem")
	keyPath := filepath.Join(directory, "private.key")
	if err := os.WriteFile(certificatePath, []byte(record.CertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(record.PrivateKeyPEM), 0600); err != nil {
		t.Fatal(err)
	}
	if code, output := webCertificateTestRun(t, g, "import", "--id", "imported", "--name", "Imported",
		"--certificate-file", certificatePath, "--private-key-file", keyPath, "--panel", "--hosts", "localhost"); code != 0 {
		t.Fatal("certificate import failed: " + output)
	}
	before := webCertificateTestRead(t, store)
	if code, output := webCertificateTestRun(t, g, "bind", "--id", "imported", "--hosts", "new.example.test"); code != 0 {
		t.Fatal("explicit host rebind failed: " + output)
	}
	bound := webCertificateTestRead(t, store)
	if bound.Revision != before.Revision+1 || len(bound.PanelHosts) != 1 || bound.PanelHosts[0] != "new.example.test" {
		t.Fatal("panel host and binding publication mismatch")
	}
	if code, _ := webCertificateTestRun(t, g, "bind", "--id", "imported", "--hosts", "uncovered.example.test"); code == 0 {
		t.Fatal("panel binding accepted an uncovered host")
	}
	if webCertificateTestRead(t, store).Revision != bound.Revision {
		t.Fatal("failed SAN check advanced inventory")
	}
	if code, output := webCertificateTestRun(t, g, "import", "--id", "public-trust", "--name", "Public trust",
		"--certificate-file", certificatePath); code != 0 {
		t.Fatal("public trust certificate import failed: " + output)
	}
	trust := webCertificateTestRead(t, store)
	if trust.Certificates["public-trust"].PrivateKeyPEM != "" {
		t.Fatal("public import invented a private key")
	}
	if code, _ := webCertificateTestRun(t, g, "bind", "--id", "public-trust"); code == 0 {
		t.Fatal("keyless certificate bound to panel")
	}
	if webCertificateTestRead(t, store).Revision != trust.Revision {
		t.Fatal("rejected keyless binding advanced inventory")
	}
	if err := os.WriteFile(keyPath, []byte("synthetic-secret-input"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := webCertificateTestRun(t, g, "import", "--id", "bad-key", "--name", "Bad key",
		"--certificate-file", certificatePath, "--private-key-file", keyPath); code == 0 {
		t.Fatal("invalid private key accepted")
	}
}

func TestWebCertificateCLIEnrolledMissingOrCorruptInventoryFailsClosed(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "corrupt", true: "missing"}[missing], func(t *testing.T) {
			g, store := webCertificateTestState(t)
			if code, _ := webCertificateTestRun(t, g, "generate", "--id", "first", "--name", "First", "--hosts", "localhost", "--panel"); code != 0 {
				t.Fatal("initial generation failed")
			}
			if missing {
				path, err := store.DiagnosticPath(statestore.TLSCertificates)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := store.Replace(statestore.TLSCertificates, []byte("synthetic-secret-input")); err != nil {
				t.Fatal(err)
			}
			if code, output := webCertificateTestRun(t, g, "generate", "--id", "recovery", "--name", "Recovery", "--hosts", "localhost", "--panel"); code == 0 || !strings.Contains(output, "web.certificate_unavailable") {
				t.Fatal("unavailable enrolled inventory was silently recreated")
			}
			if _, err := store.ReadTLSInventory(); !errors.Is(err, statestore.ErrTLSUnavailable) {
				t.Fatal("damaged state was replaced")
			}
		})
	}
}

func TestWebCertificateReferenceAndUnknownOutcomeHandling(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{{Kind: "node-vless", CertificateID: "missing"}}
	for _, pair := range [][2]configstore.Config{{cfg, {}}, {{}, cfg}} {
		if _, err := webCertificateReferences(pair[0], pair[1], &statestore.TLSInventory{Certificates: map[string]statestore.TLSCertificateRecord{}}); err == nil {
			t.Fatal("missing current or last-known-good reference accepted")
		}
	}
	var stdout, stderr bytes.Buffer
	if code := writeWebCertificateError(globals{json: true}, &stdout, &stderr,
		errors.Join(statestore.ErrCommitOutcomeUnknown, errors.New("synthetic-secret-input")), false); code == 0 {
		t.Fatal("uncertain commit was reported successful")
	}
	output := stdout.String() + stderr.String()
	if !strings.Contains(output, "web.certificate_commit_uncertain") || strings.Contains(output, "synthetic-secret-input") {
		t.Fatal("uncertain commit classification or redaction failed")
	}
}

func TestWebCertificateCLIExplicitReplaceRecoversExpiredProtocolReferences(t *testing.T) {
	g, store := webCertificateTestState(t)
	if code, output := webCertificateTestRun(t, g, "generate", "--id", "shared", "--name", "Shared",
		"--hosts", "localhost", "--panel"); code != 0 {
		t.Fatal("initial generation failed: " + output)
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg.XrayProfiles["transport"] = configstore.XrayProfile{ID: "transport", Kind: "vless",
		VLESS: &configstore.VLESSProfile{UUID: "b9c8a2a6-506d-4c38-a37a-99ef1bbcf341",
			Transport: "tcp", Security: "tls", ServerName: "localhost", CACertificateID: "shared"}}
	cfg.XrayProfiles["other-trust"] = configstore.XrayProfile{ID: "other-trust", Kind: "vless",
		VLESS: &configstore.VLESSProfile{UUID: "2e5e7673-358f-493f-aadb-813f594d338b",
			Transport: "tcp", Security: "tls", ServerName: "localhost", CACertificateID: "panel-default"}}
	cfg.Peers = []configstore.PeerConfig{{Name: "remote", NodeID: legacyNodeID("remote"),
		Addr: "localhost:2443", GatewayAddr: "localhost:2443", Direction: route.DirectionBidirectional,
		XrayProfileID: "transport", Enabled: true, RendrCapable: true}}
	cfg.NodeInbound = []configstore.InboundConfig{{Kind: "node-vless", Purpose: "node",
		Listen: "127.0.0.1:2443", Enabled: true, CertificateID: "shared"}}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	if err := configstore.SaveStoreLastKnownGood(store, cfg); err != nil {
		t.Fatal(err)
	}
	if compiled, err := xrayconfig.CompileWithCertificates(cfg, store); err != nil || len(compiled.Inbounds) != 1 {
		t.Fatal("initial protocol fixture did not compile")
	}
	inventory := webCertificateTestRead(t, store)
	inventory.Certificates["shared"] = webCertificateExpired(t, inventory.Certificates["shared"])
	payload, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(statestore.TLSCertificates, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := xrayconfig.CompileWithCertificates(cfg, store); err == nil {
		t.Fatal("expired protocol certificate compiled")
	}
	args := []string{"generate", "--id", "shared", "--name", "Renewed", "--hosts", "localhost"}
	if code, _ := webCertificateTestRun(t, g, args...); code == 0 {
		t.Fatal("implicit same-ID replacement accepted")
	}
	if webCertificateTestRead(t, store).Revision != inventory.Revision {
		t.Fatal("implicit replacement changed inventory")
	}
	lease, err := maintenancelease.Acquire(g.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if code, output := webCertificateTestRun(t, g, append(args, "--replace")...); code == 0 || !strings.Contains(output, "web.certificate_lease_unavailable") {
		_ = lease.Close()
		t.Fatal("replacement bypassed daemon lifetime lease")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if code, output := webCertificateTestRun(t, g, append(args, "--replace")...); code != 0 {
		t.Fatal("explicit protocol renewal failed: " + output)
	}
	after := webCertificateTestRead(t, store)
	if after.Revision != inventory.Revision+1 || after.Bindings["panel"] != "shared" {
		t.Fatal("same-ID replacement did not publish exactly one inventory transition")
	}
	for id, record := range inventory.Certificates {
		if id != "shared" && after.Certificates[id] != record {
			t.Fatal("replacement modified another certificate")
		}
	}
	current, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	lastGood, err := configstore.LoadStoreLastKnownGood(store)
	if err != nil {
		t.Fatal(err)
	}
	if current.Revision != cfg.Revision || lastGood.Revision != cfg.Revision {
		t.Fatal("certificate renewal changed a configuration revision")
	}
	for _, snapshot := range []configstore.Config{current, lastGood} {
		compiled, err := xrayconfig.CompileWithCertificates(snapshot, store)
		if err != nil || len(compiled.Inbounds) != 1 {
			t.Fatal("renewed certificate was not consumed by protocol compilation")
		}
		if info, err := compiled.Outbound.Info(); err != nil || info.EncodedBytes == 0 {
			t.Fatal("renewed trust certificate did not produce an outbound generation")
		}
	}
	if _, err := store.LoadTLSBinding("panel", "localhost"); err != nil {
		t.Fatal("shared panel binding did not recover")
	}

	publicPath := filepath.Join(t.TempDir(), "public-only.pem")
	if err := os.WriteFile(publicPath, []byte(after.Certificates["shared"].CertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := webCertificateTestRun(t, g, "import", "--id", "shared", "--name", "Invalid server replacement",
		"--certificate-file", publicPath, "--replace"); code == 0 {
		t.Fatal("public-only replacement broke a server usage")
	}
	if code, _ := webCertificateTestRun(t, g, "generate", "--id", "shared", "--name", "Wrong hosts",
		"--hosts", "wrong.example.test", "--replace"); code == 0 {
		t.Fatal("replacement stopped covering panel hosts")
	}
	unchanged := webCertificateTestRead(t, store)
	if unchanged.Revision != after.Revision || unchanged.Certificates["shared"] != after.Certificates["shared"] {
		t.Fatal("usage-invalid replacement wrote certificate state")
	}
}

func TestWebCertificateReplacementValidatesEachCurrentAndLastGoodUsage(t *testing.T) {
	record, err := statestore.GenerateTLSCertificate("protocol", "Protocol", []string{"localhost"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	inventory := &statestore.TLSInventory{Bindings: map[string]string{"panel": "another"},
		PanelHosts: []string{"localhost"}, Certificates: map[string]statestore.TLSCertificateRecord{"protocol": record}}
	public := record
	public.PrivateKeyPEM = ""
	inbound := configstore.DefaultConfig()
	inbound.NodeInbound = []configstore.InboundConfig{{Kind: "node-vless", CertificateID: "protocol"}}
	for _, pair := range [][2]configstore.Config{{inbound, {}}, {{}, inbound}} {
		if err := validateWebCertificateReplacement(public, pair[0], pair[1], inventory); err == nil {
			t.Fatal("keyless certificate accepted for a current or last-good inbound")
		}
	}
	trust := configstore.DefaultConfig()
	trust.XrayProfiles["trust"] = configstore.XrayProfile{ID: "trust", Kind: "vless",
		VLESS: &configstore.VLESSProfile{CACertificateID: "protocol"}}
	if err := validateWebCertificateReplacement(public, configstore.Config{}, trust, inventory); err != nil {
		t.Fatal("explicit public self-signed trust replacement was rejected")
	}
	signed := webCertificateNonSelfSigned(t, record)
	if err := statestore.ValidateTLSCertificate(signed); err != nil {
		t.Fatal("signed server test record is invalid")
	}
	for _, pair := range [][2]configstore.Config{{trust, {}}, {{}, trust}} {
		if err := validateWebCertificateReplacement(signed, pair[0], pair[1], inventory); err == nil {
			t.Fatal("non-anchor server certificate accepted for a current or last-good trust usage")
		}
	}
}

func webCertificateNonSelfSigned(t *testing.T, record statestore.TLSCertificateRecord) statestore.TLSCertificateRecord {
	t.Helper()
	issuer, err := statestore.GenerateTLSCertificate("issuer", "Issuer", []string{"issuer.example.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	leafBlock, _ := pem.Decode([]byte(record.CertificatePEM))
	issuerBlock, _ := pem.Decode([]byte(issuer.CertificatePEM))
	keyBlock, _ := pem.Decode([]byte(issuer.PrivateKeyPEM))
	if leafBlock == nil || issuerBlock == nil || keyBlock == nil {
		t.Fatal("test PEM decode failed")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(issuerBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	parent.IsCA = true
	parent.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, leaf.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	record.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return record
}

func webCertificateExpired(t *testing.T, record statestore.TLSCertificateRecord) statestore.TLSCertificateRecord {
	t.Helper()
	certBlock, _ := pem.Decode([]byte(record.CertificatePEM))
	keyBlock, _ := pem.Decode([]byte(record.PrivateKeyPEM))
	if certBlock == nil || keyBlock == nil {
		t.Fatal("test record PEM decode failed")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	keyValue, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := keyValue.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("test key type mismatch")
	}
	certificate.NotBefore = time.Now().Add(-48 * time.Hour)
	certificate.NotAfter = time.Now().Add(-24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	record.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return record
}
