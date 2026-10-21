package webbridge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func certificateTestRequest(t *testing.T, server *Server, session browserSession, method, path string, body map[string]any) *http.Request {
	t.Helper()
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	request := newBridgeRequest(t, server, method, path, payload)
	authenticateBrowserRequest(request, session)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func TestTLSBridgeRequiresHTTPSAndSecureCookies(t *testing.T) {
	server := startAccountTestBridge(t)
	transport, _ := testTLSClients.Load(server.Addr())
	clientTLS := transport.(*http.Transport).TLSClientConfig.Clone()
	connection, err := tls.Dial("tcp", server.Addr(), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	state := connection.ConnectionState()
	_ = connection.Close()
	if state.Version < tls.VersionTLS12 {
		t.Fatal("bridge negotiated obsolete TLS")
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if err := state.PeerCertificates[0].VerifyHostname(host); err != nil {
			t.Fatal("bootstrap SAN missing")
		}
	}
	obsolete := clientTLS.Clone()
	obsolete.MinVersion = tls.VersionTLS10
	obsolete.MaxVersion = tls.VersionTLS11
	if connection, err := tls.Dial("tcp", server.Addr(), obsolete); err == nil {
		connection.Close()
		t.Fatal("bridge accepted TLS 1.1")
	}
	request, _ := http.NewRequest(http.MethodPost, "http://"+server.Addr()+AccountSetupPath, strings.NewReader(`{"username":"attacker","password":"attacker-password-123"}`))
	request.Header.Set("Origin", "http://"+server.Addr())
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err == nil {
		defer response.Body.Close()
		if response.StatusCode < 400 || len(response.Cookies()) != 0 {
			t.Fatal("plaintext HTTP obtained authority")
		}
	}
	account, err := server.stateStore.ReadWebAccount()
	if err != nil || account != nil {
		t.Fatal("plaintext request modified the account")
	}
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	if !session.cookie.Secure || !session.cookie.HttpOnly || session.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("HTTPS session cookie lost security attributes")
	}
}

func TestCertificateAPIPreviewCASMetadataAndHotReload(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	initial, err := server.stateStore.ReadTLSInventory()
	if err != nil {
		t.Fatal(err)
	}
	operation := map[string]any{"revision": initial.Revision, "dry_run": true, "id": "next-panel", "name": "Next panel", "domains": initial.PanelHosts, "valid_days": 30}
	preview := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPost, CertificateGeneratePath, operation))
	if preview.status != http.StatusOK {
		t.Fatalf("preview=%d %s", preview.status, preview.body)
	}
	var transition map[string]any
	if json.Unmarshal(preview.body, &transition) != nil || transition["ok"] != true || transition["dry_run"] != true || transition["before_revision"] != float64(0) || transition["after_revision"] != float64(1) {
		t.Fatal("certificate preview envelope invalid")
	}
	current, _ := server.stateStore.ReadTLSInventory()
	if current.Revision != 0 || len(current.Certificates) != 1 {
		t.Fatal("certificate preview persisted")
	}
	operation["dry_run"] = false
	created := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPost, CertificateGeneratePath, operation))
	if created.status != http.StatusOK {
		t.Fatalf("create=%d %s", created.status, created.body)
	}
	assertSessionError(t, doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPost, CertificateGeneratePath, operation)), http.StatusConflict, "webbridge.certificate_revision_conflict")
	list := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodGet, CertificatesPath, nil))
	if list.status != http.StatusOK || bytes.Contains(list.body, []byte("PRIVATE KEY")) || bytes.Contains(list.body, []byte("private_key_pem")) {
		t.Fatal("certificate list failed or exposed a private key")
	}
	if !bytes.Contains(list.body, []byte(`"has_private_key":true`)) || !bytes.Contains(list.body, []byte(`"certificate_pem"`)) {
		t.Fatal("public certificate metadata missing")
	}
	assertSessionError(t, doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodDelete, CertificatesPath, map[string]any{"revision": 1, "dry_run": false, "id": "panel-default"})), http.StatusConflict, "webbridge.certificate_in_use")
	bind := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPut, CertificateBindingsPath, map[string]any{"revision": 1, "dry_run": false, "usage": "panel", "certificate_id": "next-panel"}))
	if bind.status != http.StatusOK {
		t.Fatalf("binding=%d %s", bind.status, bind.body)
	}
	current, _ = server.stateStore.ReadTLSInventory()
	newRecord := current.Certificates["next-panel"]
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(newRecord.CertificatePEM)) {
		t.Fatal("new public cert invalid")
	}
	connection, err := tls.Dial("tcp", server.Addr(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal("new TLS handshake did not use new binding")
	}
	newState := connection.ConnectionState()
	connection.Close()
	public, _ := statestore.TLSRecordForServer(newRecord, nil)
	if !newState.PeerCertificates[0].Equal(public.Leaf) {
		t.Fatal("hot reload returned old cert")
	}
	registerBridgeTLS(t, server)
	check := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodGet, SessionPath, nil))
	if check.status != http.StatusOK {
		t.Fatal("certificate binding revoked login unexpectedly")
	}
	deleted := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodDelete, CertificatesPath, map[string]any{"revision": 2, "dry_run": false, "id": "panel-default"}))
	if deleted.status != http.StatusOK {
		t.Fatal("unused former panel cert could not be deleted")
	}
}

func TestCertificateAPIImportAndAuthorityFences(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	anonymous := newBridgeRequest(t, server, http.MethodGet, CertificatesPath, nil)
	assertSessionError(t, doBridgeRequest(t, anonymous), http.StatusUnauthorized, "webbridge.session_invalid")
	missingProof := certificateTestRequest(t, server, session, http.MethodGet, CertificatesPath, nil)
	missingProof.Header.Del(CSRFHeader)
	assertSessionError(t, doBridgeRequest(t, missingProof), http.StatusForbidden, "webbridge.csrf_invalid")
	query := certificateTestRequest(t, server, session, http.MethodGet, CertificatesPath+"?ignored=1", nil)
	assertSessionError(t, doBridgeRequest(t, query), http.StatusBadRequest, "webbridge.request_target_invalid")
	foreign := certificateTestRequest(t, server, session, http.MethodGet, CertificatesPath, nil)
	foreign.Host = "attacker.invalid"
	assertSessionError(t, doBridgeRequest(t, foreign), http.StatusForbidden, "webbridge.host_forbidden")
	malformed := newBridgeRequest(t, server, http.MethodPost, CertificateImportPath, []byte(`{"revision":0,"revision":0,"dry_run":false,"id":"duplicate"}`))
	authenticateBrowserRequest(malformed, session)
	malformed.Header.Set("Content-Type", "application/json")
	assertSessionError(t, doBridgeRequest(t, malformed), http.StatusBadRequest, "webbridge.certificate_invalid")
	record, err := statestore.GenerateTLSCertificate("public-anchor", "Public anchor", []string{"peer.example"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	importBody := map[string]any{"revision": 0, "dry_run": false, "id": record.ID, "name": record.Name, "certificate_pem": record.CertificatePEM, "private_key_pem": ""}
	result := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPost, CertificateImportPath, importBody))
	if result.status != http.StatusOK {
		t.Fatalf("public-only import=%d %s", result.status, result.body)
	}
	assertSessionError(t, doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPut, CertificateBindingsPath, map[string]any{"revision": 1, "dry_run": false, "usage": "panel", "certificate_id": record.ID})), http.StatusBadRequest, "webbridge.certificate_invalid")
	assertSessionError(t, doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodPut, CertificateBindingsPath, map[string]any{"revision": 1, "dry_run": false, "usage": "inbound:node-vless", "certificate_id": record.ID})), http.StatusBadRequest, "webbridge.certificate_invalid")
	if _, err := server.stateStore.LoadTrustAnchors(record.ID); err != nil {
		t.Fatal("public-only cert not usable for protocol trust")
	}
}

func TestCertificateDeleteChecksCurrentAndRecoveryReferences(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	record, err := statestore.GenerateTLSCertificate("protocol-cert", "Protocol certificate", []string{"localhost"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.stateStore.UpdateTLSInventory(0, false, func(inventory *statestore.TLSInventory) error { return inventory.AddCertificate(record) })
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{{Kind: "node-vless", Listen: "127.0.0.1:23456", Enabled: false, CertificateID: record.ID}}
	payload, _ := json.Marshal(cfg)
	if err := server.stateStore.ReplaceConfig(payload); err != nil {
		t.Fatal(err)
	}
	deleteRequest := func() *http.Request {
		return certificateTestRequest(t, server, session, http.MethodDelete, CertificatesPath, map[string]any{"revision": 1, "dry_run": false, "id": record.ID})
	}
	assertSessionError(t, doBridgeRequest(t, deleteRequest()), http.StatusConflict, "webbridge.certificate_in_use")
	if err := server.stateStore.Replace(statestore.LastKnownGood, payload); err != nil {
		t.Fatal(err)
	}
	active, _ := json.Marshal(configstore.DefaultConfig())
	if err := server.stateStore.ReplaceConfig(active); err != nil {
		t.Fatal(err)
	}
	assertSessionError(t, doBridgeRequest(t, deleteRequest()), http.StatusConflict, "webbridge.certificate_in_use")
	list := doBridgeRequest(t, certificateTestRequest(t, server, session, http.MethodGet, CertificatesPath, nil))
	if !bytes.Contains(list.body, []byte("last-known-good:inbound:node-vless")) {
		t.Fatalf("recovery usage missing: %s", list.body)
	}
}

func TestTLSBridgeRejectsCertificateSANAsImplicitHostPermission(t *testing.T) {
	server := startAccountTestBridge(t)
	transport, _ := testTLSClients.Load(server.Addr())
	clientTLS := transport.(*http.Transport).TLSClientConfig.Clone()
	clientTLS.ServerName = "not-allowed.example"
	if conn, err := tls.Dial("tcp", server.Addr(), clientTLS); err == nil {
		conn.Close()
		t.Fatal("unlisted SNI accepted")
	}
	// A normal hostname alias is allowed only with the matching HTTPS Origin.
	request := newBridgeRequest(t, server, http.MethodGet, AccountStatusPath, nil)
	_, port, _ := net.SplitHostPort(server.Addr())
	request.Host = net.JoinHostPort("localhost", port)
	request.Header.Set("Origin", "https://"+request.Host)
	result := doBridgeRequest(t, request)
	if result.status != http.StatusOK {
		t.Fatalf("explicit localhost alias rejected: %d %s", result.status, result.body)
	}
	request = newBridgeRequest(t, server, http.MethodGet, AccountStatusPath, nil)
	request.Header.Set("Origin", "http://"+server.Addr())
	assertSessionError(t, doBridgeRequest(t, request), http.StatusForbidden, "webbridge.origin_forbidden")
}
