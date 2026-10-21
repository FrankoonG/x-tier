package webbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func startAccountTestBridge(t *testing.T) *Server {
	t.Helper()
	upstream := newTestUpstream(t)
	store, err := statestore.Open(filepath.Join(t.TempDir(), "account-test.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := configstore.SaveStore(store, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(statestore.ControlToken, []byte(upstream.token+"\n")); err != nil {
		t.Fatal(err)
	}
	server, err := Start(context.Background(), Config{Addr: "127.0.0.1:0", ControlAddr: upstream.listener.Addr().String(), StateStore: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	registerBridgeTLS(t, server)
	return server
}

func accountTestRequest(t *testing.T, server *Server, method, path string, fields map[string]string) *http.Request {
	t.Helper()
	var payload []byte
	if fields != nil {
		payload, _ = json.Marshal(fields)
	}
	request := newBridgeRequest(t, server, method, path, payload)
	if fields != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func setupTestAccount(t *testing.T, server *Server, username, password string) {
	t.Helper()
	result := doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, AccountSetupPath,
		map[string]string{"username": username, "password": password}))
	if result.status != http.StatusCreated {
		t.Fatalf("setup status=%d body=%s", result.status, result.body)
	}
	assertNoBrowserAuthority(t, result)
	assertAccountWriteEnvelope(t, result)
}

func assertAccountWriteEnvelope(t *testing.T, result bridgeResult) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(result.body, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 3 || fields["api_version"] != float64(1) || fields["ok"] != true || fields["authenticated"] != false {
		t.Fatalf("account write response does not match the API contract: %s", result.body)
	}
}

func loginTestAccount(t *testing.T, server *Server, username, password string) (browserSession, bridgeResult) {
	t.Helper()
	result := doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
		map[string]string{"username": username, "password": password}))
	if result.status != http.StatusOK {
		t.Fatalf("login status=%d body=%s", result.status, result.body)
	}
	return browserSession{cookie: recoveredSessionCookie(t, result), csrf: result.header.Get(CSRFHeader)}, result
}

func TestAccountSetupLoginChangeAndRevocation(t *testing.T) {
	server := startAccountTestBridge(t)
	status := doBridgeRequest(t, accountTestRequest(t, server, http.MethodGet, AccountStatusPath, nil))
	if status.status != http.StatusOK || !bytes.Contains(status.body, []byte(`"setup_required":true`)) || !bytes.Contains(status.body, []byte(`"setup_allowed":true`)) {
		t.Fatalf("status=%d body=%s", status.status, status.body)
	}
	assertSessionError(t, doBridgeRequest(t, sessionRequest(t, server, http.MethodPost, credentialBody(t, "legacy-token"))), http.StatusBadRequest, "webbridge.body_invalid")
	setupTestAccount(t, server, "operator", "initial-password-123")
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, AccountSetupPath,
		map[string]string{"username": "attacker", "password": "attacker-password-123"})), http.StatusConflict, "webbridge.account_exists")
	first, firstResponse := loginTestAccount(t, server, "operator", "initial-password-123")
	second, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	if !first.cookie.HttpOnly || first.cookie.SameSite != http.SameSiteStrictMode || first.csrf == "" {
		t.Fatal("login lost cookie/proof constraints")
	}
	if bytes.Contains(firstResponse.body, []byte("password")) || bytes.Contains(firstResponse.body, []byte("operator")) {
		t.Fatal("session response leaked account")
	}
	change := accountTestRequest(t, server, http.MethodPut, AccountPath, map[string]string{
		"username": "renamed", "current_password": "initial-password-123", "password": "replacement-password-123",
	})
	authenticateBrowserRequest(change, first)
	result := doBridgeRequest(t, change)
	if result.status != http.StatusOK {
		t.Fatalf("change status=%d body=%s", result.status, result.body)
	}
	assertNoBrowserAuthority(t, result)
	assertAccountWriteEnvelope(t, result)
	for _, session := range []browserSession{first, second} {
		check := accountTestRequest(t, server, http.MethodGet, SessionPath, nil)
		authenticateBrowserRequest(check, session)
		assertSessionError(t, doBridgeRequest(t, check), http.StatusUnauthorized, "webbridge.session_invalid")
	}
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
		map[string]string{"username": "operator", "password": "initial-password-123"})), http.StatusUnauthorized, "webbridge.credential_invalid")
	loginTestAccount(t, server, "renamed", "replacement-password-123")
}

func TestAccountSetupRejectsRemoteClaims(t *testing.T) {
	server := startAccountTestBridge(t)
	for _, test := range []struct {
		remote  string
		trusted bool
	}{{"10.130.40.32:1234", true}, {"127.0.0.1:1234", false}, {"invalid", true}} {
		server.trustedWebOrigin = test.trusted
		request := accountTestRequest(t, server, http.MethodPost, AccountSetupPath, map[string]string{"username": "operator", "password": "initial-password-123"})
		request.RemoteAddr = test.remote
		request.URL.Scheme, request.URL.Host = "", ""
		request.TLS = &tls.ConnectionState{}
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("remote=%s trusted=%v status=%d", test.remote, test.trusted, recorder.Code)
		}
	}
	account, err := server.stateStore.ReadWebAccount()
	if err != nil || account != nil {
		t.Fatal("remote setup modified account state")
	}
}

func TestAccountRequestFences(t *testing.T) {
	server := startAccountTestBridge(t)
	for _, payload := range []string{
		`{"username":"a","username":"b","password":"initial-password-123"}`,
		`{"Username":"a","password":"initial-password-123"}`,
		`{"username":null,"password":"initial-password-123"}`,
		`{"username":"a","password":null}`,
		`{"username":"a","password":"initial-password-123","credential":"secret"}`,
		`{"username":"a","password":"initial-password-123"} {}`,
	} {
		request := newBridgeRequest(t, server, http.MethodPost, AccountSetupPath, []byte(payload))
		request.Header.Set("Content-Type", "application/json")
		assertSessionError(t, doBridgeRequest(t, request), http.StatusBadRequest, "webbridge.body_invalid")
	}
	for _, path := range []string{AccountSetupPath, AccountPath, AccountStatusPath} {
		method := http.MethodPost
		if path == AccountPath {
			method = http.MethodPut
		}
		if path == AccountStatusPath {
			method = http.MethodGet
		}
		query := accountTestRequest(t, server, method, path+"?ignored=1", nil)
		assertSessionError(t, doBridgeRequest(t, query), http.StatusBadRequest, "webbridge.request_target_invalid")
		origin := accountTestRequest(t, server, method, path, nil)
		origin.Header.Set("Origin", "https://attacker.invalid")
		assertSessionError(t, doBridgeRequest(t, origin), http.StatusForbidden, "webbridge.origin_forbidden")
	}
	request := newBridgeRequest(t, server, http.MethodPost, AccountSetupPath, []byte(strings.Repeat("x", maxSessionBodyBytes+1)))
	request.Header.Set("Content-Type", "application/json")
	assertSessionError(t, doBridgeRequest(t, request), http.StatusRequestEntityTooLarge, "webbridge.request_too_large")
}

func TestAccountConcurrentSetupHasOneWinner(t *testing.T) {
	server := startAccountTestBridge(t)
	var wait sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		request := accountTestRequest(t, server, http.MethodPost, AccountSetupPath, map[string]string{"username": "operator", "password": "initial-password-123"})
		wait.Add(1)
		go func() {
			defer wait.Done()
			response, err := clientForBridgeRequest(http.DefaultClient, request).Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	wait.Wait()
	close(statuses)
	winners := 0
	for status := range statuses {
		if status == http.StatusCreated {
			winners++
		} else if status != http.StatusConflict {
			t.Fatalf("loser status=%d", status)
		}
	}
	if winners != 1 {
		t.Fatalf("successful creations=%d", winners)
	}
}

func TestAccountChangeRequiresSessionProofAndCurrentPassword(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	fields := map[string]string{"username": "renamed", "current_password": "initial-password-123", "password": "replacement-password-123"}
	request := accountTestRequest(t, server, http.MethodPut, AccountPath, fields)
	assertSessionError(t, doBridgeRequest(t, request), http.StatusUnauthorized, "webbridge.session_invalid")
	request = accountTestRequest(t, server, http.MethodPut, AccountPath, fields)
	request.AddCookie(session.cookie)
	assertSessionError(t, doBridgeRequest(t, request), http.StatusForbidden, "webbridge.csrf_invalid")
	fields["current_password"] = "wrong-password-123"
	request = accountTestRequest(t, server, http.MethodPut, AccountPath, fields)
	authenticateBrowserRequest(request, session)
	assertSessionError(t, doBridgeRequest(t, request), http.StatusUnauthorized, "webbridge.credential_invalid")
	loginTestAccount(t, server, "operator", "initial-password-123")
}

func TestAccountLoginRateLimitAndMissingFileFailClosed(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	for range loginFailureLimit {
		assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
			map[string]string{"username": "unknown", "password": "incorrect-password-123"})), http.StatusUnauthorized, "webbridge.credential_invalid")
	}
	limited := doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
		map[string]string{"username": "operator", "password": "initial-password-123"}))
	assertSessionError(t, limited, http.StatusTooManyRequests, "webbridge.rate_limited")
	if limited.header.Get("Retry-After") == "" {
		t.Fatal("rate limit omitted retry interval")
	}
	path, _ := server.stateStore.DiagnosticPath(statestore.WebAccount)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodGet, AccountStatusPath, nil)), http.StatusServiceUnavailable, "webbridge.account_unavailable")
	check := accountTestRequest(t, server, http.MethodGet, SessionPath, nil)
	authenticateBrowserRequest(check, session)
	assertSessionError(t, doBridgeRequest(t, check), http.StatusServiceUnavailable, "webbridge.credential_unavailable")
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, AccountSetupPath,
		map[string]string{"username": "attacker", "password": "attacker-password-123"})), http.StatusServiceUnavailable, "webbridge.account_unavailable")
}

func TestAccountRotationCannotCommitStaleLogin(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	server.authMu.Lock()
	_, err := server.currentCredentialLocked()
	if err != nil {
		server.authMu.Unlock()
		t.Fatal(err)
	}
	session, csrf, expires, err := server.newSessionLocked(server.now().UTC())
	server.authMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := statestore.NewWebAccount("operator", "replacement-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := server.stateStore.ReplaceWebAccount(replacement); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := accountTestRequest(t, server, http.MethodPost, SessionPath, nil)
	committed, err := server.commitLogin(recorder, request, session, csrf, expires)
	if err != nil || committed {
		t.Fatal("stale account login was committed")
	}
	if recorder.Header().Get(CSRFHeader) != "" || len(recorder.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("stale login published authority")
	}
}

func TestAccountConcurrentChangesCannotOverwriteWinner(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	var wait sync.WaitGroup
	statuses := make(chan int, 2)
	for _, name := range []string{"first", "second"} {
		request := accountTestRequest(t, server, http.MethodPut, AccountPath, map[string]string{
			"username": name, "current_password": "initial-password-123", "password": "replacement-password-123",
		})
		authenticateBrowserRequest(request, session)
		wait.Add(1)
		go func() {
			defer wait.Done()
			response, err := clientForBridgeRequest(http.DefaultClient, request).Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	wait.Wait()
	close(statuses)
	winners := 0
	for status := range statuses {
		if status == http.StatusOK {
			winners++
		} else if status != http.StatusUnauthorized && status != http.StatusConflict {
			t.Fatalf("loser status=%d", status)
		}
	}
	if winners != 1 {
		t.Fatalf("account update winners=%d", winners)
	}
}

func TestAccountPasswordLimitAppliesToLoginAndCurrentPassword(t *testing.T) {
	server := startAccountTestBridge(t)
	password := strings.Repeat("x", 72)
	setupTestAccount(t, server, "operator", password)
	session, _ := loginTestAccount(t, server, "operator", password)
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
		map[string]string{"username": "operator", "password": password + "suffix"})), http.StatusUnauthorized, "webbridge.credential_invalid")
	request := accountTestRequest(t, server, http.MethodPut, AccountPath, map[string]string{
		"username": "renamed", "current_password": password + "suffix", "password": "replacement-password-123",
	})
	authenticateBrowserRequest(request, session)
	assertSessionError(t, doBridgeRequest(t, request), http.StatusUnauthorized, "webbridge.credential_invalid")
}

func TestAccountWorkIsBoundedWithoutBlockingSessionReads(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	server.accountWork <- struct{}{}
	server.accountWork <- struct{}{}
	defer func() { <-server.accountWork; <-server.accountWork }()
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodPost, SessionPath,
		map[string]string{"username": "operator", "password": "initial-password-123"})), http.StatusTooManyRequests, "webbridge.rate_limited")
	request := accountTestRequest(t, server, http.MethodGet, SessionPath, nil)
	authenticateBrowserRequest(request, session)
	if result := doBridgeRequest(t, request); result.status != http.StatusOK {
		t.Fatal("password work blocked authenticated session check")
	}
}

func TestAccountReadRequiresSessionProofAndDoesNotUseLoginQuota(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "initial-password-123")
	assertSessionError(t, doBridgeRequest(t, accountTestRequest(t, server, http.MethodGet, AccountPath, nil)), http.StatusUnauthorized, "webbridge.session_invalid")
	session, _ := loginTestAccount(t, server, "operator", "initial-password-123")
	request := accountTestRequest(t, server, http.MethodGet, AccountPath, nil)
	request.AddCookie(session.cookie)
	assertSessionError(t, doBridgeRequest(t, request), http.StatusForbidden, "webbridge.csrf_invalid")
	server.authMu.Lock()
	for range loginFailureLimit {
		server.recordLoginFailureLocked("127.0.0.1", server.now().UTC())
	}
	server.authMu.Unlock()
	request = accountTestRequest(t, server, http.MethodGet, AccountPath, nil)
	authenticateBrowserRequest(request, session)
	result := doBridgeRequest(t, request)
	if result.status != http.StatusOK {
		t.Fatalf("read failed: status=%d body=%s", result.status, result.body)
	}
	var fields map[string]any
	if err := json.Unmarshal(result.body, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 2 || fields["api_version"] != float64(1) || fields["username"] != "operator" {
		t.Fatal("account read did not expose exactly the public username")
	}
}
