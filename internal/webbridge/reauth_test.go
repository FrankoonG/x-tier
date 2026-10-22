package webbridge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func reauthRequest(t *testing.T, server *Server, session browserSession, fields map[string]string) *http.Request {
	t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	request := newBridgeRequest(t, server, http.MethodPost, SessionReauthPath, body)
	request.Header.Set("Content-Type", "application/json")
	authenticateBrowserRequest(request, session)
	return request
}

func TestReauthConfirmsTheAccountPasswordForOneSession(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "correct horse battery")
	first, _ := loginTestAccount(t, server, "operator", "correct horse battery")
	second, _ := loginTestAccount(t, server, "operator", "correct horse battery")

	wrong := doBridgeRequest(t, reauthRequest(t, server, first, map[string]string{"password": "not the password"}))
	assertSessionError(t, wrong, http.StatusUnauthorized, "webbridge.credential_invalid")
	if server.sessionReauthenticated(first) {
		t.Fatal("a wrong password confirmed the session")
	}
	badField := doBridgeRequest(t, reauthRequest(t, server, first, map[string]string{"credential": "correct horse battery"}))
	assertSessionError(t, badField, http.StatusBadRequest, "webbridge.body_invalid")
	noSession := reauthRequest(t, server, first, map[string]string{"password": "correct horse battery"})
	noSession.Header.Del("Cookie")
	assertSessionError(t, doBridgeRequest(t, noSession), http.StatusUnauthorized, "webbridge.session_invalid")

	ok := doBridgeRequest(t, reauthRequest(t, server, first, map[string]string{"password": "correct horse battery"}))
	if ok.status != http.StatusOK {
		t.Fatalf("reauth=%d %s", ok.status, ok.body)
	}
	if len(ok.cookies) != 0 {
		t.Fatal("re-authentication replaced the session")
	}
	if !server.sessionReauthenticated(first) || server.sessionReauthenticated(second) {
		t.Fatal("the confirmation was not bound to the session that made it")
	}
	start := time.Now()
	server.authMu.Lock()
	server.now = func() time.Time { return start.Add(controlapi.ReauthWindow + time.Minute) }
	server.authMu.Unlock()
	if server.sessionReauthenticated(first) {
		t.Fatal("a confirmation outlived the window")
	}
}

func TestReauthFailuresShareTheSignInRateLimit(t *testing.T) {
	server := startAccountTestBridge(t)
	setupTestAccount(t, server, "operator", "correct horse battery")
	session, _ := loginTestAccount(t, server, "operator", "correct horse battery")
	for range loginFailureLimit {
		result := doBridgeRequest(t, reauthRequest(t, server, session, map[string]string{"password": "guess guess guess"}))
		assertSessionError(t, result, http.StatusUnauthorized, "webbridge.credential_invalid")
	}
	limited := doBridgeRequest(t, reauthRequest(t, server, session, map[string]string{"password": "correct horse battery"}))
	assertSessionError(t, limited, http.StatusTooManyRequests, "webbridge.rate_limited")
	if server.sessionReauthenticated(session) {
		t.Fatal("a rate-limited source confirmed its session")
	}
}

// The bridge refuses a reauth route before it reaches the daemon unless the
// session confirmed its password recently; only the preview of a request
// secret goes through without one.
func TestReauthRoutesNeedARecentConfirmation(t *testing.T) {
	upstream := newTestUpstream(t)
	server := startTestBridge(t, upstream)
	session, _ := bootstrapSession(t, server)
	join := controlapi.DomainRoute{Path: "/v1/domain/test-join", Method: http.MethodPost, Mutating: true, Secret: controlapi.SecretRequest, Reauth: controlapi.ReauthRecentPassword, Remote: controlapi.RemoteDenied}
	token := controlapi.DomainRoute{Path: "/v1/domain/test-token", Method: http.MethodPost, Secret: controlapi.SecretResponse, Reauth: controlapi.ReauthRecentPassword, Remote: controlapi.RemoteDenied}
	call := func(route controlapi.DomainRoute, dryRun bool) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"api_version": 1, "revision": 0, "dry_run": dryRun, "request_id": "0123456789abcdef0123456789abcdef", "token": "XTJ1-TEST"})
		request := newBridgeRequest(t, server, http.MethodPost, route.Path, body)
		request.Header.Set("Content-Type", "application/json")
		authenticateBrowserRequest(request, session)
		recorder := httptest.NewRecorder()
		server.handleDomainAction(recorder, request, route, session.cookie.Value, session.csrf)
		return recorder
	}
	expectRefused := func(label string, recorder *httptest.ResponseRecorder) {
		t.Helper()
		var failure controlapi.DomainError
		if err := json.Unmarshal(recorder.Body.Bytes(), &failure); err != nil || recorder.Code != http.StatusForbidden || failure.ErrorCode != "webbridge.reauth_required" {
			t.Fatalf("%s=%d %s", label, recorder.Code, recorder.Body.Bytes())
		}
		if recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s response may be stored", label)
		}
	}
	before := upstream.requests.Load()
	expectRefused("join without a password", call(join, false))
	expectRefused("token without a password", call(token, false))
	expectRefused("token dry run without a password", call(token, true))
	if upstream.requests.Load() != before {
		t.Fatal("a refused reauth route reached the daemon")
	}
	if recorder := call(join, true); recorder.Code == http.StatusForbidden {
		t.Fatalf("join preview was refused: %s", recorder.Body.Bytes())
	}
	if upstream.requests.Load() != before+1 {
		t.Fatal("the join preview did not reach the daemon")
	}

	confirm := doBridgeRequest(t, reauthRequest(t, server, session, map[string]string{"credential": mustCredential(t, server)}))
	if confirm.status != http.StatusOK {
		t.Fatalf("reauth=%d %s", confirm.status, confirm.body)
	}
	if recorder := call(join, false); recorder.Code == http.StatusForbidden {
		t.Fatalf("confirmed join was refused: %s", recorder.Body.Bytes())
	}
	if recorder := call(token, false); recorder.Code == http.StatusForbidden {
		t.Fatalf("confirmed token export was refused: %s", recorder.Body.Bytes())
	}
	if upstream.requests.Load() != before+3 {
		t.Fatal("confirmed reauth routes did not reach the daemon")
	}
}

func TestBridgeRefusesRequestsForAnotherNode(t *testing.T) {
	upstream := newTestUpstream(t)
	server := startTestBridge(t, upstream)
	session, _ := bootstrapSession(t, server)
	before := upstream.requests.Load()
	for _, tc := range []struct {
		path   string
		status int
		code   string
	}{
		{controlapi.DomainIdentityPath, http.StatusForbidden, "webbridge.remote_forbidden"},
		{controlapi.DomainLocalPath, http.StatusNotImplemented, "webbridge.remote_unavailable"},
	} {
		request := newBridgeRequest(t, server, http.MethodGet, tc.path, nil)
		authenticateBrowserRequest(request, session)
		request.Header.Set(controlapi.TargetNodeHeader, "node-elsewhere")
		assertSessionError(t, doBridgeRequest(t, request), tc.status, tc.code)
	}
	if upstream.requests.Load() != before {
		t.Fatal("a request for another node reached this node's daemon")
	}
}

func (s *Server) sessionReauthenticated(session browserSession) bool {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	return s.recentlyReauthenticatedLocked(session.cookie.Value, s.now().UTC())
}

func mustCredential(t *testing.T, server *Server) string {
	t.Helper()
	credential, err := server.readCredential()
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func TestRealmSecretRoutesNeedAPasswordThroughTheBridge(t *testing.T) {
	upstream := newTestUpstream(t)
	server := startTestBridge(t, upstream)
	session, _ := bootstrapSession(t, server)
	before := upstream.requests.Load()
	for _, path := range []string{controlapi.DomainRealmTokenPath, controlapi.DomainRealmJoinPath} {
		body, _ := json.Marshal(map[string]any{"api_version": 1, "revision": 0, "request_id": "0123456789abcdef0123456789abcdef", "realm": "x"})
		request := newBridgeRequest(t, server, http.MethodPost, path, body)
		request.Header.Set("Content-Type", "application/json")
		authenticateBrowserRequest(request, session)
		result := doBridgeRequest(t, request)
		var failure controlapi.DomainError
		if err := json.Unmarshal(result.body, &failure); err != nil || result.status != http.StatusForbidden || failure.ErrorCode != "webbridge.reauth_required" {
			t.Fatalf("%s=%d %s", path, result.status, result.body)
		}
	}
	if upstream.requests.Load() != before {
		t.Fatal("a realm secret route reached the daemon without a password")
	}
}
