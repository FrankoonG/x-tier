package webbridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const AccountStatusPath = "/v1/web/account/status"
const AccountSetupPath = "/v1/web/account/setup"
const AccountPath = "/v1/web/account"

func isAccountPath(path string) bool {
	return path == AccountStatusPath || path == AccountSetupPath || path == AccountPath
}

func (s *Server) localAccountSetup(r *http.Request) bool {
	return s.trustedWebOrigin && net.ParseIP(loginSourceKey(r.RemoteAddr)).IsLoopback()
}

func (s *Server) handleWebAccount(w http.ResponseWriter, r *http.Request) {
	method := http.MethodPut
	if r.URL.Path == AccountStatusPath {
		method = http.MethodGet
	}
	if r.URL.Path == AccountSetupPath {
		method = http.MethodPost
	}
	allow := method
	if r.URL.Path == AccountPath {
		allow = "GET, PUT"
	}
	if r.Method != method && !(r.URL.Path == AccountPath && r.Method == http.MethodGet) {
		w.Header().Set("Allow", allow)
		writeSessionError(w, http.StatusMethodNotAllowed, "webbridge.method_not_allowed", "The method is not allowed.")
		return
	}
	if r.Method == http.MethodGet {
		if code, message := s.readOriginFailure(r); code != "" {
			writeSessionError(w, http.StatusForbidden, code, message)
			return
		}
		if body, err := readBoundedBody(r.Body, 0); err != nil || len(body) != 0 {
			writeSessionError(w, http.StatusBadRequest, "webbridge.body_forbidden", "A request body is not allowed.")
			return
		}
	} else if !s.validMutationOrigin(r) {
		writeSessionError(w, http.StatusForbidden, "webbridge.origin_forbidden", "The request origin is not allowed.")
		return
	}
	if s.stateStore == nil {
		accountUnavailable(w)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == AccountPath {
		s.handleAccountRead(w, r)
		return
	}
	if r.Method == http.MethodGet {
		account, err := s.stateStore.ReadWebAccount()
		if err != nil {
			accountUnavailable(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_version": controlapi.APIVersion, "setup_required": account == nil,
			"setup_allowed": account == nil && s.localAccountSetup(r),
		})
		return
	}
	if r.URL.Path == AccountSetupPath && !s.localAccountSetup(r) {
		writeSessionError(w, http.StatusForbidden, "webbridge.setup_forbidden", "Create the account on the daemon host.")
		return
	}
	if !validJSONContentType(r.Header) {
		writeSessionError(w, http.StatusUnsupportedMediaType, "webbridge.content_type_invalid", "The request must contain JSON.")
		return
	}
	if r.ContentLength > maxSessionBodyBytes {
		writeSessionError(w, http.StatusRequestEntityTooLarge, "webbridge.request_too_large", "The request is too large.")
		return
	}
	body, err := readBoundedBody(r.Body, maxSessionBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeSessionError(w, http.StatusRequestEntityTooLarge, "webbridge.request_too_large", "The request is too large.")
		} else {
			writeSessionError(w, http.StatusBadRequest, "webbridge.body_invalid", "The request body is invalid.")
		}
		return
	}
	defer clearBytes(body)
	keys := []string{"username", "password"}
	if r.URL.Path == AccountPath {
		keys = append(keys, "current_password")
	}
	fields, err := decodeAccountFields(body, keys...)
	if err != nil {
		writeSessionError(w, http.StatusBadRequest, "webbridge.body_invalid", "The request body is invalid.")
		return
	}
	defer clear(fields)
	if statestore.ValidateWebAccountInput(fields["username"], fields["password"]) != nil {
		writeSessionError(w, http.StatusBadRequest, "webbridge.account_invalid", "Use a valid username and a password of 12–72 UTF-8 bytes.")
		return
	}
	if !s.acquireAccountWork(w) {
		return
	}
	defer func() { <-s.accountWork }()

	// Check authority before spending work on a password hash. Repeat the
	// authority check after hashing so an older request cannot overwrite a
	// concurrent account change or restore a revoked session.
	s.authMu.Lock()
	current, allowed := s.accountWriteAllowedLocked(w, r)
	s.authMu.Unlock()
	if !allowed {
		return
	}
	if current != nil && !current.AcceptsPassword(fields["current_password"]) {
		s.authMu.Lock()
		s.recordLoginFailureLocked(loginSourceKey(r.RemoteAddr), s.now().UTC())
		s.authMu.Unlock()
		accountRejected(w)
		return
	}
	account, err := statestore.NewWebAccount(fields["username"], fields["password"])
	if err != nil {
		accountUnavailable(w)
		return
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	latest, allowed := s.accountWriteAllowedLocked(w, r)
	if !allowed {
		return
	}
	if (current == nil) != (latest == nil) || (current != nil && current.Fingerprint() != latest.Fingerprint()) {
		writeSessionError(w, http.StatusConflict, "webbridge.session_changed", "The account changed. Sign in again.")
		return
	}
	if current == nil {
		err = s.stateStore.CreateWebAccount(account)
	} else {
		err = s.stateStore.ReplaceWebAccount(account)
	}
	if err != nil {
		// Publication failure is not proof that nothing changed. Always revoke
		// sessions; the next read verifies the actual protected store state.
		s.syncCredentialLocked([32]byte{})
		_, _ = s.currentCredentialLocked()
		if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
			writeSessionError(w, http.StatusServiceUnavailable, "webbridge.account_commit_uncertain", "The account may have changed. Sign in again; if unavailable, recover it on the daemon host.")
		} else {
			accountUnavailable(w)
		}
		return
	}
	s.syncCredentialLocked(account.Fingerprint())
	status := http.StatusOK
	if current == nil {
		status = http.StatusCreated
	}
	// No cookie deletion: a delayed response must not erase a newer login in
	// another tab. Revocation and the caller dropping its proof end authority.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"api_version": controlapi.APIVersion, "ok": true, "authenticated": false,
	})
}

func (s *Server) handleAccountRead(w http.ResponseWriter, r *http.Request) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	_, csrf, valid, err := s.uniqueValidSessionLocked(r)
	if err != nil {
		accountUnavailable(w)
		return
	}
	if !valid {
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return
	}
	if !requestProofValid(r, csrf) {
		writeSessionError(w, http.StatusForbidden, "webbridge.csrf_invalid", "The session check failed.")
		return
	}
	account, err := s.stateStore.ReadWebAccount()
	if err != nil || account == nil {
		accountUnavailable(w)
		return
	}
	if account.Fingerprint() != s.credentialFingerprint {
		s.syncCredentialLocked(account.Fingerprint())
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"api_version": controlapi.APIVersion, "username": account.Username})
}

// Caller holds authMu; this does not hash a password or trust a body username.
func (s *Server) accountWriteAllowedLocked(w http.ResponseWriter, r *http.Request) (*statestore.WebAccountRecord, bool) {
	account, err := s.stateStore.ReadWebAccount()
	if err != nil {
		accountUnavailable(w)
		return nil, false
	}
	if retry := s.loginRetryAfterLocked(loginSourceKey(r.RemoteAddr), s.now().UTC()); retry > 0 {
		accountRateLimited(w, retry)
		return nil, false
	}
	if r.URL.Path == AccountSetupPath {
		if account != nil {
			writeSessionError(w, http.StatusConflict, "webbridge.account_exists", "The account is already configured.")
			return nil, false
		}
		return nil, true
	}
	if account == nil {
		accountUnavailable(w)
		return nil, false
	}
	s.syncCredentialLocked(account.Fingerprint())
	valid, proof := false, false
	seen := map[string]bool{}
	for _, cookie := range namedCookies(r, SessionCookieName) {
		if seen[cookie.Value] {
			continue
		}
		seen[cookie.Value] = true
		csrf, ok := s.verifySessionLocked(cookie.Value, s.now().UTC())
		if !ok {
			continue
		}
		if valid {
			writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
			return nil, false
		}
		valid, proof = true, requestProofValid(r, csrf)
	}
	if !valid {
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return nil, false
	}
	if !proof {
		writeSessionError(w, http.StatusForbidden, "webbridge.csrf_invalid", "The session check failed.")
		return nil, false
	}
	return account, true
}

func (s *Server) acquireAccountWork(w http.ResponseWriter) bool {
	select {
	case s.accountWork <- struct{}{}:
		return true
	default:
		accountRateLimited(w, 1)
		return false
	}
}

func (s *Server) handleAccountLogin(w http.ResponseWriter, r *http.Request, body []byte) {
	fields, err := decodeAccountFields(body, "username", "password")
	if err != nil {
		writeSessionError(w, http.StatusBadRequest, "webbridge.body_invalid", "The request body is invalid.")
		return
	}
	defer clear(fields)
	if !s.acquireAccountWork(w) {
		return
	}
	defer func() { <-s.accountWork }()
	source := loginSourceKey(r.RemoteAddr)
	s.authMu.Lock()
	account, err := s.stateStore.ReadWebAccount()
	if err != nil {
		s.authMu.Unlock()
		accountUnavailable(w)
		return
	}
	if retry := s.loginRetryAfterLocked(source, s.now().UTC()); retry > 0 {
		s.authMu.Unlock()
		accountRateLimited(w, retry)
		return
	}
	if account == nil {
		s.authMu.Unlock()
		accountRejected(w)
		return
	}
	s.syncCredentialLocked(account.Fingerprint())
	s.authMu.Unlock()
	passwordOK := account.AcceptsPassword(fields["password"])
	usernameOK := constantTimeStringEqual(account.Username, fields["username"])
	s.authMu.Lock()
	latest, err := s.stateStore.ReadWebAccount()
	if err != nil || latest == nil {
		s.authMu.Unlock()
		accountUnavailable(w)
		return
	}
	s.syncCredentialLocked(latest.Fingerprint())
	if account.Fingerprint() != latest.Fingerprint() {
		s.authMu.Unlock()
		writeSessionError(w, http.StatusConflict, "webbridge.session_changed", "The account changed during sign-in.")
		return
	}
	if !passwordOK || !usernameOK {
		s.recordLoginFailureLocked(source, s.now().UTC())
		s.authMu.Unlock()
		accountRejected(w)
		return
	}
	delete(s.loginAttempts, source)
	session, csrf, expires, err := s.newSessionLocked(s.now().UTC())
	s.authMu.Unlock()
	if err != nil {
		accountUnavailable(w)
		return
	}
	committed, err := s.commitLogin(w, r, session, csrf, expires)
	if err != nil {
		accountUnavailable(w)
		return
	}
	if !committed {
		writeSessionError(w, http.StatusConflict, "webbridge.session_changed", "The account changed during sign-in.")
	}
}

func decodeAccountFields(body []byte, keys ...string) (map[string]string, error) {
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("account body must be an object")
	}
	fields := map[string]string{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok || !allowed[key] {
			return nil, errors.New("account body has unknown or duplicate fields")
		}
		delete(allowed, key)
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		text, ok := value.(string)
		if !ok {
			return nil, errors.New("account fields must be strings")
		}
		fields[key] = text
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') || len(allowed) != 0 {
		return nil, errors.New("account body is incomplete")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("account body has trailing data")
	}
	return fields, nil
}

func accountUnavailable(w http.ResponseWriter) {
	writeSessionError(w, http.StatusServiceUnavailable, "webbridge.account_unavailable", "The account is unavailable. Recover it on the daemon host.")
}
func accountRejected(w http.ResponseWriter) {
	writeSessionError(w, http.StatusUnauthorized, "webbridge.credential_invalid", "The username or password was not accepted.")
}
func accountRateLimited(w http.ResponseWriter, retry int) {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeSessionError(w, http.StatusTooManyRequests, "webbridge.rate_limited", "Too many sign-in attempts.")
}
