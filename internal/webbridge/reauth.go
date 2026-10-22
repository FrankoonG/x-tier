package webbridge

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// SessionReauthPath confirms the Web password again inside a live session.
// Routes declared ReauthRecentPassword (a join token in or out, 11 §13.2)
// need a confirmation within controlapi.ReauthWindow: a stolen session alone
// must not be enough to let another realm take this node, or to carry the
// realm key away.
const SessionReauthPath = "/v1/web/session/reauth"

// handleSessionReauth checks the password of the signed-in session and, if it
// matches, records the time on that session only. Failures count towards the
// sign-in rate limit of the source address.
func (s *Server) handleSessionReauth(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeSessionError(w, http.StatusBadRequest, "webbridge.request_target_invalid", "The request target is invalid.")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeSessionError(w, http.StatusMethodNotAllowed, "webbridge.method_not_allowed", "The method is not allowed.")
		return
	}
	if !s.validMutationOrigin(r) {
		writeSessionError(w, http.StatusForbidden, "webbridge.origin_forbidden", "The request origin is not allowed.")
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
	field := "credential"
	if s.stateStore != nil {
		field = "password"
	}
	fields, err := decodeAccountFields(body, field)
	if err != nil {
		writeSessionError(w, http.StatusBadRequest, "webbridge.body_invalid", "The request body is invalid.")
		return
	}
	defer clear(fields)
	session, ok := s.reauthSession(w, r)
	if !ok {
		return
	}
	if !s.acquireAccountWork(w) {
		return
	}
	defer func() { <-s.accountWork }()

	source := loginSourceKey(r.RemoteAddr)
	s.authMu.Lock()
	if retry := s.loginRetryAfterLocked(source, s.now().UTC()); retry > 0 {
		s.authMu.Unlock()
		accountRateLimited(w, retry)
		return
	}
	accepted, fingerprint, err := s.passwordAcceptedLocked(fields[field])
	s.authMu.Unlock()
	if err != nil {
		accountUnavailable(w)
		return
	}
	if fingerprint != nil {
		// The account check is slow; do it outside the lock and require the
		// account to be unchanged afterwards.
		accepted = fingerprint.accepts(fields[field])
	}

	s.authMu.Lock()
	defer s.authMu.Unlock()
	if fingerprint != nil {
		if current, err := s.stateStore.ReadWebAccount(); err != nil || current == nil || current.Fingerprint() != fingerprint.value {
			s.syncCredentialLocked([32]byte{})
			_, _ = s.currentCredentialLocked()
			writeSessionError(w, http.StatusConflict, "webbridge.session_changed", "The account changed. Sign in again.")
			return
		}
	}
	now := s.now().UTC()
	if !accepted {
		s.recordLoginFailureLocked(source, now)
		writeSessionError(w, http.StatusUnauthorized, "webbridge.credential_invalid", "The password was not accepted.")
		return
	}
	key := sha256.Sum256([]byte(session))
	record, live := s.sessions[key]
	if _, valid := s.verifySessionLocked(session, now); !valid || !live {
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return
	}
	delete(s.loginAttempts, source)
	record.reauthAt = now
	s.sessions[key] = record
	setResponseSecurityHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		APIVersion int       `json:"api_version"`
		OK         bool      `json:"ok"`
		ValidUntil time.Time `json:"valid_until"`
	}{APIVersion: controlapi.DomainAPIVersion, OK: true, ValidUntil: now.Add(controlapi.ReauthWindow)})
}

// reauthSession returns the request's one valid session after checking its
// CSRF proof, or writes the refusal.
func (s *Server) reauthSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	session, csrf, ok, err := s.uniqueValidSession(r)
	switch {
	case err != nil:
		writeSessionError(w, http.StatusServiceUnavailable, "webbridge.credential_unavailable", "The panel credential is unavailable.")
		return "", false
	case !ok:
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return "", false
	case !requestProofValid(r, csrf):
		writeSessionError(w, http.StatusForbidden, "webbridge.csrf_invalid", "The session check failed.")
		return "", false
	}
	return session, true
}

// accountCheck defers a slow account password check until the lock is
// released.
type accountCheck struct {
	value   [sha256.Size]byte
	accepts func(string) bool
}

// passwordAcceptedLocked checks a legacy panel credential at once, or returns
// the account check to run unlocked. Caller holds authMu.
func (s *Server) passwordAcceptedLocked(password string) (bool, *accountCheck, error) {
	if s.stateStore == nil {
		expected, err := s.currentCredentialLocked()
		if err != nil {
			return false, nil, err
		}
		expectedDigest := sha256.Sum256([]byte(expected))
		providedDigest := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(expectedDigest[:], providedDigest[:]) == 1, nil, nil
	}
	account, err := s.stateStore.ReadWebAccount()
	if err != nil {
		return false, nil, err
	}
	if account == nil {
		return false, nil, errors.New("webbridge: no account")
	}
	s.syncCredentialLocked(account.Fingerprint())
	return false, &accountCheck{value: account.Fingerprint(), accepts: account.AcceptsPassword}, nil
}

// recentlyReauthenticated reports whether the session confirmed the password
// within the window. Caller holds authMu.
func (s *Server) recentlyReauthenticatedLocked(session string, now time.Time) bool {
	record, ok := s.sessions[sha256.Sum256([]byte(session))]
	if !ok || record.reauthAt.IsZero() || record.reauthAt.After(now) {
		return false
	}
	return now.Sub(record.reauthAt) <= controlapi.ReauthWindow
}

// domainRouteDryRun reads the dry_run flag the control server will see. Both
// sides decode with encoding/json into the same field, so they agree on
// duplicate and differently cased keys; a body that does not decode is not
// a dry run.
func domainRouteDryRun(body []byte) bool {
	return !mutationMayApply(body)
}
