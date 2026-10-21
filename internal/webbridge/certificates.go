package webbridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const CertificatesPath = "/v1/web/certificates"
const CertificateGeneratePath = CertificatesPath + "/generate"
const CertificateImportPath = CertificatesPath + "/import"
const CertificateBindingsPath = CertificatesPath + "/bindings"
const maxCertificateBodyBytes = 96 << 10

func isCertificatePath(path string) bool {
	return path == CertificatesPath || path == CertificateGeneratePath || path == CertificateImportPath || path == CertificateBindingsPath
}

type certificateRequest struct {
	Revision       *int64   `json:"revision"`
	DryRun         *bool    `json:"dry_run"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Domains        []string `json:"domains"`
	ValidDays      int      `json:"valid_days"`
	CertificatePEM string   `json:"certificate_pem"`
	PrivateKeyPEM  string   `json:"private_key_pem"`
	Usage          string   `json:"usage"`
	CertificateID  string   `json:"certificate_id"`
}

func decodeCertificateRequest(body []byte, path string) (certificateRequest, error) {
	allowed := map[string]bool{"revision": true, "dry_run": true, "id": true}
	switch path {
	case CertificateGeneratePath:
		for _, key := range []string{"name", "domains", "valid_days"} {
			allowed[key] = true
		}
	case CertificateImportPath:
		for _, key := range []string{"name", "certificate_pem", "private_key_pem"} {
			allowed[key] = true
		}
	case CertificateBindingsPath:
		delete(allowed, "id")
		allowed["usage"] = true
		allowed["certificate_id"] = true
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return certificateRequest{}, statestore.ErrTLSInvalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return certificateRequest{}, statestore.ErrTLSInvalid
		}
		key, ok := token.(string)
		if !ok || !allowed[key] || seen[key] {
			return certificateRequest{}, statestore.ErrTLSInvalid
		}
		seen[key] = true
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return certificateRequest{}, statestore.ErrTLSInvalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return certificateRequest{}, statestore.ErrTLSInvalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return certificateRequest{}, statestore.ErrTLSInvalid
	}
	var request certificateRequest
	if json.Unmarshal(body, &request) != nil || request.Revision == nil || *request.Revision < 0 || *request.Revision > 9007199254740990 || request.DryRun == nil {
		return certificateRequest{}, statestore.ErrTLSInvalid
	}
	return request, nil
}

func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	allowed := "POST"
	if r.URL.Path == CertificatesPath {
		allowed = "GET, DELETE"
	}
	if r.URL.Path == CertificateBindingsPath {
		allowed = "PUT"
	}
	validMethod := (allowed == "POST" && r.Method == http.MethodPost) || (allowed == "PUT" && r.Method == http.MethodPut) || (r.URL.Path == CertificatesPath && (r.Method == http.MethodGet || r.Method == http.MethodDelete))
	if !validMethod {
		w.Header().Set("Allow", allowed)
		writeSessionError(w, http.StatusMethodNotAllowed, "webbridge.method_not_allowed", "The method is not allowed.")
		return
	}
	if !s.tlsEnabled || s.stateStore == nil {
		writeSessionError(w, http.StatusForbidden, "webbridge.https_required", "HTTPS is required.")
		return
	}
	if r.Method == http.MethodGet {
		if code, message := s.readOriginFailure(r); code != "" {
			writeSessionError(w, http.StatusForbidden, code, message)
			return
		}
	} else if !s.validMutationOrigin(r) {
		writeSessionError(w, http.StatusForbidden, "webbridge.origin_forbidden", "The request origin is not allowed.")
		return
	}
	session, csrf, ok, err := s.uniqueValidSession(r)
	if err != nil {
		accountUnavailable(w)
		return
	}
	if !ok {
		writeSessionError(w, http.StatusUnauthorized, "webbridge.session_invalid", "Sign in to continue.")
		return
	}
	if !requestProofValid(r, csrf) {
		writeSessionError(w, http.StatusForbidden, "webbridge.csrf_invalid", "The session check failed.")
		return
	}
	if r.Method == http.MethodGet {
		if body, err := readBoundedBody(r.Body, 0); err != nil || len(body) != 0 {
			writeSessionError(w, http.StatusBadRequest, "webbridge.body_forbidden", "A request body is not allowed.")
			return
		}
		s.readCertificates(w, r, session, csrf)
		return
	}
	if !validJSONContentType(r.Header) {
		writeSessionError(w, http.StatusUnsupportedMediaType, "webbridge.content_type_invalid", "The request must contain JSON.")
		return
	}
	if r.ContentLength > maxCertificateBodyBytes {
		writeSessionError(w, http.StatusRequestEntityTooLarge, "webbridge.request_too_large", "The request is too large.")
		return
	}
	body, err := readBoundedBody(r.Body, maxCertificateBodyBytes)
	if err != nil {
		writeSessionError(w, http.StatusRequestEntityTooLarge, "webbridge.request_too_large", "The request is too large.")
		return
	}
	defer clearBytes(body)
	request, err := decodeCertificateRequest(body, r.URL.Path)
	if err != nil {
		certificateError(w, err)
		return
	}
	s.authMu.Lock()
	rateLimited := s.certificateRateLimitedLocked(loginSourceKey(r.RemoteAddr))
	s.authMu.Unlock()
	if rateLimited {
		accountRateLimited(w, 60)
		return
	}
	select {
	case s.certificateWork <- struct{}{}:
		defer func() { <-s.certificateWork }()
	default:
		accountRateLimited(w, 1)
		return
	}
	var record statestore.TLSCertificateRecord
	action := "delete"
	id := request.ID
	switch r.URL.Path {
	case CertificateGeneratePath:
		action = "generate"
		record, err = statestore.GenerateTLSCertificate(request.ID, request.Name, request.Domains, request.ValidDays)
	case CertificateImportPath:
		action = "import"
		record = statestore.TLSCertificateRecord{ID: request.ID, Name: request.Name, CertificatePEM: request.CertificatePEM, PrivateKeyPEM: request.PrivateKeyPEM}
		err = statestore.ValidateTLSCertificate(record)
	case CertificateBindingsPath:
		action = "bind"
		id = request.CertificateID
		if request.Usage != "panel" {
			err = statestore.ErrTLSInvalid
		}
	}
	if err != nil {
		certificateError(w, err)
		return
	}
	var updated *statestore.TLSInventory
	err = configstore.WithStoreLock(s.stateStore, func() error {
		current, lastGood, err := s.certificateConfigurations()
		if err != nil {
			return err
		}
		s.authMu.Lock()
		defer s.authMu.Unlock()
		if !s.certificateAuthorityLocked(session, csrf) {
			return errCertificateSessionChanged
		}
		updated, err = s.stateStore.UpdateTLSInventory(*request.Revision, *request.DryRun, func(inventory *statestore.TLSInventory) error {
			switch action {
			case "generate", "import":
				return inventory.AddCertificate(record)
			case "bind":
				return inventory.BindPanel(id)
			default:
				if len(configstore.CertificateReferences(current, id)) > 0 || len(configstore.CertificateReferences(lastGood, id)) > 0 {
					return statestore.ErrTLSInUse
				}
				return inventory.DeleteCertificate(id)
			}
		})
		return err
	})
	if err != nil {
		certificateError(w, err)
		return
	}
	result := map[string]any{"action": action, "id": id}
	if action == "bind" {
		result["usage"] = "panel"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"api_version": 1, "ok": true, "dry_run": *request.DryRun, "changed": true, "before_revision": *request.Revision, "after_revision": updated.Revision, "result": result})
}

var errCertificateSessionChanged = errors.New("certificate session changed")

func (s *Server) certificateAuthorityLocked(session, csrf string) bool {
	if _, err := s.currentCredentialLocked(); err != nil {
		return false
	}
	current, ok := s.verifySessionLocked(session, s.now().UTC())
	return ok && constantTimeStringEqual(current, csrf)
}

func (s *Server) certificateRateLimitedLocked(source string) bool {
	now := s.now().UTC()
	cutoff := now.Add(-time.Minute)
	for key, times := range s.certificateAttempts {
		remaining := times[:0]
		for _, when := range times {
			if when.After(cutoff) {
				remaining = append(remaining, when)
			}
		}
		if len(remaining) == 0 {
			delete(s.certificateAttempts, key)
		} else {
			s.certificateAttempts[key] = remaining
		}
	}
	if len(s.certificateAttempts[source]) >= 30 {
		return true
	}
	if _, exists := s.certificateAttempts[source]; !exists && len(s.certificateAttempts) >= 1024 {
		return true
	}
	s.certificateAttempts[source] = append(s.certificateAttempts[source], now)
	return false
}

func (s *Server) certificateConfigurations() (configstore.Config, configstore.Config, error) {
	current, err := configstore.LoadStoreExisting(s.stateStore)
	if err != nil {
		return configstore.Config{}, configstore.Config{}, statestore.ErrTLSUnavailable
	}
	lastGood, err := configstore.LoadStoreLastKnownGood(s.stateStore)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return configstore.Config{}, configstore.Config{}, statestore.ErrTLSUnavailable
	}
	return current, lastGood, nil
}

func (s *Server) readCertificates(w http.ResponseWriter, r *http.Request, session, csrf string) {
	var inventory *statestore.TLSInventory
	certificates := []statestore.PublicTLSCertificate{}
	err := configstore.WithStoreLock(s.stateStore, func() error {
		current, lastGood, err := s.certificateConfigurations()
		if err != nil {
			return err
		}
		s.authMu.Lock()
		defer s.authMu.Unlock()
		if !s.certificateAuthorityLocked(session, csrf) {
			return errCertificateSessionChanged
		}
		inventory, err = s.stateStore.ReadTLSInventory()
		if err != nil || inventory == nil {
			return statestore.ErrTLSUnavailable
		}
		ids := make([]string, 0, len(inventory.Certificates))
		for id := range inventory.Certificates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			public, err := statestore.TLSCertificateMetadata(inventory.Certificates[id])
			if err != nil {
				return err
			}
			if inventory.Bindings["panel"] == id {
				public.InUseBy = append(public.InUseBy, "panel")
			}
			public.InUseBy = append(public.InUseBy, configstore.CertificateReferences(current, id)...)
			for _, reference := range configstore.CertificateReferences(lastGood, id) {
				public.InUseBy = append(public.InUseBy, "last-known-good:"+reference)
			}
			certificates = append(certificates, public)
		}
		return nil
	})
	if err != nil {
		certificateError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"api_version": 1, "ok": true, "revision": inventory.Revision, "certificates": certificates, "bindings": inventory.Bindings, "panel_hosts": inventory.PanelHosts})
}

func certificateError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	code := "certificate_unavailable"
	message := "The certificate inventory is unavailable."
	switch {
	case errors.Is(err, statestore.ErrCommitOutcomeUnknown):
		code = "certificate_commit_uncertain"
		message = "The certificate change may have been applied. Reload the inventory before continuing."
	case errors.Is(err, statestore.ErrTLSInvalid):
		status = http.StatusBadRequest
		code = "certificate_invalid"
		message = "Check the certificate, matching key, validity, and host names."
	case errors.Is(err, statestore.ErrTLSExists):
		status = http.StatusConflict
		code = "certificate_exists"
		message = "Choose an unused certificate ID."
	case errors.Is(err, statestore.ErrTLSInUse):
		status = http.StatusConflict
		code = "certificate_in_use"
		message = "This certificate is still used by the panel, a protocol, or recovery configuration."
	case errors.Is(err, statestore.ErrTLSUnknown):
		status = http.StatusNotFound
		code = "certificate_unknown"
		message = "The certificate does not exist."
	case errors.Is(err, statestore.ErrTLSRevisionConflict):
		status = http.StatusConflict
		code = "certificate_revision_conflict"
		message = "Certificates changed. Reload and review again."
	case errors.Is(err, errCertificateSessionChanged):
		status = http.StatusUnauthorized
		code = "session_invalid"
		message = "Sign in to continue."
	}
	writeSessionError(w, status, "webbridge."+code, message)
}
