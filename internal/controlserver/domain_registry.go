package controlserver

import (
	"io"
	"net/http"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// Feature files register their handlers here instead of growing the central
// switches in domain.go. Routes themselves are declared in controlapi.

// domainReadHandler serves a GET from one consistent configuration snapshot.
type domainReadHandler func(s *Server, cfg configstore.Config) (map[string]any, error)

// domainMutationDecoder decodes a configuration mutation. The returned
// mutation runs inside the normal CAS, dry-run and idempotency machinery.
type domainMutationDecoder func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error)

// domainActionHandler owns a whole request: non-mutating POST reads that need
// a body, and runtime actions that change daemon state but not configuration.
type domainActionHandler func(s *Server, w http.ResponseWriter, r *http.Request)

var (
	registeredDomainReads     = map[string]domainReadHandler{}
	registeredDomainMutations = map[string]domainMutationDecoder{}
	registeredDomainActions   = map[string]domainActionHandler{}
)

func domainRouteKey(method, path string) string { return method + " " + path }

func registerDomainRead(path string, handler domainReadHandler) {
	registeredDomainReads[path] = handler
}

func registerDomainMutation(method, path string, decoder domainMutationDecoder) {
	registeredDomainMutations[domainRouteKey(method, path)] = decoder
}

func registerDomainAction(method, path string, handler domainActionHandler) {
	registeredDomainActions[domainRouteKey(method, path)] = handler
}

// decodeMutation is the common decoder for feature mutations whose request
// embeds DomainMutationRequest.
func decodeMutation[T any](body io.ReadCloser, meta func(*T) controlapi.DomainMutationRequest, build func(T) domainMutation) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
	var request T
	raw, err := decodeDomainBody(body, &request)
	if err != nil {
		return controlapi.DomainMutationRequest{}, nil, nil, err
	}
	return meta(&request), raw, build(request), nil
}

// decodeIDRead decodes and version-checks a per-item read body.
func decodeIDRead(body io.ReadCloser) (controlapi.DomainIDRequest, error) {
	var request controlapi.DomainIDRequest
	if _, err := decodeDomainBody(body, &request); err != nil {
		return request, err
	}
	return request, validateDomainVersion(request.APIVersion)
}

// domainRuntimeReadTimeout bounds daemon runtime reads made for the panel.
const domainRuntimeReadTimeout = 10 * time.Second

// runtimeActionResult reports a runtime action (daemon state, not
// configuration). It carries the unchanged configuration revision as both
// before_revision and after_revision so clients can keep their staleness
// checks; the panel recognises runtime-action paths and does not expect a
// revision transition.
func (s *Server) runtimeActionResult(dryRun bool, payload map[string]any) domainResult {
	cfg, err := s.loadDomainConfig()
	if err != nil {
		return domainMutationErrorResultWithOutcome(err, 0, dryRun, controlapi.MutationOutcomeIndeterminate, nil)
	}
	return domainMutationJSONResult(dryRun, map[string]any{
		"ok": true, "dry_run": dryRun, "changed": !dryRun,
		"before_revision": cfg.Revision, "after_revision": cfg.Revision,
		"result": payload,
	})
}
