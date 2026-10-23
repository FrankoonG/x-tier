package controlserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// Remote full control (11 §14, 14 WP2.10). On the calling node a domain
// request with X-Xtier-Target-Node goes to the target over the realm
// channel instead of running here: only routes declared Remote, and only to
// a node the realm service finds full_control over. On the target the
// request arrives through ServeRemoteControl with the principal Xray
// authenticated; the target refuses every route that is not Remote and every
// request addressed onward, then runs it exactly as a local request, with
// its own revision checks, idempotency and mutation gates. Remote request
// IDs are kept apart from local ones and from other realms'.

// RemoteControlRuntime forwards a request to another node (realmsync.Service
// implements it).
type RemoteControlRuntime interface {
	RemoteControl(ctx context.Context, target identity.NodeID, request realmsync.ControlRequest) (realmsync.ControlResponse, error)
}

// realmServiceProvider is a status provider that runs the realm service
// (the daemon). Realms returns nil while the service is not running.
type realmServiceProvider interface {
	Realms() *realmsync.Service
}

// remoteForwardBudget bounds forwarding one request, inside the control
// server's own write budget so a late answer still reaches the client as an
// outcome.
const remoteForwardBudget = controlapi.ControlServerWriteBudget - 3*time.Second

// remoteAuditCapacity bounds the target's record of remote requests.
const remoteAuditCapacity = 128

func (s *Server) remoteControlRuntime() RemoteControlRuntime {
	switch provider := s.status.(type) {
	case RemoteControlRuntime:
		return provider
	case realmServiceProvider:
		if service := provider.Realms(); service != nil {
			return service
		}
	}
	return nil
}

func remoteFailure(code string, err error) domainFailure {
	return domainFailure{code: code, err: err}
}

// forwardRemote sends a request addressed to another node there and answers
// with what the target answered. Nothing runs here.
func (s *Server) forwardRemote(w http.ResponseWriter, r *http.Request, route controlapi.DomainRoute) {
	if !route.RemoteCallable() {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.remote_forbidden", errors.New("this route cannot be called on another node")), http.StatusForbidden))
		return
	}
	target, _, err := controlapi.ParseTargetNode(r.Header.Values(controlapi.TargetNodeHeader))
	if err != nil {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.remote_target_invalid", errors.New("the target node is not a node ID")), http.StatusBadRequest))
		return
	}
	body, err := readBoundedRequestBody(r.Body, maxRequestBodyBytes)
	if err != nil {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.request_too_large", errors.New("the request is too large")), http.StatusRequestEntityTooLarge))
		return
	}
	runtime := s.remoteControlRuntime()
	if runtime == nil {
		writeDomainResult(w, remoteErrorResult(route, body, realmsync.ErrClosed))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), remoteForwardBudget)
	defer cancel()
	response, err := runtime.RemoteControl(ctx, target, realmsync.ControlRequest{
		Method: r.Method, Path: r.URL.Path, ContentType: r.Header.Get("Content-Type"), Body: body,
	})
	if err == nil && (response.Status < 200 || response.Status > 599 || !json.Valid(response.Body)) {
		err = realmsync.ErrControlOutcomeUnknown
	}
	if err != nil {
		writeDomainResult(w, remoteErrorResult(route, body, err))
		return
	}
	writeDomainResult(w, domainResult{status: response.Status, body: response.Body})
}

// remoteErrorResult answers a forward that did not produce the target's
// answer. A mutation that was never sent is not applied; one that may have
// reached the target has an unknown outcome and must be read back.
func remoteErrorResult(route controlapi.DomainRoute, body []byte, err error) domainResult {
	status, failure, delivered := http.StatusBadGateway, remoteFailure("domain.remote_outcome_unknown", errors.New("the target node's answer was lost")), true
	switch {
	case errors.Is(err, realmsync.ErrControlSelf):
		status, failure, delivered = http.StatusBadRequest, remoteFailure("domain.remote_target_self", errors.New("the target is this node")), false
	case errors.Is(err, realmsync.ErrNotFullControl):
		status, failure, delivered = http.StatusForbidden, remoteFailure("domain.remote_target_forbidden", errors.New("this node does not have full control of the target")), false
	case errors.Is(err, realmsync.ErrControlRequest):
		status, failure, delivered = http.StatusBadRequest, remoteFailure("domain.remote_request_invalid", errors.New("the request cannot be sent to another node")), false
	case errors.Is(err, realmsync.ErrUnreachable), errors.Is(err, realmsync.ErrDial):
		status, failure, delivered = http.StatusBadGateway, remoteFailure("domain.remote_unreachable", errors.New("the target node could not be reached")), false
	case errors.Is(err, realmsync.ErrClosed):
		status, failure, delivered = http.StatusServiceUnavailable, remoteFailure("domain.remote_unavailable", errors.New("remote full control is not available")), false
	}
	if !route.Mutating || requestDryRun(body) {
		return domainErrorResult(failure, status)
	}
	outcome := controlapi.MutationOutcomeNotApplied
	if delivered {
		outcome = controlapi.MutationOutcomeIndeterminate
	}
	return domainMutationErrorResultWithOutcome(failure, status, false, outcome, nil)
}

func requestDryRun(body []byte) bool {
	var meta struct {
		DryRun bool `json:"dry_run"`
	}
	return json.Unmarshal(body, &meta) == nil && meta.DryRun
}

type remoteCallerKey struct{}

func remoteCallerFrom(ctx context.Context) (realmsync.ControlCaller, bool) {
	caller, ok := ctx.Value(remoteCallerKey{}).(realmsync.ControlCaller)
	return caller, ok
}

// domainRequestKey scopes an idempotency key: a remote caller's keys are
// kept per realm account, apart from local keys (11 §14.1). Every member of
// a realm uses the same account, and the scope survives an epoch change so
// a retry after a rotation still finds the first execution.
func domainRequestKey(r *http.Request, requestID string) string {
	caller, ok := remoteCallerFrom(r.Context())
	if !ok {
		return requestID
	}
	return "remote\x00" + string(caller.Principal.Class) + "\x00" + string(caller.Principal.Realm) + "\x00" + requestID
}

// RemoteAuditEntry is the target's record of one remote request (11 §14.1):
// the realm and class of the account, and the NodeID the caller claims, for
// display only. It holds no request or response body.
type RemoteAuditEntry struct {
	At          time.Time            `json:"at"`
	Method      string               `json:"method"`
	Path        string               `json:"path"`
	Realm       realm.RealmID        `json:"realm_id"`
	Class       realm.PrincipalClass `json:"class"`
	Epoch       realm.Epoch          `json:"epoch"`
	ClaimedNode identity.NodeID      `json:"claimed_node_id,omitempty"`
	Source      netip.Addr           `json:"source"`
	Status      int                  `json:"status"`
}

type remoteAudit struct {
	mu      sync.Mutex
	entries []RemoteAuditEntry
}

func (a *remoteAudit) add(entry RemoteAuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.entries) >= remoteAuditCapacity {
		a.entries = slices.Delete(a.entries, 0, len(a.entries)-remoteAuditCapacity+1)
	}
	a.entries = append(a.entries, entry)
}

// RemoteAudit returns the recent remote requests this node served, oldest
// first.
func (s *Server) RemoteAudit() []RemoteAuditEntry {
	s.remoteAudit.mu.Lock()
	defer s.remoteAudit.mu.Unlock()
	return slices.Clone(s.remoteAudit.entries)
}

// ServeRemoteControl runs one remote full-control request on this node
// (11 §14.1). The realm service has authenticated the caller as a current
// realm account; this node refuses every route that is not Remote, refuses
// a request addressed onward (control is never relayed), and otherwise runs
// it as a local request would run.
func (s *Server) ServeRemoteControl(w http.ResponseWriter, r *http.Request, caller realmsync.ControlCaller) {
	s.domainIngress.Add(1)
	recorder := newBufferedResponse(controlapi.MaxResponseBytes)
	s.serveRemote(recorder, r, caller)
	status, body := recorder.result()
	s.remoteAudit.add(RemoteAuditEntry{At: s.now().UTC(), Method: r.Method, Path: r.URL.Path, Realm: caller.Principal.Realm,
		Class: caller.Principal.Class, Epoch: caller.Principal.Epoch, ClaimedNode: caller.ClaimedNode, Source: caller.Source, Status: status})
	for key, values := range recorder.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) serveRemote(w http.ResponseWriter, r *http.Request, caller realmsync.ControlCaller) {
	if caller.Principal.Class != realm.ClassRealm || caller.Principal.Validate() != nil {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.remote_forbidden", errors.New("the caller may not control this node")), http.StatusForbidden))
		return
	}
	route, ok := controlapi.LookupDomainRoute(r.URL.Path, r.Method)
	if !ok {
		if controlapi.IsDomainPath(r.URL.Path) {
			w.Header().Set("Allow", domainAllowedMethods(r.URL.Path))
			writeDomainResult(w, domainErrorResult(remoteFailure("domain.method_not_allowed", errors.New("the method is not allowed")), http.StatusMethodNotAllowed))
			return
		}
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.not_found", errors.New("resource is not available")), http.StatusNotFound))
		return
	}
	if !route.RemoteCallable() {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.remote_forbidden", errors.New("this route cannot be called on another node")), http.StatusForbidden))
		return
	}
	if len(r.Header.Values(controlapi.TargetNodeHeader)) != 0 {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.remote_relay_forbidden", errors.New("a remote request is not passed on to another node")), http.StatusForbidden))
		return
	}
	if r.URL.RawQuery != "" {
		writeDomainResult(w, domainErrorResult(remoteFailure("domain.request_target_invalid", errors.New("the request target is invalid")), http.StatusBadRequest))
		return
	}
	s.dispatchDomain(w, r.WithContext(context.WithValue(r.Context(), remoteCallerKey{}, caller)))
}
