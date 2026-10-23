package controlserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func init() {
	registerDomainAction(http.MethodGet, controlapi.DomainTransitPath, (*Server).handleTransitView)
}

// TransitRuntime is the daemon's transit view (13 §12.3).
type TransitRuntime interface {
	TransitView(context.Context) (controlapi.TransitView, error)
}

// handleTransitView answers GET /v1/domain/transit from the owning daemon.
// A remote full-control caller reads only the tree it controls this node
// from (TransitView.InTree).
func (s *Server) handleTransitView(w http.ResponseWriter, r *http.Request) {
	if err := requireEmptyDomainBody(r.Body); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(TransitRuntime)
	if !ok {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "transit.runtime_required", err: errors.New("the transit view requires the owning daemon")}, http.StatusServiceUnavailable))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	view, err := runtime.TransitView(ctx)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "transit.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	if caller, remote := remoteCallerFrom(r.Context()); remote {
		view = view.InTree(string(caller.Principal.Tree))
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{
		"ok": true, "observed_at": view.ObservedAt, "provided": view.Provided, "used": view.Used,
	}))
}
