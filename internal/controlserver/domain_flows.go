package controlserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func init() {
	registerDomainAction(http.MethodPost, controlapi.DomainFlowsPath, (*Server).handleFlowList)
}

// defaultFlowPageLimit matches the CLI's local flow list default.
const defaultFlowPageLimit = 32

func (s *Server) handleFlowList(w http.ResponseWriter, r *http.Request) {
	var request controlapi.FlowListRequest
	if _, err := decodeDomainBody(r.Body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(request.APIVersion); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if request.Limit == 0 {
		request.Limit = defaultFlowPageLimit
	}
	if request.Cursor < 0 || request.Limit < 1 || request.Limit > 64 {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "flow.page_invalid", err: errors.New("cursor must be >= 0 and limit 1..64")}, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(cli.FlowRuntime)
	if !ok {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "flow.runtime_required", err: errors.New("flow observations require the owning daemon")}, http.StatusServiceUnavailable))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	page, err := runtime.FlowStatus(ctx, request.Cursor, request.Limit)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "flow.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "cursor": request.Cursor, "limit": request.Limit, "flows": page}))
}
