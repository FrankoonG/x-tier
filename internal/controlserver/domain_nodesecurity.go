package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func init() {
	registerDomainRead(controlapi.DomainNodeSecurityPath, readDomainNodeSecurity)
	registerDomainMutation(http.MethodPut, controlapi.DomainNodeSecurityPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.NodeSecurityPutRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.NodeSecurityPutRequest) domainMutation { return s.nodeSecurityPutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainNodeSecurityPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.compiledConfigMutation(func(cfg configstore.Config) (configstore.Config, map[string]any, error) {
				next, err := configstore.RemoveNodeSecurity(cfg, r.ID)
				return next, nodeSecurityResult("node-security-remove", r.ID), err
			})
		})
	})
	registerDomainAction(http.MethodPost, controlapi.DomainNodeSecurityStatusPath, (*Server).handleNodeSecurityStatus)
}

func readDomainNodeSecurity(_ *Server, cfg configstore.Config) (map[string]any, error) {
	return map[string]any{
		"ok":                         true,
		"revision":                   cfg.Revision,
		"bindings":                   configstore.PublicNodeSecurityBindings(cfg),
		"max_bindings":               configstore.MaxNodeSecurityBindings,
		"runtime_checked":            false,
		"book_authorization_checked": false,
	}, nil
}

// nodeSecurityResult keeps the CLI's explicit statement that saving a binding
// neither proves runtime readiness nor checks book authorization.
func nodeSecurityResult(action, id string) map[string]any {
	return map[string]any{"action": action, "id": id, "runtime_checked": false, "book_authorization_checked": false}
}

func (s *Server) nodeSecurityPutMutation(request controlapi.NodeSecurityPutRequest) domainMutation {
	return s.compiledConfigMutation(func(cfg configstore.Config) (configstore.Config, map[string]any, error) {
		_, exists := cfg.NodeSecurity[request.ID]
		if request.Create && exists {
			return configstore.Config{}, nil, domainFailure{code: "config.node_security_duplicate", err: errors.New("the node security binding ID already exists")}
		}
		if !request.Create && !exists {
			return configstore.Config{}, nil, domainFailure{code: "config.node_security_unknown", err: errors.New("the node security binding does not exist")}
		}
		input := request.Binding
		// AllowRelay is copied only from this request: a replace that omits it
		// withdraws relay consent rather than inheriting the saved value.
		binding := configstore.NodeSecurityBinding{
			CredentialMode:            input.CredentialMode,
			Version:                   configstore.NodeSecurityVersion,
			Mode:                      input.Mode,
			BookID:                    input.BookID,
			PeerName:                  input.PeerName,
			LocalInboundID:            input.LocalInboundID,
			RemoteInboundID:           input.RemoteInboundID,
			ExpectedRuntimeInstanceID: input.ExpectedRuntimeInstanceID,
			Enabled:                   input.Enabled,
			AllowRelay:                input.AllowRelay,
		}
		next, err := configstore.PutNodeSecurity(cfg, request.ID, binding)
		if err != nil {
			return configstore.Config{}, nil, err
		}
		result := nodeSecurityResult("node-security-put", request.ID)
		result["created"] = request.Create
		result["binding"] = configstore.PublicNodeSecurityBinding{ID: request.ID, Binding: next.NodeSecurity[request.ID]}
		return next, result, nil
	})
}

// handleNodeSecurityStatus mirrors `local node-security status [id]`; an
// empty ID reports every applied binding.
func (s *Server) handleNodeSecurityStatus(w http.ResponseWriter, r *http.Request) {
	request, err := decodeIDRead(r.Body)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(cli.NodeSecurityRuntime)
	if !ok {
		writeDomainRuntimeRequired(w, "node_security.runtime_required", "node security status requires the owning daemon")
		return
	}
	if request.ID != "" {
		cfg, err := s.loadDomainConfig()
		if err != nil {
			writeDomainResult(w, domainErrorResult(err, 0))
			return
		}
		if _, exists := cfg.NodeSecurity[request.ID]; !exists {
			writeDomainResult(w, domainErrorResult(domainFailure{code: "config.node_security_unknown", err: errors.New("the node security binding does not exist")}, http.StatusNotFound))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	view, err := runtime.NodeSecurityStatus(ctx, request.ID)
	if err != nil {
		// A configured binding that the running generation has not applied
		// yet is reported by the daemon as an error, not as a status row.
		writeDomainResult(w, domainErrorResult(domainFailure{code: "node_security.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "id": request.ID, "node_security": view, "observed_at": s.now().UTC()}))
}
