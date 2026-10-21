package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// maxForwardIntentBytes is the CLI's limit for a signed intent file.
const maxForwardIntentBytes = 64 << 10

func init() {
	registerDomainRead(controlapi.DomainForwardingPath, readDomainForwarding)
	registerDomainMutation(http.MethodPut, controlapi.DomainForwardingPath, decodeForwardIntentPut)
	registerDomainMutation(http.MethodDelete, controlapi.DomainForwardingPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return forwardIntentMutation(r.ID, func(cfg *configstore.Config) {
				delete(cfg.Forwarding, r.ID)
			}, map[string]any{"action": "remove", "id": r.ID})
		})
	})
	registerDomainMutation(http.MethodPatch, controlapi.DomainForwardingStatePath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainStateRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainStateRequest) domainMutation {
			action := "disable"
			if r.Enabled {
				action = "enable"
			}
			return forwardIntentMutation(r.ID, func(cfg *configstore.Config) {
				intent := cfg.Forwarding[r.ID]
				intent.Enabled = r.Enabled
				cfg.Forwarding[r.ID] = intent
			}, map[string]any{"action": action, "id": r.ID, "enabled": r.Enabled})
		})
	})
	registerDomainAction(http.MethodPost, controlapi.DomainForwardingStatusPath, (*Server).handleForwardingStatus)
}

func readDomainForwarding(_ *Server, cfg configstore.Config) (map[string]any, error) {
	return map[string]any{"ok": true, "revision": cfg.Revision, "intents": configstore.ForwardIntents(cfg)}, nil
}

var errForwardUnknown = domainFailure{code: "config.forward_unknown", err: errors.New("the forwarding intent does not exist")}

// forwardIntentMutation changes one existing intent. Like the CLI it does not
// verify the signed manifest here: the owning daemon verifies it against the
// book authority before it creates or recovers any lease.
func forwardIntentMutation(id string, change func(*configstore.Config), result map[string]any) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		if _, ok := cfg.Forwarding[id]; !ok {
			return nil, errForwardUnknown
		}
		change(cfg)
		return result, nil
	}
}

// decodeForwardIntentPut decodes the signed intent exactly as the CLI decodes
// its --file: one strict JSON object whose spec.id names the target ID.
func decodeForwardIntentPut(_ *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
	var request controlapi.ForwardIntentPutRequest
	raw, err := decodeDomainBody(body, &request)
	if err != nil {
		return controlapi.DomainMutationRequest{}, nil, nil, err
	}
	invalid := domainFailure{code: "forwarding.intent_invalid", err: errors.New("intent must be one signed forwarding intent object whose spec.id matches id")}
	if len(request.Intent) == 0 || len(request.Intent) > maxForwardIntentBytes || configstore.ValidateJSONObject(request.Intent) != nil {
		return request.DomainMutationRequest, nil, nil, invalid
	}
	var intent configstore.ForwardIntent
	decoder := json.NewDecoder(bytes.NewReader(request.Intent))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&intent) != nil || decoder.Decode(new(any)) != io.EOF || request.ID == "" || intent.Spec.ID != request.ID {
		return request.DomainMutationRequest, nil, nil, invalid
	}
	mutation := func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		_, exists := cfg.Forwarding[request.ID]
		if request.Create && exists {
			return nil, domainFailure{code: "config.forward_duplicate", err: errors.New("the forwarding intent ID already exists")}
		}
		if !request.Create && !exists {
			return nil, errForwardUnknown
		}
		if cfg.Forwarding == nil {
			cfg.Forwarding = map[string]configstore.ForwardIntent{}
		}
		cfg.Forwarding[request.ID] = configstore.CloneForwarding(intent)
		return map[string]any{"action": "put", "id": request.ID, "created": request.Create, "enabled": intent.Enabled, "signature_checked": false}, nil
	}
	return request.DomainMutationRequest, raw, mutation, nil
}

func (s *Server) handleForwardingStatus(w http.ResponseWriter, r *http.Request) {
	var request controlapi.DomainRequest
	_, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainVersion(request.APIVersion)
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(cli.ForwardRuntime)
	if !ok {
		writeDomainRuntimeRequired(w, "forwarding.runtime_required", "forward runtime status requires the owning daemon")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	view, err := runtime.ForwardStatus(ctx)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "forwarding.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "forwarding": view, "observed_at": s.now().UTC()}))
}
