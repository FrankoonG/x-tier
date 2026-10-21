package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/vpn"
)

func init() {
	registerDomainRead(controlapi.DomainVPNPath, readDomainVPN)
	registerDomainMutation(http.MethodPut, controlapi.DomainVPNPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.VPNPutRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest }, func(r controlapi.VPNPutRequest) domainMutation { return s.vpnPutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainVPNPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.compiledConfigMutation(func(cfg configstore.Config) (configstore.Config, map[string]any, error) {
				next, err := configstore.RemoveVPN(cfg, r.ID)
				return next, map[string]any{"action": "vpn-remove", "id": r.ID, "runtime_checked": false}, err
			})
		})
	})
	registerDomainMutation(http.MethodPatch, controlapi.DomainVPNStatePath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainStateRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainStateRequest) domainMutation { return s.vpnStateMutation(r) })
	})
	registerDomainAction(http.MethodPost, controlapi.DomainVPNStatusPath, vpnRuntimeRead("status"))
	registerDomainAction(http.MethodPost, controlapi.DomainVPNCapabilitiesPath, vpnRuntimeRead("capabilities"))
}

func readDomainVPN(_ *Server, cfg configstore.Config) (map[string]any, error) {
	return map[string]any{
		"ok":              true,
		"revision":        cfg.Revision,
		"services":        configstore.PublicVPNs(cfg),
		"max_services":    configstore.MaxVPNs,
		"runtime_checked": false,
	}, nil
}

// compiledConfigMutation runs a validated configstore operation and then proves
// the draft still compiles, as the CLI's compileRouteDraft does, before the
// common CAS machinery persists it.
func (s *Server) compiledConfigMutation(apply func(configstore.Config) (configstore.Config, map[string]any, error)) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		next, result, err := apply(*cfg)
		if err != nil {
			return nil, err
		}
		if err := s.compileDomainDraft(next); err != nil {
			return nil, err
		}
		*cfg = next
		return result, nil
	}
}

func vpnServiceFromInput(input controlapi.VPNServiceInput) configstore.VPNService {
	users := make([]configstore.VPNUserBinding, 0, len(input.Users))
	for _, binding := range input.Users {
		addresses := slices.Clone(binding.Addresses)
		if addresses == nil {
			addresses = []string{}
		}
		users = append(users, configstore.VPNUserBinding{UserID: binding.UserID, Addresses: addresses})
	}
	return configstore.VPNService{
		Version:       configstore.VPNVersion,
		ID:            input.ID,
		Enabled:       input.Enabled,
		Protocol:      input.Protocol,
		Listen:        input.Listen,
		Pool:          input.Pool,
		MTU:           input.MTU,
		DNS:           slices.Clone(input.DNS),
		LocalID:       input.LocalID,
		Auth:          input.Auth,
		CertificateID: input.CertificateID,
		PSK:           input.PSK,
		Users:         users,
	}
}

func (s *Server) vpnPutMutation(request controlapi.VPNPutRequest) domainMutation {
	return s.compiledConfigMutation(func(cfg configstore.Config) (configstore.Config, map[string]any, error) {
		service := vpnServiceFromInput(request.Service)
		previous, exists := cfg.VPN[service.ID]
		if request.Create && exists {
			return configstore.Config{}, nil, domainFailure{code: "config.vpn_duplicate", err: errors.New("the VPN service ID already exists")}
		}
		if !request.Create && !exists {
			return configstore.Config{}, nil, domainFailure{code: "config.vpn_unknown", err: errors.New("the VPN service does not exist")}
		}
		// Write-only PSK: keep the saved one only for the same protocol and
		// authentication mode. Anything else must be entered again.
		if service.PSK == "" && exists && previous.Protocol == service.Protocol && previous.Auth == service.Auth {
			service.PSK = previous.PSK
		}
		if err := vpn.HostRefusal(service); err != nil {
			return configstore.Config{}, nil, err
		}
		next, err := configstore.PutVPN(cfg, service)
		if err != nil {
			return configstore.Config{}, nil, err
		}
		return next, map[string]any{"action": "vpn-put", "id": service.ID, "created": request.Create, "service": configstore.PublicVPN(next.VPN[service.ID]), "runtime_checked": false}, nil
	})
}

func (s *Server) vpnStateMutation(request controlapi.DomainStateRequest) domainMutation {
	return s.compiledConfigMutation(func(cfg configstore.Config) (configstore.Config, map[string]any, error) {
		service, ok := cfg.VPN[request.ID]
		if !ok {
			return configstore.Config{}, nil, domainFailure{code: "config.vpn_unknown", err: errors.New("the VPN service does not exist")}
		}
		service.Enabled = request.Enabled
		if err := vpn.HostRefusal(service); err != nil {
			return configstore.Config{}, nil, err
		}
		next, err := configstore.PutVPN(cfg, service)
		if err != nil {
			return configstore.Config{}, nil, err
		}
		action := "vpn-disable"
		if request.Enabled {
			action = "vpn-enable"
		}
		return next, map[string]any{"action": action, "id": request.ID, "service": configstore.PublicVPN(next.VPN[request.ID]), "runtime_checked": false}, nil
	})
}

// writeDomainRuntimeRequired reports that a runtime read or action needs the
// owning daemon; a bare control server (or the CLI offline) cannot answer it.
func writeDomainRuntimeRequired(w http.ResponseWriter, code, message string) {
	writeDomainResult(w, domainErrorResult(domainFailure{code: code, err: errors.New(message)}, http.StatusServiceUnavailable))
}

func vpnRuntimeRead(action string) domainActionHandler {
	return func(s *Server, w http.ResponseWriter, r *http.Request) {
		request, err := decodeIDRead(r.Body)
		if err == nil && request.ID == "" {
			err = domainFailure{code: "vpn.arguments", err: errors.New("a VPN service ID is required")}
		}
		if err != nil {
			writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
			return
		}
		runtime, ok := s.status.(cli.VPNRuntime)
		if !ok {
			writeDomainRuntimeRequired(w, "vpn.runtime_required", "VPN runtime operations require the owning daemon")
			return
		}
		cfg, err := s.loadDomainConfig()
		if err != nil {
			writeDomainResult(w, domainErrorResult(err, 0))
			return
		}
		if _, exists := cfg.VPN[request.ID]; !exists {
			writeDomainResult(w, domainErrorResult(domainFailure{code: "config.vpn_unknown", err: errors.New("the VPN service does not exist")}, http.StatusNotFound))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
		defer cancel()
		var view any
		if action == "status" {
			view, err = runtime.VPNStatus(ctx, request.ID)
		} else {
			view, err = runtime.VPNCapabilities(ctx, request.ID)
		}
		if err != nil {
			writeDomainResult(w, domainErrorResult(domainFailure{code: "vpn.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
			return
		}
		s.domainExecutions.Add(1)
		writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "id": request.ID, action: view, "observed_at": s.now().UTC()}))
	}
}
