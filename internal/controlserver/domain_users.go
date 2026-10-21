package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/userlinks"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func init() {
	registerDomainRead(controlapi.DomainUsersPath, readDomainUsers)
	registerDomainMutation(http.MethodPut, controlapi.DomainUsersPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.UserPutRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest }, func(r controlapi.UserPutRequest) domainMutation { return s.userPutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainUsersPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.userConfigMutation("user-remove", r.ID, func(cfg configstore.Config) (configstore.Config, error) { return configstore.RemoveUser(cfg, r.ID) })
		})
	})
	registerDomainMutation(http.MethodPatch, controlapi.DomainUserStatePath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainStateRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainStateRequest) domainMutation {
			return s.userConfigMutation("user-state", r.ID, func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.SetUserEnabled(cfg, r.ID, r.Enabled)
			})
		})
	})
	registerDomainMutation(http.MethodPost, controlapi.DomainUserResetPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.userConfigMutation("user-reset-traffic", r.ID, func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.ResetUserTraffic(cfg, r.ID)
			})
		})
	})
	registerDomainAction(http.MethodPost, controlapi.DomainUserRuntimePath, (*Server).handleUserRuntime)
	registerDomainAction(http.MethodPost, controlapi.DomainUserKickPath, (*Server).handleUserKick)
	registerDomainAction(http.MethodPost, controlapi.DomainUserSharePath, (*Server).handleUserShare)
}

// handleUserShare returns a client link carrying the user's credential. The
// operator asked for it explicitly; it changes nothing and is not cached.
func (s *Server) handleUserShare(w http.ResponseWriter, r *http.Request) {
	var request controlapi.UserShareRequest
	if _, err := decodeDomainBody(r.Body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(request.APIVersion); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	format := userlinks.Format(request.Format)
	if request.ID == "" || request.InboundID == "" || request.Host == "" || request.Port == 0 || (format != userlinks.URL && format != userlinks.ClientJSON) {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "user.share_arguments", err: errors.New("user, inbound, host, port and format are required")}, http.StatusBadRequest))
		return
	}
	cfg, err := s.loadDomainConfig()
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	endpoint := userlinks.Endpoint{Host: request.Host, Port: request.Port, Name: request.Name, ServerName: request.ServerName, Fingerprint: request.Fingerprint, RealityPublicKey: request.RealityPublicKey, RealityShortID: request.RealityShortID}
	payload, err := userlinks.Export(cfg, request.ID, request.InboundID, endpoint, format)
	if err != nil {
		code, status := "user.share_invalid", http.StatusBadRequest
		switch {
		case errors.Is(err, userlinks.ErrUnavailable):
			code, status = "user.share_unavailable", http.StatusConflict
		case errors.Is(err, userlinks.ErrUnsupported):
			code, status = "user.share_unsupported", http.StatusUnprocessableEntity
		}
		writeDomainResult(w, domainErrorResult(domainFailure{code: code, err: errors.New("share link not available")}, status))
		return
	}
	defer clear(payload)
	s.domainExecutions.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "revision": cfg.Revision, "format": request.Format, "share": string(payload)}))
}

type domainManagedInbound struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol"`
	// CredentialProtocol is the key a user credential must use for this
	// inbound (shadowsocks with a 2022 method becomes "shadowsocks-2022").
	CredentialProtocol string `json:"credential_protocol"`
	CredentialKind     string `json:"credential_kind"`
	Method             string `json:"method,omitempty"`
	Listen             string `json:"listen,omitempty"`
	Enabled            bool   `json:"enabled"`
}

type domainUserVPN struct {
	ID             string   `json:"id"`
	Protocol       string   `json:"protocol"`
	CredentialKind string   `json:"credential_kind"`
	Enabled        bool     `json:"enabled"`
	UserIDs        []string `json:"user_ids"`
}

type domainRouteIntentRef struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

func readDomainUsers(s *Server, cfg configstore.Config) (map[string]any, error) {
	managed := []domainManagedInbound{}
	for _, in := range cfg.NodeInbound {
		if !in.ManagedUsers || in.ID == "" {
			continue
		}
		credentialProtocol, err := configstore.ManagedInboundProtocol(in)
		if err != nil {
			continue
		}
		entry := domainManagedInbound{ID: in.ID, Name: in.Name, Protocol: configstore.EffectiveInboundProtocol(in), CredentialProtocol: credentialProtocol, CredentialKind: configstore.UserCredentialKind(credentialProtocol), Listen: in.Listen, Enabled: in.Enabled}
		if credentialProtocol == "shadowsocks" || credentialProtocol == "shadowsocks-2022" {
			entry.Method = configstore.ManagedInboundMethod(in)
		}
		managed = append(managed, entry)
	}
	// VPN services are bound from the VPN side (with per-user addresses); the
	// user editor shows them so it can ask for the matching credential.
	vpns := []domainUserVPN{}
	for _, service := range configstore.PublicVPNs(cfg) {
		users := make([]string, 0, len(service.Users))
		for _, binding := range service.Users {
			users = append(users, binding.UserID)
		}
		vpns = append(vpns, domainUserVPN{ID: service.ID, Protocol: service.Protocol, CredentialKind: configstore.VPNCredentialKind(service.Protocol), Enabled: service.Enabled, UserIDs: users})
	}
	routes := make([]domainRouteIntentRef, 0, len(cfg.RouteIntents))
	for id, intent := range cfg.RouteIntents {
		routes = append(routes, domainRouteIntentRef{ID: id, Enabled: intent.Enabled})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
	return map[string]any{
		"ok":               true,
		"revision":         cfg.Revision,
		"users":            configstore.PublicUsers(cfg),
		"managed_inbounds": managed,
		"vpn_services":     vpns,
		"route_intents":    routes,
		"max_users":        configstore.MaxUsers,
	}, nil
}

// userConfigMutation runs one of configstore's validated user operations and
// then proves the resulting configuration still compiles, as the CLI does.
func (s *Server) userConfigMutation(action, id string, apply func(configstore.Config) (configstore.Config, error)) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		next, err := apply(*cfg)
		if err != nil {
			return nil, err
		}
		if err := s.compileDomainDraft(next); err != nil {
			return nil, err
		}
		*cfg = next
		result := map[string]any{"action": action, "id": id}
		if user, ok := next.Users[id]; ok {
			result["user"] = configstore.PublicUserView(user)
		}
		return result, nil
	}
}

func (s *Server) compileDomainDraft(cfg configstore.Config) error {
	compiled, err := xrayconfig.CompileWithCertificates(cfg, s.domainCertificates())
	if compiled.Policy != nil {
		defer compiled.Policy.Close(context.Background())
	}
	return err
}

func (s *Server) userPutMutation(request controlapi.UserPutRequest) domainMutation {
	input := request.User
	return s.userConfigMutation("user-put", input.ID, func(cfg configstore.Config) (configstore.Config, error) {
		previous, exists := cfg.Users[input.ID]
		if request.Create && exists {
			return configstore.Config{}, domainFailure{code: "config.user_duplicate", err: errors.New("the user ID already exists")}
		}
		if !request.Create && !exists {
			return configstore.Config{}, domainFailure{code: "config.user_unknown", err: errors.New("the user does not exist")}
		}
		user := configstore.User{
			Version:                configstore.UserVersion,
			ID:                     input.ID,
			Username:               input.Username,
			Enabled:                input.Enabled,
			Comment:                input.Comment,
			ExpiresAt:              input.ExpiresAt,
			TrafficLimitBytes:      input.TrafficLimitBytes,
			UploadBytesPerSecond:   input.UploadBytesPerSecond,
			DownloadBytesPerSecond: input.DownloadBytesPerSecond,
			MaxSessions:            input.MaxSessions,
			TrafficResetGeneration: previous.TrafficResetGeneration,
			InboundIDs:             slices.Clone(input.InboundIDs),
			RouteIntentID:          input.RouteIntentID,
			Credentials:            map[string]configstore.UserCredential{},
		}
		if user.InboundIDs == nil {
			user.InboundIDs = []string{}
		}
		for protocol, c := range input.Credentials {
			secret := c.Secret
			if secret == "" {
				// Write-only secrets: keep the saved one only for the same
				// protocol, kind and method. Anything else must be re-entered.
				if old, ok := previous.Credentials[protocol]; ok && old.Kind == c.Kind && old.Method == c.Method {
					secret = old.Secret
				}
			}
			user.Credentials[protocol] = configstore.UserCredential{Enabled: c.Enabled, Kind: c.Kind, Secret: secret, Method: c.Method}
		}
		return configstore.PutUser(cfg, user)
	})
}

func (s *Server) handleUserRuntime(w http.ResponseWriter, r *http.Request) {
	request, err := decodeIDRead(r.Body)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(cli.UserRuntime)
	if !ok {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "user.runtime_required", err: errors.New("user runtime operations require the owning daemon")}, http.StatusServiceUnavailable))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	usage, err := runtime.UserUsage(ctx, request.ID)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "user.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	sessions, err := runtime.UserSessions(ctx, request.ID)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "user.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "id": request.ID, "usage": usage, "sessions": sessions, "observed_at": s.now().UTC()}))
}

func (s *Server) handleUserKick(w http.ResponseWriter, r *http.Request) {
	var request controlapi.UserKickRequest
	raw, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainMutationRequest(request.DomainMutationRequest)
	}
	if err == nil && request.ID == "" {
		err = domainFailure{code: "user.arguments", err: errors.New("a user ID is required")}
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, request.DryRun, nil))
		return
	}
	s.executeCachedDomainMutation(w, r, request.DomainMutationRequest, raw, func() domainResult {
		runtime, ok := s.status.(cli.UserRuntime)
		if !ok {
			return domainMutationErrorResult(domainFailure{code: "user.runtime_required", err: errors.New("user runtime operations require the owning daemon")}, http.StatusServiceUnavailable, request.DryRun, nil)
		}
		ctx, cancel := s.mutationContext()
		defer cancel()
		if request.DryRun {
			sessions, err := runtime.UserSessions(ctx, request.ID)
			if err != nil {
				return domainMutationErrorResult(domainFailure{code: "user.runtime_unavailable", err: err}, http.StatusServiceUnavailable, true, nil)
			}
			s.domainExecutions.Add(1)
			return s.runtimeActionResult(true, map[string]any{"id": request.ID, "session_id": request.SessionID, "sessions": sessions})
		}
		s.domainExecutions.Add(1)
		if err := runtime.KickUserSessions(ctx, request.ID, request.SessionID); err != nil {
			return domainMutationErrorResultWithOutcome(domainFailure{code: "user.kick_failed", err: err}, 0, false, controlapi.MutationOutcomeIndeterminate, nil)
		}
		return s.runtimeActionResult(false, map[string]any{"id": request.ID, "session_id": request.SessionID, "disconnected": true})
	})
}
