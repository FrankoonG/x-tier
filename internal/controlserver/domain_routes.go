package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sort"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/settings"
)

func init() {
	registerDomainRead(controlapi.DomainRouteIntentsPath, readDomainRouteIntents)
	registerDomainMutation(http.MethodPut, controlapi.DomainRouteIntentsPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.RouteIntentPutRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.RouteIntentPutRequest) domainMutation { return s.routeIntentPutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainRouteIntentsPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.routeConfigMutation("route-remove", r.ID, "", func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.RemoveRouteIntent(cfg, r.ID)
			})
		})
	})
	registerDomainMutation(http.MethodPatch, controlapi.DomainRouteIntentStatePath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainStateRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainStateRequest) domainMutation {
			action := "route-disable"
			if r.Enabled {
				action = "route-enable"
			}
			return s.routeConfigMutation(action, r.ID, "", func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.SetRouteIntentEnabled(cfg, r.ID, r.Enabled)
			})
		})
	})
	registerDomainMutation(http.MethodPut, controlapi.DomainRouteIntentBindingPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.RouteBindRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest }, func(r controlapi.RouteBindRequest) domainMutation {
			return s.routeConfigMutation("route-apply", r.RouteIntentID, r.InboundID, func(cfg configstore.Config) (configstore.Config, error) {
				// An empty route ID would unbind; that is the DELETE operation.
				if r.RouteIntentID == "" {
					return configstore.Config{}, domainFailure{code: "route.intent_required", err: errors.New("a route intent ID is required")}
				}
				return configstore.BindRouteIntent(cfg, r.InboundID, r.RouteIntentID)
			})
		})
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainRouteIntentBindingPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.RouteUnbindRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.RouteUnbindRequest) domainMutation {
			return s.routeConfigMutation("route-unbind", "", r.InboundID, func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.BindRouteIntent(cfg, r.InboundID, "")
			})
		})
	})
	registerDomainAction(http.MethodPost, controlapi.DomainRouteIntentExplainPath, (*Server).handleRouteExplain)
}

type domainRouteIntentView struct {
	configstore.RouteIntent
	BoundInbounds []string `json:"bound_inbounds"`
}

type domainRouteInboundRef struct {
	ID            string `json:"id"`
	Name          string `json:"name,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Enabled       bool   `json:"enabled"`
	RouteIntentID string `json:"route_intent_id,omitempty"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

func boundInbounds(cfg configstore.Config, id string) []string {
	bound := []string{}
	for _, in := range cfg.Inbounds {
		if in.RouteIntentID == id {
			bound = append(bound, configstore.EffectiveInboundID(in))
		}
	}
	sort.Strings(bound)
	return bound
}

func routeIntentView(cfg configstore.Config, intent configstore.RouteIntent) domainRouteIntentView {
	return domainRouteIntentView{RouteIntent: intent, BoundInbounds: boundInbounds(cfg, intent.ID)}
}

func readDomainRouteIntents(_ *Server, cfg configstore.Config) (map[string]any, error) {
	ids := make([]string, 0, len(cfg.RouteIntents))
	for id := range cfg.RouteIntents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	intents := make([]domainRouteIntentView, 0, len(ids))
	for _, id := range ids {
		intents = append(intents, routeIntentView(cfg, cfg.RouteIntents[id]))
	}
	inbounds := []domainRouteInboundRef{}
	for _, in := range cfg.Inbounds {
		if in.Purpose != "user" && in.Purpose != "both" {
			continue
		}
		inbounds = append(inbounds, domainRouteInboundRef{ID: configstore.EffectiveInboundID(in), Name: in.Name, Protocol: configstore.EffectiveInboundProtocol(in), Enabled: in.Enabled, RouteIntentID: in.RouteIntentID, DisabledCause: in.DisabledCause})
	}
	sort.Slice(inbounds, func(i, j int) bool { return inbounds[i].ID < inbounds[j].ID })
	return map[string]any{
		"ok":            true,
		"revision":      cfg.Revision,
		"local_node_id": cfg.Node.NodeID,
		"route_intents": intents,
		"user_inbounds": inbounds,
		"limits": map[string]any{
			"max_paths":  configstore.MaxRoutePaths,
			"max_hops":   settings.ApplyDefaults(cfg.System).MaxPathHops,
			"strategies": configstore.RouteStrategies,
		},
	}, nil
}

func (s *Server) routeConfigMutation(action, id, inboundID string, apply func(configstore.Config) (configstore.Config, error)) domainMutation {
	return s.trafficConfigMutation(apply, func(next configstore.Config) map[string]any {
		result := map[string]any{"action": action, "id": id}
		if inboundID != "" {
			result["inbound_id"] = inboundID
			if in, _, ok := configstore.FindInbound(next.Inbounds, inboundID); ok {
				result["inbound"] = configstore.PublicInboundView(in)
			}
		}
		if intent, ok := next.RouteIntents[id]; ok {
			result["route_intent"] = routeIntentView(next, intent)
		}
		return result
	})
}

func routeIntentFromInput(input controlapi.RouteIntentInput) configstore.RouteIntent {
	intent := configstore.RouteIntent{
		ID:             input.ID,
		Name:           input.Name,
		Enabled:        input.Enabled,
		TerminalNodeID: input.TerminalNodeID,
		Networks:       nonNilStrings(input.Networks),
		Strategy:       route.Strategy(input.Strategy),
	}
	for _, path := range input.Paths {
		hops := make([]configstore.RouteHop, 0, len(path.Hops))
		for _, hop := range path.Hops {
			hops = append(hops, configstore.RouteHop{NodeID: hop.NodeID})
		}
		intent.Paths = append(intent.Paths, configstore.RoutePath{ID: path.ID, Hops: hops})
	}
	return intent
}
func (s *Server) routeIntentPutMutation(request controlapi.RouteIntentPutRequest) domainMutation {
	intent := routeIntentFromInput(request.RouteIntent)
	return s.routeConfigMutation("route-put", intent.ID, "", func(cfg configstore.Config) (configstore.Config, error) {
		_, exists := cfg.RouteIntents[intent.ID]
		if request.Create && exists {
			return configstore.Config{}, domainFailure{code: "config.route_intent_duplicate", err: errors.New("the route intent ID already exists")}
		}
		if !request.Create && !exists {
			return configstore.Config{}, domainFailure{code: "config.route_intent_unknown", err: errors.New("the route intent does not exist")}
		}
		next, err := configstore.PutRouteIntent(cfg, intent)
		if err != nil {
			return configstore.Config{}, err
		}
		if checker, ok := s.status.(cli.RouteChecker); ok {
			if err := checker.CheckRouteIntent(next, intent.ID); err != nil {
				return configstore.Config{}, err
			}
		}
		return next, nil
	})
}

func (s *Server) handleRouteExplain(w http.ResponseWriter, r *http.Request) {
	request, err := decodeIDRead(r.Body)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	cfg, err := s.loadDomainConfig()
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	intent, ok := cfg.RouteIntents[request.ID]
	if !ok {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "route.unknown", err: errors.New("route intent does not exist")}, http.StatusNotFound))
		return
	}
	payload := map[string]any{
		"ok":             true,
		"revision":       cfg.Revision,
		"route_intent":   intent,
		"bound_inbounds": boundInbounds(cfg, request.ID),
		"runtime":        nil,
	}
	_, resolveErr := configstore.ResolveRouteIntent(cfg, request.ID)
	payload["configured_candidate_available"] = resolveErr == nil
	if resolveErr != nil {
		payload["configured_error"] = publicerr.Code(resolveErr, "route.unavailable")
	} else {
		cli.ExplainPlanning(payload, s.status, cfg, request.ID)
	}
	// Runtime evidence comes only from the owning daemon; without it the
	// explanation is configuration-only and says so with runtime=null.
	if runtime, ok := s.status.(cli.RouteRuntime); ok {
		ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
		defer cancel()
		view, err := runtime.DirectRouteStatus(ctx, request.ID)
		if err != nil {
			payload["runtime_error"] = "route.runtime_unavailable"
		} else {
			payload["runtime"] = view
		}
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, payload))
}
