package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func init() {
	registerDomainRead(controlapi.DomainRulesPath, readDomainRules)
	registerDomainMutation(http.MethodPut, controlapi.DomainRulesPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.RulePutRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest }, func(r controlapi.RulePutRequest) domainMutation { return s.rulePutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainRulesPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation {
			return s.ruleConfigMutation("rule-remove", r.ID, func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.RemoveRoutingRule(cfg, r.ID)
			})
		})
	})
	registerDomainMutation(http.MethodPatch, controlapi.DomainRuleStatePath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainStateRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainStateRequest) domainMutation {
			action := "rule-disable"
			if r.Enabled {
				action = "rule-enable"
			}
			return s.ruleConfigMutation(action, r.ID, func(cfg configstore.Config) (configstore.Config, error) {
				return configstore.SetRoutingRuleEnabled(cfg, r.ID, r.Enabled)
			})
		})
	})
	registerDomainAction(http.MethodPost, controlapi.DomainRulePreviewPath, (*Server).handleRulePreview)
}

// domainPolicyEvalTimeout bounds rule previews and DNS resolution, which may
// perform live DNS lookups. It stays below the bridge's read budget so a slow
// resolver produces a typed error instead of an upstream timeout.
const domainPolicyEvalTimeout = 8 * time.Second

type domainInboundRef struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type domainUserRef struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Enabled  bool   `json:"enabled"`
}

type domainRouteIntentNetworksRef struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Networks []string `json:"networks"`
}

func sortedRules(cfg configstore.Config) []configstore.RoutingRule {
	rules := make([]configstore.RoutingRule, 0, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return rules[i].ID < rules[j].ID
	})
	return rules
}

// userInboundRefs lists the inbounds a rule's ingress selector may name.
func userInboundRefs(cfg configstore.Config) []domainInboundRef {
	refs := []domainInboundRef{}
	for _, in := range cfg.NodeInbound {
		if in.Purpose != "user" {
			continue
		}
		refs = append(refs, domainInboundRef{ID: configstore.EffectiveInboundID(in), Name: in.Name, Protocol: configstore.EffectiveInboundProtocol(in), Enabled: in.Enabled})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	return refs
}

func readDomainRules(_ *Server, cfg configstore.Config) (map[string]any, error) {
	users := make([]domainUserRef, 0, len(cfg.Users))
	for id, user := range cfg.Users {
		users = append(users, domainUserRef{ID: id, Username: user.Username, Enabled: user.Enabled})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	routes := make([]domainRouteIntentNetworksRef, 0, len(cfg.RouteIntents))
	for id, intent := range cfg.RouteIntents {
		routes = append(routes, domainRouteIntentNetworksRef{ID: id, Name: intent.Name, Enabled: intent.Enabled, Networks: slices.Clone(intent.Networks)})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
	geodata := make([]string, 0, len(cfg.GeoData))
	for name := range cfg.GeoData {
		geodata = append(geodata, name)
	}
	sort.Strings(geodata)
	return map[string]any{
		"ok":               true,
		"revision":         cfg.Revision,
		"rules":            sortedRules(cfg),
		"user_inbounds":    userInboundRefs(cfg),
		"users":            users,
		"route_intents":    routes,
		"geodata":          geodata,
		"max_rules":        configstore.MaxRoutingRules,
		"max_rule_targets": configstore.MaxRuleTargets,
	}, nil
}

// trafficConfigMutation runs one of configstore's validated operations, proves
// the resulting configuration still compiles (as the CLI's compileRouteDraft
// does), and only then replaces the candidate.
func (s *Server) trafficConfigMutation(apply func(configstore.Config) (configstore.Config, error), result func(configstore.Config) map[string]any) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		next, err := apply(*cfg)
		if err != nil {
			return nil, codedPolicyError(err, "config.compile_failed")
		}
		if err := s.compileDomainDraft(next); err != nil {
			return nil, codedPolicyError(err, "config.compile_failed")
		}
		*cfg = next
		return result(next), nil
	}
}

func (s *Server) ruleConfigMutation(action, id string, apply func(configstore.Config) (configstore.Config, error)) domainMutation {
	return s.trafficConfigMutation(apply, func(next configstore.Config) map[string]any {
		result := map[string]any{"action": action, "id": id}
		if rule, ok := next.Rules[id]; ok {
			result["rule"] = rule
		}
		return result
	})
}

func (s *Server) rulePutMutation(request controlapi.RulePutRequest) domainMutation {
	input := request.Rule
	return s.ruleConfigMutation("rule-put", input.ID, func(cfg configstore.Config) (configstore.Config, error) {
		_, exists := cfg.Rules[input.ID]
		if request.Create && exists {
			return configstore.Config{}, domainFailure{code: "config.rule_duplicate", err: errors.New("the rule ID already exists")}
		}
		if !request.Create && !exists {
			return configstore.Config{}, domainFailure{code: "config.rule_unknown", err: errors.New("the rule does not exist")}
		}
		return configstore.PutRoutingRule(cfg, configstore.RoutingRule{
			Version:       configstore.RoutingRuleVersion,
			ID:            input.ID,
			Name:          input.Name,
			Enabled:       input.Enabled,
			Priority:      input.Priority,
			Type:          input.Type,
			Targets:       nonNilStrings(input.Targets),
			Ingress:       input.Ingress,
			Users:         input.Users,
			Networks:      input.Networks,
			Action:        input.Action,
			RouteIntentID: input.RouteIntentID,
		})
	})
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return slices.Clone(values)
}

// codedPolicyError keeps an error's public code and gives the routing policy
// compiler's uncoded sentinel errors one, so the panel sees an actionable code
// instead of domain.failed.
func codedPolicyError(err error, fallback string) error {
	if err == nil {
		return nil
	}
	var coded interface{ PublicErrorCode() string }
	if errors.As(err, &coded) {
		return err
	}
	code := fallback
	switch {
	case errors.Is(err, routingpolicy.ErrAsset), errors.Is(err, geoassets.ErrUnknown), errors.Is(err, geoassets.ErrIntegrity):
		code = "config.geodata_unavailable"
	case errors.Is(err, routingpolicy.ErrLimit):
		code = "config.rules_expansion_limit"
	case errors.Is(err, routingpolicy.ErrRule):
		code = "config.rule_match_invalid"
	case errors.Is(err, routingpolicy.ErrDNS):
		code = "config.dns_invalid"
	}
	return domainFailure{code: code, err: err}
}

// buildDomainRoutingPolicy builds the configured rule evaluator exactly as the
// CLI's rule preview and DNS resolve do: from one configuration snapshot and
// the protected geodata inventory.
func (s *Server) buildDomainRoutingPolicy(ctx context.Context, cfg configstore.Config) (*routingpolicy.Router, error) {
	router, err := xrayconfig.BuildRoutingPolicy(ctx, cfg, s.domainCertificates())
	if err != nil {
		return nil, codedPolicyError(err, "config.compile_failed")
	}
	return router, nil
}

// policyEvalError classifies a failed preview or lookup.
func policyEvalError(err error, requestCode string) domainResult {
	switch {
	case errors.Is(err, routingpolicy.ErrRequest):
		return domainErrorResult(domainFailure{code: requestCode, err: err}, http.StatusBadRequest)
	case errors.Is(err, routingpolicy.ErrDNS), errors.Is(err, context.DeadlineExceeded):
		return domainErrorResult(domainFailure{code: "dns.lookup_failed", err: err}, http.StatusBadGateway)
	}
	var coded interface{ PublicErrorCode() string }
	if errors.As(err, &coded) {
		return domainErrorResult(err, 0)
	}
	return domainErrorResult(domainFailure{code: "rule.evaluation_failed", err: err}, http.StatusInternalServerError)
}

func (s *Server) handleRulePreview(w http.ResponseWriter, r *http.Request) {
	var request controlapi.RulePreviewRequest
	if _, err := decodeDomainBody(r.Body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(request.APIVersion); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	cfg, err := s.loadDomainConfig()
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainPolicyEvalTimeout)
	defer cancel()
	router, err := s.buildDomainRoutingPolicy(ctx, cfg)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	defer router.Close(context.Background())
	decision, err := router.Match(ctx, routingpolicy.Request{InboundID: request.InboundID, UserID: request.UserID, Network: request.Network, Host: request.Host, Port: request.Port})
	if err != nil {
		writeDomainResult(w, policyEvalError(err, "rule.preview_request_invalid"))
		return
	}
	s.domainExecutions.Add(1)
	payload := map[string]any{"ok": true, "revision": cfg.Revision, "decision": decision, "source": "configured_policy_preview"}
	if decision.Matched {
		if rule, ok := cfg.Rules[decision.RuleID]; ok {
			payload["rule"] = rule
		}
	}
	writeDomainResult(w, domainJSONResult(http.StatusOK, payload))
}
