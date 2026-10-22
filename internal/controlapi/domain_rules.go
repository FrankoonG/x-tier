package controlapi

import "net/http"

const (
	DomainRulesPath       = "/v1/domain/rules"
	DomainRuleStatePath   = "/v1/domain/rules/state"
	DomainRulePreviewPath = "/v1/domain/rules/preview"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainRulesPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRulesPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRulesPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRuleStatePath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRulePreviewPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// RoutingRuleInput is one routing rule as the editor submits it. The schema
// version is owned by the daemon and is not part of the wire input.
type RoutingRuleInput struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	Priority      int      `json:"priority"`
	Type          string   `json:"type"`
	Targets       []string `json:"targets"`
	Ingress       []string `json:"ingress,omitempty"`
	Users         []string `json:"users,omitempty"`
	Networks      []string `json:"networks,omitempty"`
	Action        string   `json:"action"`
	RouteIntentID string   `json:"route_intent_id,omitempty"`
}

// RulePutRequest creates (Create=true) or replaces an existing rule.
type RulePutRequest struct {
	DomainMutationRequest
	Create bool             `json:"create"`
	Rule   RoutingRuleInput `json:"rule"`
}

// RulePreviewRequest asks which configured rule a connection would match.
// It never changes configuration or runtime state.
type RulePreviewRequest struct {
	APIVersion int    `json:"api_version"`
	InboundID  string `json:"inbound_id"`
	UserID     string `json:"user_id,omitempty"`
	Network    string `json:"network"`
	Host       string `json:"host"`
	Port       uint16 `json:"port"`
}
