package controlapi

import "net/http"

const (
	DomainRouteIntentsPath       = "/v1/domain/routes"
	DomainRouteIntentStatePath   = "/v1/domain/routes/state"
	DomainRouteIntentExplainPath = "/v1/domain/routes/explain"
	DomainRouteIntentBindingPath = "/v1/domain/routes/binding"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentStatePath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentExplainPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentBindingPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRouteIntentBindingPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// RouteHopInput names one node of a path. The inbound and address used to
// reach it are derived, never configured.
type RouteHopInput struct {
	NodeID string `json:"node_id"`
}

type RoutePathInput struct {
	ID   string          `json:"id"`
	Hops []RouteHopInput `json:"hops"`
}

// RouteIntentInput is one route: node sequences to a terminal and the
// strategy (selector, race or bond) that combines them.
type RouteIntentInput struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Enabled        bool             `json:"enabled"`
	TerminalNodeID string           `json:"terminal_node_id"`
	Networks       []string         `json:"networks"`
	Strategy       string           `json:"strategy"`
	Paths          []RoutePathInput `json:"paths"`
}

// RouteIntentPutRequest creates (Create=true) or replaces an existing intent.
type RouteIntentPutRequest struct {
	DomainMutationRequest
	Create      bool             `json:"create"`
	RouteIntent RouteIntentInput `json:"route_intent"`
}

// RouteBindRequest selects a route intent as a user inbound's exit (PUT).
type RouteBindRequest struct {
	DomainMutationRequest
	InboundID     string `json:"inbound_id"`
	RouteIntentID string `json:"route_intent_id"`
}

// RouteUnbindRequest clears an inbound's route intent (DELETE). The inbound
// is disabled rather than silently falling back to direct egress.
type RouteUnbindRequest struct {
	DomainMutationRequest
	InboundID string `json:"inbound_id"`
}
