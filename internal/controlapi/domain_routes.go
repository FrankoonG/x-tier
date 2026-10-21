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
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodGet},
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodPut, Mutating: true},
		DomainRoute{Path: DomainRouteIntentsPath, Method: http.MethodDelete, Mutating: true},
		DomainRoute{Path: DomainRouteIntentStatePath, Method: http.MethodPatch, Mutating: true},
		DomainRoute{Path: DomainRouteIntentExplainPath, Method: http.MethodPost},
		DomainRoute{Path: DomainRouteIntentBindingPath, Method: http.MethodPut, Mutating: true},
		DomainRoute{Path: DomainRouteIntentBindingPath, Method: http.MethodDelete, Mutating: true},
	)
}

type RouteHopInput struct {
	NodeID    string `json:"node_id"`
	InboundID string `json:"inbound_id"`
	Locator   string `json:"locator"`
	SourceIP  string `json:"source_ip,omitempty"`
}

type RoutePathInput struct {
	ID              string          `json:"id"`
	Hops            []RouteHopInput `json:"hops"`
	ExpectedRuntime string          `json:"expected_runtime_instance_id"`
}

// RouteIntentInput is version 1 (one direct locator) or version 2 (explicit
// paths through node-security bindings). The version is explicit because the
// two shapes are validated differently.
type RouteIntentInput struct {
	Version        uint32           `json:"version"`
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Enabled        bool             `json:"enabled"`
	TerminalNodeID string           `json:"terminal_node_id"`
	Locator        string           `json:"locator,omitempty"`
	SourceIP       string           `json:"source_ip,omitempty"`
	Networks       []string         `json:"networks"`
	Strategy       string           `json:"strategy"`
	Paths          []RoutePathInput `json:"paths,omitempty"`
	PeakTargets    []string         `json:"peak_targets,omitempty"`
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
