package controlapi

import "net/http"

const DomainGeodataPath = "/v1/domain/geodata"

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainGeodataPath, Method: http.MethodGet},
		DomainRoute{Path: DomainGeodataPath, Method: http.MethodDelete, Mutating: true},
	)
}

// GeodataUnbindRequest removes one name binding. The content-addressed blob
// stays in the protected inventory until an explicit prune.
type GeodataUnbindRequest struct {
	DomainMutationRequest
	Name string `json:"name"`
}
