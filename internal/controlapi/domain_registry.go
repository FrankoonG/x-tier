package controlapi

// registerDomainRoutes lets each feature declare its routes in its own file.
// It runs from package init, before any server or bridge reads the table, so
// the closed-route guarantee of DomainRoutes is unchanged at runtime. A route
// that does not declare its exposure rules, or breaks them, is refused before
// anything is added.
func registerDomainRoutes(routes ...DomainRoute) {
	for _, route := range routes {
		if err := ValidateDomainRoute(route); err != nil {
			panic(err.Error())
		}
	}
	for _, route := range routes {
		if _, ok := LookupDomainRoute(route.Path, route.Method); ok {
			panic("controlapi: duplicate domain route " + route.Method + " " + route.Path)
		}
		domainRoutes = append(domainRoutes, route)
	}
}

// DomainIDRequest addresses one resource by ID for a non-mutating POST read
// or a runtime action. The bridge rejects query strings, so per-item reads
// carry their ID in the body.
type DomainIDRequest struct {
	APIVersion int    `json:"api_version"`
	ID         string `json:"id"`
}

// DomainIDMutationRequest is a mutation addressed to one resource by ID.
type DomainIDMutationRequest struct {
	DomainMutationRequest
	ID string `json:"id"`
}

// DomainStateRequest enables or disables one resource by ID.
type DomainStateRequest struct {
	DomainMutationRequest
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}
