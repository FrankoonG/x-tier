package controlapi

import "net/http"

const DomainGeodataPath = "/v1/domain/geodata"

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainGeodataPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainGeodataPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// GeodataUnbindRequest removes one name binding. The content-addressed blob
// stays in the protected inventory until an explicit prune.
type GeodataUnbindRequest struct {
	DomainMutationRequest
	Name string `json:"name"`
}
