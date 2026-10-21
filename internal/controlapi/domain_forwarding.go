package controlapi

import (
	"encoding/json"
	"net/http"
)

const (
	DomainForwardingPath       = "/v1/domain/forwarding"
	DomainForwardingStatePath  = "/v1/domain/forwarding/state"
	DomainForwardingStatusPath = "/v1/domain/forwarding/status"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainForwardingPath, Method: http.MethodGet},
		DomainRoute{Path: DomainForwardingPath, Method: http.MethodPut, Mutating: true},
		DomainRoute{Path: DomainForwardingPath, Method: http.MethodDelete, Mutating: true},
		DomainRoute{Path: DomainForwardingStatePath, Method: http.MethodPatch, Mutating: true},
		DomainRoute{Path: DomainForwardingStatusPath, Method: http.MethodPost},
	)
}

// ForwardIntentPutRequest installs a signed forwarding intent exactly as the
// CLI's `local forward put <id> --file <signed-intent.json>` does. Intent is
// the verbatim intent document ({"enabled","spec","manifest"}); the manifest
// is signed by the origin node and is verified by the owning daemon before
// any lease is created. The panel cannot produce or alter that signature.
type ForwardIntentPutRequest struct {
	DomainMutationRequest
	Create bool            `json:"create"`
	ID     string          `json:"id"`
	Intent json.RawMessage `json:"intent"`
}
