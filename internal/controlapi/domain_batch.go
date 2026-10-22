package controlapi

import (
	"encoding/json"
	"net/http"
)

const DomainBatchPath = "/v1/domain/batch"

// MaxDomainBatchOperations bounds one batch; a list page selects at most a
// few pages of rows.
const MaxDomainBatchOperations = 500

func init() {
	registerDomainRoutes(DomainRoute{Path: DomainBatchPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed})
}

// DomainBatchOperation is one item operation of a batch: the method and path
// of a single-item mutation route and its body. The body's own request fields
// (api_version, revision, dry_run, request_id) are ignored; the batch's apply.
type DomainBatchOperation struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body"`
}

// DomainBatchRequest applies several item operations as one configuration
// change: one revision check, one preview, one new revision, all or none.
// Only item operations may be batched: state changes, removals and counter
// resets of listed items.
type DomainBatchRequest struct {
	DomainMutationRequest
	Operations []DomainBatchOperation `json:"operations"`
}
