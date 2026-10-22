package controlapi

import "net/http"

const DomainFlowsPath = "/v1/domain/flows"

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainFlowsPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// FlowListRequest pages the daemon's observed flows. Limit 0 means the CLI
// default of 32; otherwise it must be 1..64.
type FlowListRequest struct {
	APIVersion int `json:"api_version"`
	Cursor     int `json:"cursor"`
	Limit      int `json:"limit,omitempty"`
}
