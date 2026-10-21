package controlapi

import "net/http"

const (
	DomainNodeSecurityPath       = "/v1/domain/node-security"
	DomainNodeSecurityStatusPath = "/v1/domain/node-security/status"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainNodeSecurityPath, Method: http.MethodGet},
		DomainRoute{Path: DomainNodeSecurityPath, Method: http.MethodPut, Mutating: true},
		DomainRoute{Path: DomainNodeSecurityPath, Method: http.MethodDelete, Mutating: true},
		DomainRoute{Path: DomainNodeSecurityStatusPath, Method: http.MethodPost},
	)
}

// NodeSecurityBindingInput mirrors the CLI binding file. AllowRelay is an
// explicit local consent: omitting it (including on replace) means false.
type NodeSecurityBindingInput struct {
	CredentialMode            string `json:"credential_mode,omitempty"`
	Mode                      string `json:"mode"`
	BookID                    string `json:"book_id"`
	PeerName                  string `json:"peer_name"`
	LocalInboundID            string `json:"local_inbound_id,omitempty"`
	RemoteInboundID           string `json:"remote_inbound_id,omitempty"`
	ExpectedRuntimeInstanceID string `json:"expected_runtime_instance_id,omitempty"`
	Enabled                   bool   `json:"enabled"`
	AllowRelay                bool   `json:"allow_relay,omitempty"`
}

// NodeSecurityPutRequest creates (Create=true) or replaces a binding.
type NodeSecurityPutRequest struct {
	DomainMutationRequest
	Create  bool                     `json:"create"`
	ID      string                   `json:"id"`
	Binding NodeSecurityBindingInput `json:"binding"`
}
