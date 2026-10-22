package controlapi

import "net/http"

const (
	DomainConnectivityPath              = "/v1/domain/connectivity"
	DomainConnectivityInterfacesPath    = "/v1/domain/connectivity/interfaces"
	DomainConnectivityProbePath         = "/v1/domain/connectivity/probe"
	DomainConnectivityMappingsPath      = "/v1/domain/connectivity/mappings"
	DomainConnectivityMappingStatusPath = "/v1/domain/connectivity/mappings/status"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainConnectivityPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityInterfacesPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityProbePath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityMappingStatusPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityMappingsPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityMappingsPath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConnectivityMappingsPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// ConnectivityProfileInput mirrors `local connectivity profile set`. The
// source is resolved against the daemon host's live interface inventory, so
// its generation is observed, never supplied by the client. Transport
// defaults to "udp" and LifetimeSeconds to 60, as in the CLI.
type ConnectivityProfileInput struct {
	ID              string `json:"id"`
	Protocol        string `json:"protocol"`
	Transport       string `json:"transport,omitempty"`
	Gateway         string `json:"gateway"`
	Source          string `json:"source"`
	InterfaceIndex  int    `json:"interface_index"`
	InternalPort    uint32 `json:"internal_port"`
	ExternalPort    uint32 `json:"external_port"`
	InboundID       string `json:"inbound_id"`
	LifetimeSeconds uint32 `json:"lifetime_seconds,omitempty"`
	DeviceURL       string `json:"device_url,omitempty"`
	Enabled         bool   `json:"enabled"`
	TrustedNetwork  bool   `json:"trusted_network"`
}

// ConnectivityProfilePutRequest creates (Create=true) or replaces a profile.
type ConnectivityProfilePutRequest struct {
	DomainMutationRequest
	Create  bool                     `json:"create"`
	Profile ConnectivityProfileInput `json:"profile"`
}

// ConnectivityProbeRequest is a diagnostic STUN probe from one explicit local
// source. The socket is closed afterwards; the observation is never a usable
// candidate or proof of peer reachability.
type ConnectivityProbeRequest struct {
	DomainRequest
	Helper         string `json:"helper"`
	Source         string `json:"source"`
	InterfaceIndex int    `json:"interface_index,omitempty"`
	SourcePort     uint32 `json:"source_port,omitempty"`
}

// ConnectivityMappingAddRequest asks the owning daemon to create one gateway
// lease for a configured profile. Revision is the configuration revision.
type ConnectivityMappingAddRequest struct {
	DomainMutationRequest
	ID        string `json:"id"`
	ProfileID string `json:"profile_id"`
}

// ConnectivityMappingHandleRequest renews (PATCH) or removes (DELETE) one
// owned lease. The handle must match the daemon's current owner generation and
// fence; a stale or foreign handle is refused.
type ConnectivityMappingHandleRequest struct {
	DomainMutationRequest
	ID              string `json:"id"`
	OwnerGeneration string `json:"owner_generation"`
	Fence           uint64 `json:"fence"`
}
