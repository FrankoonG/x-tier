package controlapi

import "net/http"

const (
	DomainUsersPath       = "/v1/domain/users"
	DomainUserStatePath   = "/v1/domain/users/state"
	DomainUserResetPath   = "/v1/domain/users/reset-traffic"
	DomainUserRuntimePath = "/v1/domain/users/runtime"
	DomainUserKickPath    = "/v1/domain/users/kick"
	DomainUserSharePath   = "/v1/domain/users/share"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainUsersPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUsersPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUsersPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUserStatePath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUserResetPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUserRuntimePath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUserKickPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainUserSharePath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// UserCredentialInput is write-only. An empty Secret keeps the saved secret
// when the protocol, kind and method are unchanged; it never reveals it.
type UserCredentialInput struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Secret  string `json:"secret,omitempty"`
	Method  string `json:"method,omitempty"`
}

type UserInput struct {
	ID                     string                         `json:"id"`
	Username               string                         `json:"username"`
	Enabled                bool                           `json:"enabled"`
	Comment                string                         `json:"comment,omitempty"`
	ExpiresAt              uint64                         `json:"expires_at,omitempty"`
	TrafficLimitBytes      uint64                         `json:"traffic_limit_bytes,omitempty"`
	UploadBytesPerSecond   uint64                         `json:"upload_bytes_per_second,omitempty"`
	DownloadBytesPerSecond uint64                         `json:"download_bytes_per_second,omitempty"`
	MaxSessions            uint32                         `json:"max_sessions,omitempty"`
	InboundIDs             []string                       `json:"inbound_ids"`
	RouteIntentID          string                         `json:"route_intent_id,omitempty"`
	Credentials            map[string]UserCredentialInput `json:"credentials"`
}

// UserPutRequest creates (Create=true) or replaces an existing user. The two
// are distinct so a stale editor can never silently create or overwrite.
type UserPutRequest struct {
	DomainMutationRequest
	Create bool      `json:"create"`
	User   UserInput `json:"user"`
}

type UserKickRequest struct {
	DomainMutationRequest
	ID        string `json:"id"`
	SessionID string `json:"session_id,omitempty"`
}

// UserShareRequest asks for a client link that carries the user's secret.
// It is an explicit, non-mutating reveal for an authenticated operator.
type UserShareRequest struct {
	APIVersion       int    `json:"api_version"`
	ID               string `json:"id"`
	InboundID        string `json:"inbound_id"`
	Host             string `json:"host"`
	Port             uint16 `json:"port"`
	Format           string `json:"format"`
	Name             string `json:"name,omitempty"`
	ServerName       string `json:"server_name,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
}
