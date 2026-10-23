package controlapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	DomainAPIVersion = 1

	DomainLocalPath            = "/v1/domain/local"
	DomainIdentityPath         = "/v1/domain/identity"
	DomainIdentityInitPath     = "/v1/domain/identity/init"
	DomainSettingsPath         = "/v1/domain/settings"
	// DomainStatusPath is the daemon status (GET /v1/status) as a domain
	// read, so remote full control can read a node's runtime.
	DomainStatusPath = "/v1/domain/status"
	DomainInboundsPath         = "/v1/domain/inbounds"
	DomainInboundStatePath     = "/v1/domain/inbounds/state"
	DomainInboundProtocolsPath = "/v1/domain/inbound-protocols"
	DomainRuntimeReloadPath    = "/v1/domain/runtime/reload"
	DomainConfigRestorePath    = "/v1/domain/config/restore-last-good"
)

// DomainRoute is the exact, closed route set shared by the authenticated
// control server and the browser bridge. Mutating describes backend state, not
// whether the HTTP method requires browser CSRF protection.
//
// Secret, Reauth and Remote are the exposure rules of 11 §13.2. Each must be
// declared: their zero values are invalid and registration panics, so no
// route reaches the bridge without a reviewed answer to all three. The bridge
// and the control server enforce them; ValidateDomainRoute ties them together.
type DomainRoute struct {
	Path     string
	Method   string
	Mutating bool
	Secret   SecretClass
	Reauth   ReauthPolicy
	Remote   RemotePolicy
}

// SecretClass says whether a route's request or response body carries a node
// secret: a realm key of any epoch or anything derived from one (a join
// token, a forward grant, an inbound credential), the NodeSeed, a recipient
// private key or a backup (11 §13.2). Operator-set user credentials are
// configuration the full-control tier manages remotely (11 §14.2) and are not
// classed here.
type SecretClass uint8

const (
	secretUndeclared SecretClass = iota
	// SecretNone: neither body carries a node secret.
	SecretNone
	// SecretRequest: the request body carries one (a join token).
	SecretRequest
	// SecretResponse: the response body carries one (an exported token).
	SecretResponse
)

func (c SecretClass) String() string {
	switch c {
	case SecretNone:
		return "none"
	case SecretRequest:
		return "request"
	case SecretResponse:
		return "response"
	default:
		return "undeclared"
	}
}

// ReauthPolicy says whether the bridge requires the Web password to have been
// entered again in this session within ReauthWindow.
type ReauthPolicy uint8

const (
	reauthUndeclared ReauthPolicy = iota
	ReauthNone
	// ReauthRecentPassword: the session must have confirmed the password
	// within ReauthWindow. A dry run of a SecretRequest route is exempt: it
	// only previews and carries nothing out (11 §13.2, 16 §3.8).
	ReauthRecentPassword
)

// RemotePolicy says whether a route may be called on another node through
// remote full control (11 §14.2). The target node enforces it.
type RemotePolicy uint8

const (
	remoteUndeclared RemotePolicy = iota
	RemoteDenied
	RemoteAllowed
)

// ReauthWindow is how recent a password confirmation must be (11 §13.2).
const ReauthWindow = 5 * time.Minute

// TargetNodeHeader names the node a remote full-control request is for
// (14 WP2.10, P1). A route that is not RemoteAllowed always refuses it, and
// until remote full control lands every route does.
const TargetNodeHeader = "X-Xtier-Target-Node"

// CarriesSecret reports a route whose request or response carries a node
// secret. Such a route is never cached, batched or callable remotely, and
// its response is never stored by a browser or proxy.
func (r DomainRoute) CarriesSecret() bool {
	return r.Secret == SecretRequest || r.Secret == SecretResponse
}

// NeedsReauth reports whether a call with the given dry_run flag needs a
// recent password confirmation.
func (r DomainRoute) NeedsReauth(dryRun bool) bool {
	if r.Reauth != ReauthRecentPassword {
		return false
	}
	return !(dryRun && r.Secret == SecretRequest)
}

// RemoteCallable reports whether remote full control may call the route.
func (r DomainRoute) RemoteCallable() bool { return r.Remote == RemoteAllowed }

// ErrDomainRouteInvalid reports a route declaration that breaks the exposure
// rules.
var ErrDomainRouteInvalid = errors.New("controlapi: invalid domain route declaration")

// ValidateDomainRoute checks a declaration: all three exposure fields set,
// and a route carrying a secret is a POST that needs a recent password and is
// never callable remotely (11 §13.2, §14.2; a POST, so browsers and caches
// never prefetch it). Only a non-GET route can ask for re-authentication,
// since the bridge decides it from the request body.
func ValidateDomainRoute(route DomainRoute) error {
	switch {
	case route.Path == "" || route.Method == "":
		return fmt.Errorf("%w: path and method are required", ErrDomainRouteInvalid)
	case route.Secret == secretUndeclared || route.Secret > SecretResponse:
		return fmt.Errorf("%w: %s %s does not declare Secret", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.Reauth == reauthUndeclared || route.Reauth > ReauthRecentPassword:
		return fmt.Errorf("%w: %s %s does not declare Reauth", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.Remote == remoteUndeclared || route.Remote > RemoteAllowed:
		return fmt.Errorf("%w: %s %s does not declare Remote", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.CarriesSecret() && route.Method != http.MethodPost:
		return fmt.Errorf("%w: %s %s carries a secret and is not a POST", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.CarriesSecret() && route.Reauth != ReauthRecentPassword:
		return fmt.Errorf("%w: %s %s carries a secret without re-authentication", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.CarriesSecret() && route.Remote != RemoteDenied:
		return fmt.Errorf("%w: %s %s carries a secret and is callable remotely", ErrDomainRouteInvalid, route.Method, route.Path)
	case route.Reauth == ReauthRecentPassword && route.Method == http.MethodGet:
		return fmt.Errorf("%w: %s %s asks for re-authentication on a GET", ErrDomainRouteInvalid, route.Method, route.Path)
	}
	return nil
}

var domainRoutes []DomainRoute

func init() {
	// Identity (and the seed behind it) and a restore of the last good
	// configuration stay local: remote full control never reaches them
	// (11 §14.2). Status reads, settings, inbounds and reload are remote.
	registerDomainRoutes(
		DomainRoute{Path: DomainLocalPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainStatusPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainIdentityPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainIdentityInitPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainIdentityPath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainSettingsPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainSettingsPath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundsPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundsPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundsPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundsPath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundsPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundProtocolsPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainInboundStatePath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainRuntimeReloadPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainConfigRestorePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
	)
}

func DomainRoutes() []DomainRoute {
	return append([]DomainRoute(nil), domainRoutes...)
}

func LookupDomainRoute(path, method string) (DomainRoute, bool) {
	for _, route := range domainRoutes {
		if route.Path == path && route.Method == method {
			return route, true
		}
	}
	return DomainRoute{}, false
}

func IsDomainPath(path string) bool {
	for _, route := range domainRoutes {
		if route.Path == path {
			return true
		}
	}
	return false
}

type DomainRequest struct {
	APIVersion int `json:"api_version"`
}

type DomainMutationRequest struct {
	APIVersion int    `json:"api_version"`
	Revision   int64  `json:"revision"`
	DryRun     bool   `json:"dry_run"`
	RequestID  string `json:"request_id"`
}

type DomainError struct {
	APIVersion   int                   `json:"api_version"`
	OK           bool                  `json:"ok"`
	ErrorCode    string                `json:"error_code"`
	Message      string                `json:"message"`
	Applied      *bool                 `json:"applied,omitempty"`
	Outcome      MutationOutcome       `json:"outcome,omitempty"`
	Preparations []MutationPreparation `json:"preparations,omitempty"`
	// Operation is the 1-based position of the batch operation that failed.
	Operation int `json:"operation,omitempty"`
	// Nodes are the nodes a refusal names, when it names any: the nodes an
	// adoption would put in two realms of one tree (10 §3.3).
	Nodes []string `json:"nodes,omitempty"`
}

type MutationPreparation struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	NodeID string `json:"node_id,omitempty"`
}

type IdentityInitRequest struct {
	DomainMutationRequest
	Name string `json:"name,omitempty"`
}

type IdentityRenameRequest struct {
	DomainMutationRequest
	Name string `json:"name"`
}

type SettingsPatch struct {
	LogLevel         *string `json:"log_level,omitempty"`
	MaxPathHops      *int    `json:"max_path_hops,omitempty"`
	MaxResponseNodes *int    `json:"max_response_nodes,omitempty"`
	MaxResponseBytes *int    `json:"max_response_bytes,omitempty"`
	MaxCacheEntries  *int    `json:"max_cache_entries,omitempty"`
	MaxFetchFanOut   *int    `json:"max_fetch_fan_out,omitempty"`
	// Transit replaces the whole node-local transit setting (13 §5.9):
	// {"serve", "port_mapping": {"enabled", "port_range"}, "kernel"}.
	Transit json.RawMessage `json:"transit,omitempty"`
}

type SettingsUpdateRequest struct {
	DomainMutationRequest
	Settings SettingsPatch `json:"settings"`
}

// InboundPutRequest sets the historical node-vless listener by kind. Every
// other inbound is created and updated by ID.
type InboundPutRequest struct {
	DomainMutationRequest
	Kind          string  `json:"kind"`
	Listen        *string `json:"listen,omitempty"`
	Purpose       *string `json:"purpose,omitempty"`
	CertificateID *string `json:"certificate_id,omitempty"`
}

type InboundStateRequest struct {
	DomainMutationRequest
	Kind    string `json:"kind,omitempty"`
	ID      string `json:"id,omitempty"`
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
}

type NativeInboundInput struct {
	Settings       json.RawMessage `json:"settings,omitempty"`
	StreamSettings json.RawMessage `json:"stream_settings,omitempty"`
	Sniffing       json.RawMessage `json:"sniffing,omitempty"`
}
type InboundCreateRequest struct {
	DomainMutationRequest
	ID            string              `json:"id"`
	Name          string              `json:"name,omitempty"`
	Protocol      string              `json:"protocol"`
	Purpose       string              `json:"purpose"`
	Listen        string              `json:"listen,omitempty"`
	CertificateID string              `json:"certificate_id,omitempty"`
	RouteIntentID string              `json:"route_intent_id,omitempty"`
	ManagedUsers  bool                `json:"managed_users,omitempty"`
	Native        *NativeInboundInput `json:"native,omitempty"`
}
type InboundUpdateRequest struct {
	DomainMutationRequest
	ID            string              `json:"id"`
	Name          *string             `json:"name,omitempty"`
	Protocol      *string             `json:"protocol,omitempty"`
	Purpose       *string             `json:"purpose,omitempty"`
	Listen        *string             `json:"listen,omitempty"`
	CertificateID *string             `json:"certificate_id,omitempty"`
	RouteIntentID *string             `json:"route_intent_id,omitempty"`
	ManagedUsers  *bool               `json:"managed_users,omitempty"`
	Native        *NativeInboundInput `json:"native,omitempty"`
}
type InboundRemoveRequest struct {
	DomainMutationRequest
	ID string `json:"id"`
}

type RuntimeReloadRequest struct {
	DomainMutationRequest
}

type ConfigRestoreRequest struct {
	DomainMutationRequest
}
