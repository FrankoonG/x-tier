package controlapi

import "net/http"

const (
	DomainVPNPath             = "/v1/domain/vpn"
	DomainVPNStatePath        = "/v1/domain/vpn/state"
	DomainVPNStatusPath       = "/v1/domain/vpn/status"
	DomainVPNCapabilitiesPath = "/v1/domain/vpn/capabilities"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainVPNPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainVPNPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainVPNPath, Method: http.MethodDelete, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainVPNStatePath, Method: http.MethodPatch, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainVPNStatusPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainVPNCapabilitiesPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

type VPNUserBindingInput struct {
	UserID    string   `json:"user_id"`
	Addresses []string `json:"addresses"`
}

// VPNServiceInput mirrors the CLI's private VPN file. PSK is write-only: an
// empty PSK on replace keeps the saved one only while the protocol and auth
// mode are unchanged; no read ever returns it.
type VPNServiceInput struct {
	ID            string                `json:"id"`
	Enabled       bool                  `json:"enabled"`
	Protocol      string                `json:"protocol"`
	Listen        string                `json:"listen,omitempty"`
	Pool          string                `json:"pool,omitempty"`
	MTU           uint16                `json:"mtu,omitempty"`
	DNS           []string              `json:"dns,omitempty"`
	LocalID       string                `json:"local_id,omitempty"`
	Auth          string                `json:"auth,omitempty"`
	CertificateID string                `json:"certificate_id,omitempty"`
	PSK           string                `json:"psk,omitempty"`
	Users         []VPNUserBindingInput `json:"users"`
}

// VPNPutRequest creates (Create=true) or replaces an existing VPN service.
type VPNPutRequest struct {
	DomainMutationRequest
	Create  bool            `json:"create"`
	Service VPNServiceInput `json:"service"`
}
