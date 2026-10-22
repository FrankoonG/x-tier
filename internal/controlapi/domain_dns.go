package controlapi

import "net/http"

const (
	DomainDNSPath        = "/v1/domain/dns"
	DomainDNSResolvePath = "/v1/domain/dns/resolve"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainDNSPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainDNSPath, Method: http.MethodPut, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
		DomainRoute{Path: DomainDNSResolvePath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// DNSPolicyInput replaces the whole rule-evaluation DNS policy. The schema
// version is owned by the daemon.
type DNSPolicyInput struct {
	DomainStrategy string              `json:"domain_strategy"`
	NameServers    []string            `json:"nameservers,omitempty"`
	Hosts          map[string][]string `json:"hosts,omitempty"`
	TimeoutMS      int                 `json:"timeout_ms,omitempty"`
}

// DNSPutRequest replaces the policy (DNS set) or removes it so the defaults
// apply (Reset=true, DNS absent). Exactly one of the two must be given.
type DNSPutRequest struct {
	DomainMutationRequest
	DNS   *DNSPolicyInput `json:"dns,omitempty"`
	Reset bool            `json:"reset,omitempty"`
}

type DNSResolveRequest struct {
	APIVersion int    `json:"api_version"`
	Host       string `json:"host"`
}
