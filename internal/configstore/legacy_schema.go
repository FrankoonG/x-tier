package configstore

import (
	"bytes"
	"encoding/json"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/remotecontrol"
)

// The types in this file are the frozen wire shapes of historical schemas.
// They are deliberately private copies: a migration must keep decoding the
// document an older binary wrote even after the live types change or are
// deleted. Never point one of these fields at a live type that may evolve,
// except for the sections a later schema carries over unchanged (users, rules,
// DNS, VPN, remote nodes, connectivity), whose live types must stay compatible
// with the historical bytes until a schema bump says otherwise.

// configV1 is the explicit schema 1 document.
type configV1 struct {
	SchemaVersion int                         `json:"schema_version"`
	Revision      int64                       `json:"revision"`
	Node          nodeConfigV1                `json:"node"`
	System        systemConfigV1              `json:"system"`
	NodeInbound   []inboundConfigV1           `json:"node_inbound,omitempty"`
	Peers         []peerConfigV1              `json:"peers,omitempty"`
	XrayProfiles  map[string]xrayProfileV1    `json:"xray_profiles,omitempty"`
	PeerTrust     map[string]peerTrustGrantV1 `json:"peer_trust,omitempty"`
}

// configV2 is the complete schema 2 document, which unversioned documents
// also use.
type configV2 struct {
	SchemaVersion             int                              `json:"schema_version"`
	Revision                  int64                            `json:"revision"`
	Node                      nodeConfigV1                     `json:"node"`
	System                    systemConfigV1                   `json:"system"`
	NodeInbound               []inboundConfigV2                `json:"node_inbound,omitempty"`
	Peers                     []peerConfigV1                   `json:"peers,omitempty"`
	XrayProfiles              map[string]xrayProfileV1         `json:"xray_profiles,omitempty"`
	CarrierProfiles           map[string]carrierProfileV2      `json:"carrier_profiles,omitempty"`
	PeerTrust                 map[string]peerTrustGrantV1      `json:"peer_trust,omitempty"`
	NodeEgressGrants          map[string]json.RawMessage       `json:"node_egress_grants,omitempty"`
	RouteIntents              map[string]routeIntentV2         `json:"route_intents,omitempty"`
	Users                     map[string]User                  `json:"users,omitempty"`
	Rules                     map[string]RoutingRule           `json:"rules,omitempty"`
	DNS                       *DNSPolicy                       `json:"dns,omitempty"`
	GeoData                   map[string]string                `json:"geo_data,omitempty"`
	RemoteNodes               map[string]remotecontrol.Profile `json:"remote_nodes,omitempty"`
	Connectivity              map[string]connectivity.Profile  `json:"connectivity,omitempty"`
	NodeSecurity              map[string]json.RawMessage       `json:"node_security,omitempty"`
	VPN                       map[string]VPNService            `json:"vpn,omitempty"`
	Forwarding                map[string]json.RawMessage       `json:"forwarding,omitempty"`
	PeerCredentialQuarantines []peerCredentialQuarantineV2     `json:"peer_credential_quarantines,omitempty"`
}

type nodeConfigV1 struct {
	NodeID            string `json:"node_id,omitempty"`
	DisplayName       string `json:"display_name,omitempty"`
	Role              string `json:"role,omitempty"`
	PublicKey         string `json:"public_key,omitempty"`
	RendrPersistentID string `json:"rendr_persistent_id,omitempty"`
	RendrInstanceID   string `json:"rendr_instance_id,omitempty"`
	RendrCapable      bool   `json:"rendr_capable"`
	Disabled          bool   `json:"disabled,omitempty"`
	DisabledCause     string `json:"disabled_cause,omitempty"`
}

type systemConfigV1 struct {
	DataDir          string `json:"data_dir,omitempty"`
	LogLevel         string `json:"log_level,omitempty"`
	MaxNestedDepth   int    `json:"max_nested_depth,omitempty"`
	MaxResponseNodes int    `json:"max_response_nodes,omitempty"`
	MaxResponseBytes int    `json:"max_response_bytes,omitempty"`
	MaxCacheEntries  int    `json:"max_cache_entries,omitempty"`
	MaxFetchFanOut   int    `json:"max_fetch_fan_out,omitempty"`
}

// Frozen v1 nested shape: future inbound fields must never enter historical
// migration through the current struct's JSON tags.
type inboundConfigV1 struct {
	Kind          string `json:"kind"`
	Purpose       string `json:"purpose,omitempty"`
	Listen        string `json:"listen"`
	Enabled       bool   `json:"enabled"`
	XrayProfileID string `json:"xray_profile_id,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
	ExitPeer      string `json:"exit_peer,omitempty"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

type inboundConfigV2 struct {
	CarrierProfileID string           `json:"carrier_profile_id,omitempty"`
	Kind             string           `json:"kind,omitempty"`
	Purpose          string           `json:"purpose,omitempty"`
	Listen           string           `json:"listen"`
	Enabled          bool             `json:"enabled"`
	XrayProfileID    string           `json:"xray_profile_id,omitempty"`
	CertificateID    string           `json:"certificate_id,omitempty"`
	ExitPeer         string           `json:"exit_peer,omitempty"`
	RouteIntentID    string           `json:"route_intent_id,omitempty"`
	ManagedUsers     bool             `json:"managed_users,omitempty"`
	DisabledCause    string           `json:"disabled_cause,omitempty"`
	ID               string           `json:"id,omitempty"`
	Name             string           `json:"name,omitempty"`
	Protocol         string           `json:"protocol,omitempty"`
	Native           *nativeInboundV2 `json:"native,omitempty"`
}

type nativeInboundV2 struct {
	Settings       json.RawMessage `json:"settings,omitempty"`
	StreamSettings json.RawMessage `json:"stream_settings,omitempty"`
	Sniffing       json.RawMessage `json:"sniffing,omitempty"`
}

type peerConfigV1 struct {
	Name          string         `json:"name"`
	NodeID        string         `json:"node_id"`
	DisplayName   string         `json:"display_name,omitempty"`
	Addr          string         `json:"addr,omitempty"`
	Direction     string         `json:"direction"`
	XrayProfileID string         `json:"xray_profile_id,omitempty"`
	GatewayAddr   string         `json:"gateway_addr,omitempty"`
	NestedEnabled bool           `json:"nested_enabled"`
	Enabled       bool           `json:"enabled"`
	DisabledCause string         `json:"disabled_cause,omitempty"`
	RendrCapable  bool           `json:"rendr_capable"`
	InstanceID    string         `json:"rendr_instance_id,omitempty"`
	Children      []peerConfigV1 `json:"children,omitempty"`
}

type xrayProfileV1 struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	VLESS   *vlessProfileV1   `json:"vless,omitempty"`
	SOCKS   *socksProfileV1   `json:"socks,omitempty"`
	Options map[string]string `json:"options,omitempty"`
}

type vlessProfileV1 struct {
	CredentialMode         string `json:"credential_mode,omitempty"`
	UUID                   string `json:"uuid"`
	Flow                   string `json:"flow,omitempty"`
	Transport              string `json:"transport"`
	Security               string `json:"security"`
	ServerName             string `json:"server_name,omitempty"`
	CACertificateID        string `json:"ca_certificate_id,omitempty"`
	AllowInsecurePlaintext bool   `json:"allow_insecure_plaintext,omitempty"`
}

type socksProfileV1 struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type peerTrustGrantV1 struct {
	PeerNodeID string   `json:"peer_node_id"`
	Allow      []string `json:"allow"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	Audit      bool     `json:"audit"`
}

type carrierProfileV2 struct {
	Version                uint32          `json:"version"`
	Protocol               string          `json:"protocol"`
	CredentialMode         string          `json:"credential_mode"`
	Credential             string          `json:"credential,omitempty"`
	Method                 string          `json:"method,omitempty"`
	ServerKey              string          `json:"server_key,omitempty"`
	CertificateID          string          `json:"certificate_id,omitempty"`
	CACertificateID        string          `json:"ca_certificate_id,omitempty"`
	InboundStreamSettings  json.RawMessage `json:"inbound_stream_settings"`
	OutboundStreamSettings json.RawMessage `json:"outbound_stream_settings"`
}

type routeIntentV2 struct {
	Version        uint32        `json:"version"`
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Enabled        bool          `json:"enabled"`
	TerminalNodeID string        `json:"terminal_node_id"`
	Locator        string        `json:"locator"`
	SourceIP       string        `json:"source_ip,omitempty"`
	Networks       []string      `json:"networks"`
	Strategy       string        `json:"strategy"`
	Paths          []routePathV2 `json:"paths,omitempty"`
	PeakTargets    []string      `json:"peak_targets,omitempty"`
}

type routePathV2 struct {
	ID              string       `json:"id"`
	Hops            []routeHopV2 `json:"hops"`
	ExpectedRuntime string       `json:"expected_runtime_instance_id"`
}

type routeHopV2 struct {
	NodeID    string `json:"node_id"`
	InboundID string `json:"inbound_id"`
	Locator   string `json:"locator"`
	SourceIP  string `json:"source_ip,omitempty"`
}

type peerCredentialQuarantineV2 struct {
	CredentialFingerprint string   `json:"credential_fingerprint"`
	PeerNodeIDs           []string `json:"peer_node_ids"`
	Reason                string   `json:"reason"`
}

// decodeFrozen strictly decodes one complete historical document.
func decodeFrozen(payload []byte, target any) error {
	if err := preflightConfigJSON(payload); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return markContentError(err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return markContentError(err)
	}
	return nil
}

// migrateV1ToV2 lifts a frozen v1 document into the frozen v2 shape. Version 2
// only added sections, so every v1 value is carried over unchanged.
func migrateV1ToV2(legacy configV1) configV2 {
	result := configV2{
		SchemaVersion: 2,
		Revision:      legacy.Revision,
		Node:          legacy.Node,
		System:        legacy.System,
		Peers:         legacy.Peers,
		XrayProfiles:  legacy.XrayProfiles,
		PeerTrust:     legacy.PeerTrust,
	}
	if legacy.NodeInbound != nil {
		result.NodeInbound = make([]inboundConfigV2, len(legacy.NodeInbound))
		for i, in := range legacy.NodeInbound {
			result.NodeInbound[i] = inboundConfigV2{Kind: in.Kind, Purpose: in.Purpose, Listen: in.Listen, Enabled: in.Enabled, XrayProfileID: in.XrayProfileID, CertificateID: in.CertificateID, ExitPeer: in.ExitPeer, DisabledCause: in.DisabledCause}
		}
	}
	return result
}
