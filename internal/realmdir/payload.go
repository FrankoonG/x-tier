package realmdir

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Payload is the body of one directory record (12 §2.2). Records carry no
// secret and nothing derived from a realm key; the forward grant is the one
// ciphertext (11 §7).
type Payload interface {
	// Kind is the record kind the payload belongs to.
	Kind() addressbook.Kind
	resource() string
	tombstone() bool
	validate(scope addressbook.SigningScope) error
}

// Software lists the versions a node runs; display only.
type Software struct {
	XTier string `json:"xtier_version"`
	Rendr string `json:"rendr_version"`
	Xray  string `json:"xray_version"`
}

// TransitOffer comes from the node's local transit setting (13 §5.9).
type TransitOffer struct {
	Serve       bool `json:"serve"`
	PortMapping bool `json:"port_mapping"`
}

// MemberProfile is a node's card in its realm: the roster record of 11.
type MemberProfile struct {
	NodeID identity.NodeID `json:"node_id"`
	// IdentityPublic is the Ed25519 identity key in identity.PublicIdentity
	// form; NodeID must be its fingerprint.
	IdentityPublic string `json:"identity_public"`
	// KeyAgreementPublic is the X25519 recipient key derived from the
	// NodeSeed (11 §5.2), unpadded base64url of 32 bytes.
	KeyAgreementPublic string       `json:"key_agreement_public"`
	DisplayName        string       `json:"display_name"`
	Software           Software     `json:"software"`
	Transit            TransitOffer `json:"transit"`
}

// MemberPresence is a node's liveness heartbeat.
type MemberPresence struct {
	NodeID identity.NodeID `json:"node_id"`
	// MappingCapacity is how many more mapping leases the node accepts;
	// zero refuses (13 §3).
	MappingCapacity uint64 `json:"mapping_capacity"`
}

// LocatorNetwork says which traffic the inbound carries.
type LocatorNetwork struct {
	Stream bool `json:"stream"`
	Packet bool `json:"packet"`
}

// LocatorTransport carries the public transport parameters a client needs.
type LocatorTransport struct {
	Type        string `json:"type"`
	Path        string `json:"path"`
	Host        string `json:"host"`
	ServiceName string `json:"service_name"`
}

// Locator is one address of an inbound. Public versus private is judged by
// the client from the address (13 §3).
type Locator struct {
	Address string `json:"address"`
}

// LocatorSecurity carries the server pins of an inbound. The server keys
// behind them are random per inbound, never derived from a realm key
// (11 §8.2), and clients must pin them.
type LocatorSecurity struct {
	Kind string `json:"kind"`
	// TLSCertSHA256 is the SHA-256 of the whole leaf certificate (xray's
	// pinnedPeerCertSha256), lower-case hex.
	TLSCertSHA256 string `json:"tls_cert_sha256"`
	// TLSServerName is the SNI a client sends to a TLS inbound.
	TLSServerName     string `json:"tls_server_name"`
	RealityPublicKey  string `json:"reality_public_key"`
	RealityShortID    string `json:"reality_short_id"`
	RealityServerName string `json:"reality_server_name"`
	Fingerprint       string `json:"fingerprint"`
}

// InboundLocator is the public description of one node or both inbound.
type InboundLocator struct {
	NodeID identity.NodeID `json:"node_id"`
	// InboundID is the stable inbound ID that enters credential derivation
	// (11 §4). On the wire it is the stream resource.
	InboundID string           `json:"resource_id"`
	Purpose   string           `json:"purpose"`
	Protocol  string           `json:"protocol"`
	Network   LocatorNetwork   `json:"network"`
	Transport LocatorTransport `json:"transport"`
	Locators  []Locator        `json:"locators"`
	Security  LocatorSecurity  `json:"security"`
	Flow      string           `json:"flow"`
}

// LocatorRemoval withdraws a published inbound (a tombstone).
type LocatorRemoval struct {
	InboundID string `json:"resource_id"`
	Tombstone bool   `json:"tombstone"`
}

// RealmInfo carries a realm's display name. Several holders of the realm key
// may write it; readers take the greatest (version, signer, digest).
type RealmInfo struct {
	RealmID     realm.RealmID `json:"realm_id"`
	DisplayName string        `json:"display_name"`
	Version     uint64        `json:"version"`
}

// ChildLink is a parent's link to a child and its last-layer mark. It lives
// in the child realm and is written by members of the parent.
type ChildLink struct {
	ParentRealmID    realm.RealmID `json:"parent_realm_id"`
	ChildRealmID     realm.RealmID `json:"child_realm_id"`
	ChildDisplayName string        `json:"child_display_name"`
	LastLayer        bool          `json:"last_layer"`
	Version          uint64        `json:"version"`
}

// ForwardGrant is an ancestor's wrapped forward grant G(A→Z), stored in the
// grantee realm Z and opened with Z's key (11 §7). The grantee is the home
// realm and GranteeEpoch must equal the record's epoch.
type ForwardGrant struct {
	Ancestor      realm.RealmID `json:"resource_id"`
	AncestorEpoch realm.Epoch   `json:"ancestor_epoch"`
	GranteeEpoch  realm.Epoch   `json:"grantee_epoch"`
	// Ciphertext is the AES-256-GCM output of realmkey.WrapGrant, unpadded
	// base64url.
	Ciphertext string `json:"ciphertext"`
}

var identityKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func (MemberProfile) Kind() addressbook.Kind  { return addressbook.MemberProfile }
func (MemberPresence) Kind() addressbook.Kind { return addressbook.MemberPresence }
func (InboundLocator) Kind() addressbook.Kind { return addressbook.InboundLocator }
func (LocatorRemoval) Kind() addressbook.Kind { return addressbook.InboundLocator }
func (RealmInfo) Kind() addressbook.Kind      { return addressbook.RealmInfo }
func (ChildLink) Kind() addressbook.Kind      { return addressbook.ChildLink }
func (ForwardGrant) Kind() addressbook.Kind   { return addressbook.ForwardGrant }

func (MemberProfile) resource() string    { return "" }
func (MemberPresence) resource() string   { return "" }
func (p InboundLocator) resource() string { return p.InboundID }
func (p LocatorRemoval) resource() string { return p.InboundID }
func (RealmInfo) resource() string        { return "" }
func (ChildLink) resource() string        { return "" }
func (p ForwardGrant) resource() string   { return string(p.Ancestor) }

func (MemberProfile) tombstone() bool  { return false }
func (MemberPresence) tombstone() bool { return false }
func (InboundLocator) tombstone() bool { return false }
func (LocatorRemoval) tombstone() bool { return true }
func (RealmInfo) tombstone() bool      { return false }
func (ChildLink) tombstone() bool      { return false }
func (ForwardGrant) tombstone() bool   { return false }

// Limits of record contents (12 §6.2 and field sanity bounds).
const (
	// MaxLocatorsPerNode bounds the inbounds one node publishes per realm.
	MaxLocatorsPerNode = 8
	// MaxAddressesPerLocator bounds the addresses of one inbound.
	MaxAddressesPerLocator = 8
	maxDisplayNameBytes    = 64
	maxVersionTextBytes    = 64
	maxTransportTextBytes  = 256
	maxGrantCiphertext     = 128
)

func (p MemberProfile) validate(scope addressbook.SigningScope) error {
	if !ownedBy(p.NodeID, scope) || !validDisplayName(p.DisplayName) ||
		!validVersionText(p.Software.XTier) || !validVersionText(p.Software.Rendr) || !validVersionText(p.Software.Xray) {
		return addressbook.ErrSchema
	}
	if _, err := profilePublicKey(p); err != nil {
		return err
	}
	key, err := base64.RawURLEncoding.DecodeString(p.KeyAgreementPublic)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != p.KeyAgreementPublic || allZero(key) {
		return addressbook.ErrSchema
	}
	return nil
}

// profilePublicKey returns the identity key a profile carries after checking
// that the profile's NodeID fingerprints it.
func profilePublicKey(p MemberProfile) (ed25519.PublicKey, error) {
	public := identity.PublicIdentity{Version: identity.IdentityVersion, Algorithm: identity.IdentityAlgorithm, NodeID: p.NodeID, PublicKey: p.IdentityPublic}
	if public.Validate() != nil {
		return nil, addressbook.ErrSchema
	}
	raw, err := identityKeyEncoding.DecodeString(strings.ToUpper(p.IdentityPublic))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, addressbook.ErrSchema
	}
	return ed25519.PublicKey(raw), nil
}

func (p MemberPresence) validate(scope addressbook.SigningScope) error {
	if !ownedBy(p.NodeID, scope) {
		return addressbook.ErrSchema
	}
	return nil
}

var locatorProtocols = map[string]bool{"vless": true, "trojan": true, "vmess": true, "hysteria2": true}
var locatorTransports = map[string]bool{"tcp": true, "ws": true, "grpc": true, "xhttp": true, "httpupgrade": true, "quic": true}

func (p InboundLocator) validate(scope addressbook.SigningScope) error {
	if !ownedBy(p.NodeID, scope) || p.InboundID != scope.ResourceID || !addressbook.ValidResourceID(p.InboundID) ||
		(p.Purpose != "node" && p.Purpose != "both") || !locatorProtocols[p.Protocol] ||
		(!p.Network.Stream && !p.Network.Packet) || !locatorTransports[p.Transport.Type] ||
		!validText(p.Transport.Path, maxTransportTextBytes) || !validHostOrEmpty(p.Transport.Host) ||
		!validText(p.Transport.ServiceName, maxTransportTextBytes) ||
		len(p.Locators) == 0 || len(p.Locators) > MaxAddressesPerLocator || !validText(p.Flow, 64) {
		return addressbook.ErrSchema
	}
	seen := map[string]bool{}
	for _, locator := range p.Locators {
		if !validAddress(locator.Address) || seen[locator.Address] {
			return addressbook.ErrSchema
		}
		seen[locator.Address] = true
	}
	return validateSecurity(p.Security, p.Protocol)
}

func validateSecurity(s LocatorSecurity, protocol string) error {
	switch s.Kind {
	case "tls":
		if !validHex(s.TLSCertSHA256, 32) || !validHostOrEmpty(s.TLSServerName) ||
			s.RealityPublicKey != "" || s.RealityShortID != "" || s.RealityServerName != "" {
			return addressbook.ErrSchema
		}
	case "reality":
		key, err := base64.RawURLEncoding.DecodeString(s.RealityPublicKey)
		if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != s.RealityPublicKey ||
			len(s.RealityShortID) > 16 || len(s.RealityShortID)%2 != 0 || (s.RealityShortID != "" && !validHex(s.RealityShortID, len(s.RealityShortID)/2)) ||
			!validHost(s.RealityServerName) || s.TLSCertSHA256 != "" || s.TLSServerName != "" || protocol == "hysteria2" {
			return addressbook.ErrSchema
		}
	case "none":
		// Allowed only on isolated test endpoints; the inbound compiler
		// refuses plaintext public listeners (12 §8).
		if s.TLSCertSHA256 != "" || s.TLSServerName != "" || s.RealityPublicKey != "" || s.RealityShortID != "" || s.RealityServerName != "" {
			return addressbook.ErrSchema
		}
	default:
		return addressbook.ErrSchema
	}
	if !validText(s.Fingerprint, 32) {
		return addressbook.ErrSchema
	}
	return nil
}

func (p LocatorRemoval) validate(scope addressbook.SigningScope) error {
	if !p.Tombstone || p.InboundID != scope.ResourceID || !addressbook.ValidResourceID(p.InboundID) {
		return addressbook.ErrSchema
	}
	return nil
}

func (p RealmInfo) validate(scope addressbook.SigningScope) error {
	if p.RealmID != scope.RealmID || !validDisplayName(p.DisplayName) || p.Version == 0 {
		return addressbook.ErrSchema
	}
	return nil
}

func (p ChildLink) validate(scope addressbook.SigningScope) error {
	if p.ChildRealmID != scope.RealmID || !addressbook.ValidRealmID(p.ParentRealmID) || p.ParentRealmID == p.ChildRealmID ||
		!validDisplayName(p.ChildDisplayName) || p.Version == 0 {
		return addressbook.ErrSchema
	}
	return nil
}

func (p ForwardGrant) validate(scope addressbook.SigningScope) error {
	if string(p.Ancestor) != scope.ResourceID || !addressbook.ValidRealmID(p.Ancestor) || p.Ancestor == scope.RealmID ||
		p.AncestorEpoch < realm.FirstEpoch || p.GranteeEpoch != scope.RealmEpoch {
		return addressbook.ErrSchema
	}
	raw, err := base64.RawURLEncoding.DecodeString(p.Ciphertext)
	if err != nil || len(raw) == 0 || len(raw) > maxGrantCiphertext || base64.RawURLEncoding.EncodeToString(raw) != p.Ciphertext {
		return addressbook.ErrSchema
	}
	return nil
}

func ownedBy(node identity.NodeID, scope addressbook.SigningScope) bool {
	_, err := identity.ParseNodeID(string(node))
	return err == nil && string(node) == scope.SignerNodeID
}

func allZero(raw []byte) bool {
	var any byte
	for _, b := range raw {
		any |= b
	}
	return any == 0
}

func validText(value string, max int) bool {
	if len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validDisplayName(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && validText(value, maxDisplayNameBytes)
}

func validVersionText(value string) bool { return validText(value, maxVersionTextBytes) }

func validHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validHostOrEmpty(value string) bool { return value == "" || validHost(value) }

// validHost accepts a lower-case DNS name or a literal IP address.
func validHost(value string) bool {
	if value == "" || len(value) > 253 || strings.ToLower(value) != value {
		return false
	}
	if address, err := netip.ParseAddr(value); err == nil {
		return address.Zone() == "" && address.String() == value
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validAddress accepts host:port with a canonical IP or DNS host and a
// non-zero port. Whether an address may be dialled is decided by Dialable.
func validAddress(value string) bool {
	host, port, ok := splitHostPort(value)
	if !ok || !validHost(host) {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number != 0 && strconv.FormatUint(number, 10) == port
}

func splitHostPort(value string) (host, port string, ok bool) {
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]:")
		if end < 0 {
			return "", "", false
		}
		host = value[1:end]
		if address, err := netip.ParseAddr(host); err != nil || !address.Is6() || address.Is4In6() {
			return "", "", false
		}
		return host, value[end+2:], true
	}
	index := strings.LastIndexByte(value, ':')
	if index <= 0 || strings.Contains(value[:index], ":") {
		return "", "", false
	}
	return value[:index], value[index+1:], true
}

// Dialable reports whether a client may dial the address: never loopback,
// unspecified, multicast or link-local, whatever a member published
// (12 §14.2). Names are resolved and checked again by the dialler.
func (l Locator) Dialable() bool {
	host, _, ok := splitHostPort(l.Address)
	if !ok {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return host != "localhost" && !strings.HasSuffix(host, ".localhost") && !strings.HasSuffix(host, ".invalid")
	}
	address = address.Unmap()
	return !address.IsLoopback() && !address.IsUnspecified() && !address.IsMulticast() &&
		!address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsInterfaceLocalMulticast()
}

// encodePayload returns the canonical JSON of a payload.
func encodePayload(payload Payload) (json.RawMessage, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, addressbook.ErrSchema
	}
	return addressbook.CanonicalPayload(raw)
}

// decodeStrict decodes canonical payload bytes into out and requires that
// encoding out again yields the same bytes, so every field is present and
// has exactly one spelling.
func decodeStrict(raw json.RawMessage, out Payload) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return addressbook.ErrSchema
	}
	again, err := encodePayload(out)
	if err != nil || !bytes.Equal(again, raw) {
		return addressbook.ErrSchema
	}
	return nil
}

// decodePayload parses and validates a payload of the scope's kind.
func decodePayload(scope addressbook.SigningScope, raw json.RawMessage, tombstone bool) (Payload, error) {
	var out Payload
	switch scope.Kind {
	case addressbook.MemberProfile:
		out = new(MemberProfile)
	case addressbook.MemberPresence:
		out = new(MemberPresence)
	case addressbook.InboundLocator:
		if tombstone {
			out = new(LocatorRemoval)
		} else {
			out = new(InboundLocator)
		}
	case addressbook.RealmInfo:
		out = new(RealmInfo)
	case addressbook.ChildLink:
		out = new(ChildLink)
	case addressbook.ForwardGrant:
		out = new(ForwardGrant)
	default:
		return nil, addressbook.ErrSchema
	}
	if tombstone && scope.Kind != addressbook.InboundLocator {
		return nil, addressbook.ErrSchema
	}
	if err := decodeStrict(raw, out); err != nil {
		return nil, err
	}
	value := deref(out)
	if err := value.validate(scope); err != nil {
		return nil, err
	}
	return value, nil
}

func deref(p Payload) Payload {
	switch v := p.(type) {
	case *MemberProfile:
		return *v
	case *MemberPresence:
		return *v
	case *InboundLocator:
		return *v
	case *LocatorRemoval:
		return *v
	case *RealmInfo:
		return *v
	case *ChildLink:
		return *v
	case *ForwardGrant:
		return *v
	}
	return p
}
