// Package xraycarrierprofile holds the rules for node accounts and node
// carriers: which protocols a node listener may use, the shape of a node
// account and its Xray account entry, and builders for a node carrier's
// inbound and outbound. A node account is derived from a realm key
// (internal/realmkey); its handle names a principal that the compiled
// principal table resolves (12 §9.3). The handle itself grants nothing.
package xraycarrierprofile

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/uuid"
)

// Version 2 dropped the static and pairwise credential modes: node accounts
// are always derived from realm keys and never stored in a profile.
const Version uint32 = 2
const MaxAccounts = 4096

var ErrProfile = errors.New("carrier profile: invalid or unsupported profile")
var ErrAccount = errors.New("carrier profile: invalid or ambiguous authenticated account")
var ErrCertificate = errors.New("carrier profile: managed certificate unavailable or invalid")

// ErrNodeProtocol reports node accounts on a protocol that is not a node
// protocol. Shadowsocks 2022 is refused (12 §11): its server key must be
// known to every client, it has no forward secrecy, and any member could
// impersonate the server.
var ErrNodeProtocol = errors.New("carrier profile: protocol cannot carry node accounts")

type Profile struct {
	Version                uint32          `json:"version"`
	Protocol               string          `json:"protocol"`
	Method                 string          `json:"method,omitempty"`
	ServerKey              string          `json:"server_key,omitempty"`
	CertificateID          string          `json:"certificate_id,omitempty"`
	CACertificateID        string          `json:"ca_certificate_id,omitempty"`
	InboundStreamSettings  json.RawMessage `json:"inbound_stream_settings"`
	OutboundStreamSettings json.RawMessage `json:"outbound_stream_settings"`
}

func (Profile) String() string   { return "[REDACTED node carrier profile]" }
func (Profile) GoString() string { return "[REDACTED node carrier profile]" }

// Account is one account of a listener: its handle (the Xray email), the
// credential kind of its protocol and the credential itself.
type Account struct{ Handle, Kind, Secret string }

func (Account) String() string   { return "[REDACTED carrier account]" }
func (Account) GoString() string { return "[REDACTED carrier account]" }

type Capability struct {
	Protocol                   string `json:"protocol"`
	OrderedAuthenticatedStream bool   `json:"ordered_authenticated_stream"`
	// NodeAccounts reports whether the protocol may carry node accounts,
	// alone or beside user accounts on one listener.
	NodeAccounts      bool `json:"node_accounts"`
	PacketAsStream    bool `json:"packet_as_stream"`
	ConformanceTested bool `json:"conformance_tested"`
}

func Capabilities() []Capability {
	return []Capability{{Protocol: "vless", OrderedAuthenticatedStream: true, NodeAccounts: true}, {Protocol: "trojan", OrderedAuthenticatedStream: true, NodeAccounts: true}, {Protocol: "vmess", OrderedAuthenticatedStream: true, NodeAccounts: true}, {Protocol: "hysteria", OrderedAuthenticatedStream: true, NodeAccounts: true}, {Protocol: "shadowsocks-2022", OrderedAuthenticatedStream: true}}
}
func Supported(protocol string) bool { return CredentialKind(protocol) != "" }

// NodeProtocol reports whether protocol may carry node accounts (11 §8.1):
// VLESS, VMess, Trojan and Hysteria 2 ("hysteria" in Xray's spelling).
func NodeProtocol(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "trojan", "hysteria":
		return true
	}
	return false
}

func CredentialKind(protocol string) string {
	switch protocol {
	case "vless", "vmess":
		return "uuid"
	case "trojan", "hysteria":
		return "password"
	case "shadowsocks-2022":
		return "shadowsocks-key"
	}
	return ""
}

// AccountClass says whose account an entry of a listener is: a node account
// derived from a realm key, or a managed user account. It is named apart from
// realms (internal/realm) and from realm.PrincipalClass, which says what a
// node account may do.
type AccountClass string

const (
	NodeAccount AccountClass = "node"
	UserAccount AccountClass = "user"
)

// validHandle accepts the handle syntaxes in use: node handles
// (r:<rid>:m:<epoch>, realm.Principal.Handle) and user handles.
func validHandle(raw string) bool {
	if len(raw) < 3 || len(raw) > 255 {
		return false
	}
	for _, r := range raw {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == '@' || r == ':') {
			return false
		}
	}
	return true
}
func validText(raw string, max int) bool {
	if raw == "" || len(raw) > max || !utf8.ValidString(raw) || strings.TrimSpace(raw) != raw {
		return false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func canonicalKey(raw string, size int) bool {
	b, e := base64.StdEncoding.DecodeString(raw)
	if e != nil || len(b) != size || base64.StdEncoding.EncodeToString(b) != raw {
		return false
	}
	var nonzero byte
	for _, v := range b {
		nonzero |= v
	}
	clear(b)
	return nonzero != 0
}

func ValidateAccount(p Profile, a Account) error {
	return validateAccount(p.Protocol, p.Method, p.ServerKey, a)
}

func validateAccount(protocol, method, serverKey string, a Account) error {
	if !validHandle(a.Handle) || a.Kind != CredentialKind(protocol) || !validText(a.Secret, 4096) {
		return ErrAccount
	}
	switch protocol {
	case "vless", "vmess":
		u, e := uuid.ParseString(a.Secret)
		if e != nil || u.String() != a.Secret {
			return ErrAccount
		}
	case "shadowsocks-2022":
		size := 32
		if method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		if !canonicalKey(a.Secret, size) || a.Secret == serverKey {
			return ErrAccount
		}
	case "trojan", "hysteria":
		if len(a.Secret) < 16 {
			return ErrAccount
		}
	default:
		return ErrAccount
	}
	return nil
}

// NodeAccountSettings validates a node account for protocol and returns its
// entry for the protocol's Xray account list: {"email": handle, "level": 0}
// plus "id" (VLESS, VMess), "password" (Trojan) or "auth" (Hysteria 2). The
// result holds the credential; the caller clears it once the listener is
// built and never logs it.
func NodeAccountSettings(protocol string, a Account) (json.RawMessage, error) {
	if !NodeProtocol(protocol) {
		return nil, ErrNodeProtocol
	}
	if err := validateAccount(protocol, "", "", a); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(accountSettings(protocol, a))
	if err != nil {
		return nil, ErrAccount
	}
	return raw, nil
}

func Validate(p Profile) error {
	if p.Version != Version || !Supported(p.Protocol) {
		return ErrProfile
	}
	if p.Protocol == "shadowsocks-2022" {
		size := 32
		if p.Method == "2022-blake3-aes-128-gcm" {
			size = 16
		} else if p.Method != "2022-blake3-aes-256-gcm" {
			return ErrProfile
		}
		if !canonicalKey(p.ServerKey, size) {
			return ErrProfile
		}
	} else if p.Method != "" || p.ServerKey != "" {
		return ErrProfile
	}
	in, err := parseStream(p, p.InboundStreamSettings, true)
	if err != nil {
		return err
	}
	out, err := parseStream(p, p.OutboundStreamSettings, false)
	if err != nil {
		return err
	}
	if in.Network != out.Network || in.Security != out.Security {
		return ErrProfile
	}
	if in.Security == "tls" {
		if p.CertificateID != "" && !validID(p.CertificateID) {
			return ErrProfile
		}
		if p.CACertificateID != "" && !validID(p.CACertificateID) {
			return ErrProfile
		}
	} else if p.CertificateID != "" || p.CACertificateID != "" {
		return ErrProfile
	}
	return nil
}
func validID(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 {
		return false
	}
	for i, r := range raw {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || i > 0 && (r == '_' || r == '-' || r == '.')) {
			return false
		}
	}
	return true
}
func Clone(p Profile) Profile {
	p.InboundStreamSettings = append(json.RawMessage(nil), p.InboundStreamSettings...)
	p.OutboundStreamSettings = append(json.RawMessage(nil), p.OutboundStreamSettings...)
	return p
}

type PublicProfile struct {
	Version             uint32 `json:"version"`
	Protocol            string `json:"protocol"`
	Method              string `json:"method,omitempty"`
	ServerKeyConfigured bool   `json:"server_key_configured"`
	CertificateID       string `json:"certificate_id,omitempty"`
	CACertificateID     string `json:"ca_certificate_id,omitempty"`
	Transport           string `json:"transport"`
	Security            string `json:"security"`
}

func Public(p Profile) PublicProfile {
	out := PublicProfile{Version: p.Version, Protocol: p.Protocol, Method: p.Method, ServerKeyConfigured: p.ServerKey != "", CertificateID: p.CertificateID, CACertificateID: p.CACertificateID}
	if s, e := parseStream(p, p.OutboundStreamSettings, false); e == nil {
		out.Transport = s.Network
		out.Security = s.Security
	}
	return out
}
