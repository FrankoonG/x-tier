// Package xraycarrierprofile builds authenticated ordered node carriers with
// explicit node/user principal realms. A principal is a claimed account handle;
// NodeSession/HopSession proof remains mandatory to authenticate a node.
package xraycarrierprofile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/uuid"
)

const Version uint32 = 1
const MaxAccounts = 4096

var ErrProfile = errors.New("carrier profile: invalid or unsupported profile")
var ErrAccount = errors.New("carrier profile: invalid or ambiguous authenticated account")
var ErrCertificate = errors.New("carrier profile: managed certificate unavailable or invalid")
var ErrMixedRealm = errors.New("carrier profile: mixed node/user realm unsupported for this protocol")

type Profile struct {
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

func (Profile) String() string   { return "[REDACTED node carrier profile]" }
func (Profile) GoString() string { return "[REDACTED node carrier profile]" }

type Account struct{ Handle, Kind, Secret string }

func (Account) String() string   { return "[REDACTED carrier account]" }
func (Account) GoString() string { return "[REDACTED carrier account]" }

type Capability struct {
	Protocol                   string `json:"protocol"`
	OrderedAuthenticatedStream bool   `json:"ordered_authenticated_stream"`
	MixedRealms                bool   `json:"mixed_realms"`
	PacketAsStream             bool   `json:"packet_as_stream"`
	ConformanceTested          bool   `json:"conformance_tested"`
}

func Capabilities() []Capability {
	return []Capability{{Protocol: "vless", OrderedAuthenticatedStream: true, MixedRealms: true}, {Protocol: "trojan", OrderedAuthenticatedStream: true, MixedRealms: true}, {Protocol: "vmess", OrderedAuthenticatedStream: true, MixedRealms: true}, {Protocol: "hysteria", OrderedAuthenticatedStream: true, MixedRealms: true}, {Protocol: "shadowsocks-2022", OrderedAuthenticatedStream: true}}
}
func Supported(protocol string) bool { return CredentialKind(protocol) != "" }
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

type Realm string

const (
	NodeRealm Realm = "node"
	UserRealm Realm = "user"
)

// Handle is a stable opaque account selector. It is not a node identity and
// proves neither private-key possession nor book membership or permission.
func Handle(realm Realm, owner, credential string) string {
	if realm != NodeRealm && realm != UserRealm || owner == "" || credential == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("xtier/carrier-principal/v1\x00" + string(realm) + "\x00" + owner + "\x00" + credential))
	return "x" + string(realm[:1]) + "." + hex.EncodeToString(sum[:])
}
func validHandle(raw string) bool {
	if len(raw) < 3 || len(raw) > 255 {
		return false
	}
	for _, r := range raw {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == '@') {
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
	if !validHandle(a.Handle) || a.Kind != CredentialKind(p.Protocol) || !validText(a.Secret, 4096) {
		return ErrAccount
	}
	switch p.Protocol {
	case "vless", "vmess":
		u, e := uuid.ParseString(a.Secret)
		if e != nil || u.String() != a.Secret {
			return ErrAccount
		}
	case "shadowsocks-2022":
		size := 32
		if p.Method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		if !canonicalKey(a.Secret, size) || a.Secret == p.ServerKey {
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

func Validate(p Profile) error {
	if p.Version != Version || !Supported(p.Protocol) || p.CredentialMode != "static" && p.CredentialMode != "pairwise" || p.CredentialMode == "pairwise" && p.Credential != "" {
		return ErrProfile
	}
	if p.Credential != "" && ValidateAccount(p, Account{Handle: "shape-only", Kind: CredentialKind(p.Protocol), Secret: p.Credential}) != nil {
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
	Version              uint32 `json:"version"`
	Protocol             string `json:"protocol"`
	CredentialMode       string `json:"credential_mode"`
	CredentialConfigured bool   `json:"credential_configured"`
	Method               string `json:"method,omitempty"`
	ServerKeyConfigured  bool   `json:"server_key_configured"`
	CertificateID        string `json:"certificate_id,omitempty"`
	CACertificateID      string `json:"ca_certificate_id,omitempty"`
	Transport            string `json:"transport"`
	Security             string `json:"security"`
}

func Public(p Profile) PublicProfile {
	out := PublicProfile{Version: p.Version, Protocol: p.Protocol, CredentialMode: p.CredentialMode, CredentialConfigured: p.Credential != "", Method: p.Method, ServerKeyConfigured: p.ServerKey != "", CertificateID: p.CertificateID, CACertificateID: p.CACertificateID}
	if s, e := parseStream(p, p.OutboundStreamSettings, false); e == nil {
		out.Transport = s.Network
		out.Security = s.Security
	}
	return out
}
