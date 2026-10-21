// Package userlinks formats explicitly requested, secret-bearing managed-user
// exports. Parsing/import preparation never changes configuration or dials a peer.
package userlinks

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"golang.org/x/net/idna"
)

const MaxBytes = 1 << 20

var (
	ErrInvalid     = errors.New("userlinks: invalid share document or arguments")
	ErrUnavailable = errors.New("userlinks: user, assignment or protocol credential is unavailable")
	ErrUnsupported = errors.New("userlinks: selected format cannot represent this configuration")
	ErrMismatch    = errors.New("userlinks: imported protocol or transport does not match the selected inbound")
	ErrExists      = errors.New("userlinks: import requires a new user ID")
)

type Format string

const (
	URL        Format = "url"
	ClientJSON Format = "client-json"
)

type Endpoint struct {
	Host               string `json:"host"`
	Port               uint16 `json:"port"`
	MixedClient        string `json:"mixed_client,omitempty"`
	Name               string `json:"name,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	RealityPublicKey   string `json:"reality_public_key,omitempty"`
	RealityShortID     string `json:"reality_short_id,omitempty"`
	RootCertificatePEM []byte `json:"root_certificate_pem,omitempty"`
}

// Draft is PRIVATE parsed client material. ServerKey is separate from the
// per-user key for Shadowsocks 2022 multi-user listeners. StreamSettings is
// client-side JSON; it is not copied into a server's inbound settings.
type Draft struct {
	Protocol       string                     `json:"protocol"`
	ClientProtocol string                     `json:"client_protocol"`
	Credential     configstore.UserCredential `json:"credential"`
	Username       string                     `json:"username,omitempty"`
	Endpoint       Endpoint                   `json:"endpoint"`
	StreamSettings json.RawMessage            `json:"stream_settings"`
	Flow           string                     `json:"flow,omitempty"`
	ServerKey      string                     `json:"server_key,omitempty"`
}

func (Draft) String() string      { return "[REDACTED user link draft]" }
func (Draft) GoString() string    { return "[REDACTED user link draft]" }
func (Endpoint) String() string   { return "[REDACTED user link endpoint]" }
func (Endpoint) GoString() string { return "[REDACTED user link endpoint]" }

type ImportOptions struct {
	UserID           string
	InboundID        string
	ExpectedProtocol string
	Username         string
}

func text(value string, maximum int, empty bool) bool {
	if (!empty && value == "") || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func credentialText(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

func validEndpoint(endpoint Endpoint) (Endpoint, error) {
	if endpoint.Port == 0 || !text(endpoint.Host, 253, false) || strings.TrimSpace(endpoint.Host) != endpoint.Host || strings.ContainsAny(endpoint.Host, "[]/%?#@\\") {
		return Endpoint{}, ErrInvalid
	}
	if address, err := netip.ParseAddr(endpoint.Host); err == nil {
		if address.IsUnspecified() || address.IsMulticast() || address.Zone() != "" {
			return Endpoint{}, ErrInvalid
		}
		endpoint.Host = address.String()
	} else {
		if strings.Contains(endpoint.Host, ":") {
			return Endpoint{}, ErrInvalid
		}
		host, err := idna.Lookup.ToASCII(endpoint.Host)
		if err != nil || host == "" || len(host) > 253 {
			return Endpoint{}, ErrInvalid
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return Endpoint{}, ErrInvalid
			}
			for _, c := range strings.ToLower(label) {
				if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
					return Endpoint{}, ErrInvalid
				}
			}
		}
		endpoint.Host = strings.ToLower(host)
	}
	if !text(endpoint.Name, 1024, true) || !text(endpoint.ServerName, 253, true) || !text(endpoint.Fingerprint, 64, true) || len(endpoint.RootCertificatePEM) > 64<<10 {
		return Endpoint{}, ErrInvalid
	}
	if endpoint.ServerName != "" {
		if _, err := validEndpoint(Endpoint{Host: endpoint.ServerName, Port: 1}); err != nil {
			return Endpoint{}, ErrInvalid
		}
	}
	if endpoint.MixedClient != "" && endpoint.MixedClient != "socks" && endpoint.MixedClient != "http" {
		return Endpoint{}, ErrInvalid
	}
	return endpoint, nil
}

func object(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	if len(raw) > MaxBytes || configstore.ValidateJSONObject(raw) != nil {
		return nil, ErrInvalid
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return nil, ErrInvalid
	}
	return value, nil
}

func encode(value any) json.RawMessage { raw, _ := json.Marshal(value); return raw }
func stringValue(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", ErrInvalid
	}
	return value, nil
}
func meaningful(raw json.RawMessage) bool {
	value := string(bytes.TrimSpace(raw))
	return value != "" && value != "null" && value != "false" && value != "0" && value != `""` && value != "{}" && value != "[]"
}
func knownFields(value map[string]json.RawMessage, names ...string) error {
	for key := range value {
		if !slices.Contains(names, key) {
			return ErrUnsupported
		}
	}
	return nil
}

func inboundFor(cfg configstore.Config, id string) (configstore.InboundConfig, string, error) {
	for _, inbound := range cfg.NodeInbound {
		if configstore.EffectiveInboundID(inbound) != id {
			continue
		}
		if !inbound.ManagedUsers || inbound.Purpose != "user" || inbound.Native == nil {
			return configstore.InboundConfig{}, "", ErrUnavailable
		}
		protocol, err := configstore.ManagedInboundProtocol(inbound)
		if err != nil || configstore.ValidateManagedInbound(inbound) != nil {
			return configstore.InboundConfig{}, "", ErrUnsupported
		}
		return inbound, protocol, nil
	}
	return configstore.InboundConfig{}, "", ErrUnavailable
}

func credentialKind(protocol string) string {
	switch protocol {
	case "vless", "vmess":
		return "uuid"
	case "shadowsocks-2022":
		return "shadowsocks-key"
	case "socks", "http", "mixed", "trojan", "shadowsocks", "hysteria":
		return "password"
	}
	return ""
}

func endpointAddress(endpoint Endpoint) string {
	return net.JoinHostPort(endpoint.Host, jsonPort(endpoint.Port))
}
