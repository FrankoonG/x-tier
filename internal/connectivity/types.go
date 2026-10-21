// Package connectivity records local network observations and finite gateway
// leases. Neither is identity, authorization, or proof of peer reachability.
package connectivity

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	MaxOperationTime = 5 * time.Second
	MaxLeaseSeconds  = 3600
	MaxLeases        = 64
	MaxDatagram      = 1232
)

var (
	ErrInvalid     = errors.New("connectivity: invalid input")
	ErrUnsupported = errors.New("connectivity: unsupported capability")
	ErrStale       = errors.New("connectivity: stale generation or fence")
	ErrMismatch    = errors.New("connectivity: response does not match request")
	ErrMalformed   = errors.New("connectivity: malformed response")
	ErrBudget      = errors.New("connectivity: response budget exhausted")
	ErrUncertain   = errors.New("connectivity: gateway mutation outcome uncertain")
	ErrClosed      = errors.New("connectivity: owner closed")
	ErrConflict    = errors.New("connectivity: endpoint already owned")
	ErrExpired     = errors.New("connectivity: lease expired")
	ErrStore       = errors.New("connectivity: protected journal unavailable")
)

type UnsupportedError struct{ Capability string }

func (e *UnsupportedError) Error() string { return "connectivity: unsupported " + e.Capability }
func (e *UnsupportedError) Unwrap() error { return ErrUnsupported }

type ProtocolError struct {
	Protocol string
	Code     uint16
}

func (e *ProtocolError) Error() string { return "connectivity: gateway or helper refused request" }

type MappingProtocol string

const (
	PCP    MappingProtocol = "pcp"
	NATPMP MappingProtocol = "nat_pmp"
	UPnP   MappingProtocol = "upnp"
)

type Transport string

const (
	UDP Transport = "udp"
	TCP Transport = "tcp"
)

// Source is host-local. Key is an inventory key, not an address-book identity.
// Generation changes when an observable interface property/address changes.
type Source struct {
	Key              string     `json:"key"`
	InterfaceIndex   int        `json:"interface_index"`
	InterfaceName    string     `json:"interface_name"`
	Address          netip.Addr `json:"address"`
	PrefixBits       int        `json:"prefix_bits"`
	MTU              int        `json:"mtu"`
	Up               bool       `json:"up"`
	Generation       string     `json:"generation"`
	DefaultCandidate bool       `json:"default_candidate"`
	ExcludedReason   string     `json:"excluded_reason,omitempty"`
}

type InventoryView struct {
	ObservedAt time.Time `json:"observed_at"`
	Generation string    `json:"generation"`
	Sources    []Source  `json:"sources"`
}

type Selection struct {
	InterfaceIndex int        `json:"interface_index"`
	Address        netip.Addr `json:"address"`
	Generation     string     `json:"generation"`
}

type Observation struct {
	Source       Selection      `json:"source"`
	Local        netip.AddrPort `json:"local"`
	Observer     netip.AddrPort `json:"observer"`
	Mapped       netip.AddrPort `json:"mapped"`
	ObservedAt   time.Time      `json:"observed_at"`
	ValidUntil   time.Time      `json:"valid_until"`
	PeerVerified bool           `json:"peer_verified"`
}

// Profile is desired configuration. Gateway and source must be explicitly
// selected; no default-router lookup, DNS redirection, discovery, or fallback.
// ValidateEndpoint must establish that Internal belongs to the named encrypted
// node inbound, and reject user/management inbounds before any mapping packet.
type Profile struct {
	Enabled         bool            `json:"enabled"`
	TrustedNetwork  bool            `json:"trusted_network"`
	Protocol        MappingProtocol `json:"protocol"`
	Transport       Transport       `json:"transport"`
	Gateway         netip.AddrPort  `json:"gateway"`
	DeviceURL       string          `json:"device_url,omitempty"`
	Source          Selection       `json:"source"`
	Internal        netip.AddrPort  `json:"internal"`
	ExternalPort    uint16          `json:"external_port"`
	LifetimeSeconds uint32          `json:"lifetime_seconds"`
	InboundID       string          `json:"inbound_id"`
}

func ValidateProfile(p Profile) error {
	if p.Protocol != PCP && p.Protocol != NATPMP && p.Protocol != UPnP {
		return ErrInvalid
	}
	if p.Transport != UDP && p.Transport != TCP || p.Source.InterfaceIndex <= 0 || !validIP(p.Source.Address) || !validHex(p.Source.Generation, 32) || !validEndpoint(p.Internal) || p.Internal.Addr() != p.Source.Address || !validEndpoint(p.Gateway) || p.Gateway.Addr().Is4() != p.Source.Address.Is4() || p.ExternalPort == 0 || p.LifetimeSeconds < 30 || p.LifetimeSeconds > MaxLeaseSeconds || !validID(p.InboundID) || len(p.DeviceURL) > 4096 {
		return ErrInvalid
	}
	if p.Gateway.Addr().IsLinkLocalUnicast() && p.Gateway.Addr().Zone() != strconv.Itoa(p.Source.InterfaceIndex) {
		return &UnsupportedError{Capability: "gateway_requires_explicit_interface_index_zone"}
	}
	if p.Protocol == UPnP {
		if !p.Source.Address.Is4() {
			return &UnsupportedError{Capability: "upnp_ipv6_pinhole"}
		}
		u, err := url.Parse(p.DeviceURL)
		if err != nil || !validDeviceURL(u, p.Gateway) {
			return ErrInvalid
		}
	} else if p.Gateway.Port() != 5351 || p.DeviceURL != "" {
		return ErrInvalid
	}
	if p.Protocol == NATPMP && !p.Source.Address.Is4() {
		return &UnsupportedError{"nat_pmp_ipv6"}
	}
	return nil
}

func validHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validDeviceURL(u *url.URL, gateway netip.AddrPort) bool {
	if u == nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip != gateway.Addr() {
		return false
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	p, err := strconv.ParseUint(port, 10, 16)
	return err == nil && uint16(p) == gateway.Port()
}

func validID(v string) bool {
	if len(v) == 0 || len(v) > 64 {
		return false
	}
	for _, c := range v {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
func validIP(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() && !a.Is4In6()
}
func validEndpoint(a netip.AddrPort) bool { return validIP(a.Addr()) && a.Port() != 0 }
func endpoint(a net.Addr) (netip.AddrPort, error) {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, ErrInvalid
	}
	p := u.AddrPort()
	p = netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	if !validEndpoint(p) {
		return netip.AddrPort{}, ErrInvalid
	}
	return p, nil
}

// LedgerStore must be private, atomic, and owned by one daemon. Load returns
// nil for a new store. Save must durably replace the full journal before return.
// It contains PCP ownership nonces and must never be public API output.
type LedgerStore interface {
	Load(context.Context) ([]byte, error)
	Save(context.Context, []byte) error
}

type Options struct {
	Store            LedgerStore
	ValidateEndpoint func(context.Context, Profile, string) error
	ValidateSource   func(context.Context, Selection) error
	// ValidateCleanup checks journal-bound cleanup authority independently of
	// current create/renew permission. It must not require the retired inbound
	// generation to become active again. For NAT-PMP, which has no ownership
	// nonce, it must prove exclusive current ownership of the internal tuple;
	// otherwise deletion is refused and only a known lease expiry may retire it.
	// PCP/UPnP additionally verify their persisted nonce/description on the wire.
	ValidateCleanup func(context.Context, Lease) error
}
