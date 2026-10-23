// Package forwarding owns finite opaque forwarding leases: the port mappings
// a transit node grants (13 §5). It never terminates Xray or Rendr, and a
// source address never becomes node identity: a lease is granted to an
// inbound principal (a realm and a class, 12 §9.3), not to a node.
package forwarding

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

const (
	MaxLeaseLifetime     = time.Hour
	OperationTimeout     = 5 * time.Second
	AuthorizationTimeout = time.Second
	MaxLeases            = 64
	// MaxFlows bounds the concurrent flows of one lease.
	MaxFlows = 1024
	// MaxOwnerFlows bounds the flows reserved by all leases of one owner:
	// every lease at the transit default of 64 flows (13 §5.6).
	MaxOwnerFlows   = MaxLeases * 64
	MaxDatagram     = 65507
	MaxJournalBytes = 1 << 20
	// MinIdleTimeout is the shortest per-flow idle timeout a lease may
	// carry: longer than Rendr's passive retention of 34 s (13 §9.5).
	MinIdleTimeout = time.Minute
	// JournalVersion is the lease journal format. Version 1 leases were
	// authorised by relay circuits; they are only swept (SweepLegacyKernel).
	JournalVersion = 2
)

var (
	ErrInvalid     = errors.New("forwarding: invalid lease request")
	ErrDenied      = errors.New("forwarding: current verified authority required")
	ErrUnsupported = errors.New("forwarding: backend capability unavailable")
	ErrCapacity    = errors.New("forwarding: resource budget exhausted")
	ErrStale       = errors.New("forwarding: stale owner, authorization or fence")
	ErrClosed      = errors.New("forwarding: owner or lease closed")
	ErrJournal     = errors.New("forwarding: private journal unavailable")
	ErrUncertain   = errors.New("forwarding: owned kernel mutation outcome uncertain")
	ErrNoBackend   = errors.New("forwarding: all permitted backends unavailable")
	ErrOwnership   = errors.New("forwarding: resource ownership does not match journal")
)

type UnsupportedError struct{ Reason string }

func (e *UnsupportedError) Error() string { return "forwarding: unsupported " + e.Reason }
func (e *UnsupportedError) Unwrap() error { return ErrUnsupported }

type Backend string

const (
	KernelNFT       Backend = "kernel_nftables"
	UserspaceStream Backend = "userspace_stream"
	UserspacePacket Backend = "userspace_packet"
)

type Protocol string

const (
	TCP Protocol = "tcp"
	UDP Protocol = "udp"
)

type Semantics string

const (
	EndToEnd       Semantics = "transport_end_to_end"
	StreamSplit    Semantics = "stream_split"
	PacketEndToEnd Semantics = "packet_end_to_end"
)

// BindingStrength says how a lease's ingress is bound to its requester. Only
// a source prefix exists: an exact source tuple needed a proof from the
// removed node session layer (13 §5.7).
type BindingStrength string

const SourcePrefix BindingStrength = "source_prefix"

type Phase string

const (
	CreatePhase  Phase = "create"
	ReadyPhase   Phase = "ready"
	RenewPhase   Phase = "renew"
	FlowPhase    Phase = "flow"
	MonitorPhase Phase = "monitor"
)

type IngressFilter struct {
	Prefix     netip.Prefix `json:"prefix"`
	SourcePort uint16       `json:"source_port,omitempty"`
}
type Limits struct {
	MaxBytes    uint64        `json:"max_bytes"`
	ByteRate    uint64        `json:"byte_rate"`
	PacketRate  uint32        `json:"packet_rate"`
	OpenRate    uint32        `json:"open_rate"`
	MaxFlows    int           `json:"max_flows"`
	IdleTimeout time.Duration `json:"idle_timeout"`
	MaxDatagram int           `json:"max_datagram"`
	// AmplificationFactor is enforced by the userspace packet backend, the
	// only backend UDP uses (13 §5.1).
	AmplificationFactor uint32 `json:"amplification_factor"`
}
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// KernelSpec names resources the operator reserved for kernel forwarding
// (transit.kernel, 13 §5.9): the interfaces, a conntrack zone, a mark and a
// source port range. Interfaces with offload that can bypass per-packet lease
// checks are rejected; no host sysctl or firewall is changed automatically.
type KernelSpec struct {
	IngressInterface string    `json:"ingress_interface"`
	EgressInterface  string    `json:"egress_interface"`
	ConntrackZone    uint16    `json:"conntrack_zone"`
	FlowMark         uint32    `json:"flow_mark"`
	EgressPorts      PortRange `json:"egress_ports"`
}

// ValidateKernelSpec checks an operator's kernel reservation on its own.
func ValidateKernelSpec(k KernelSpec) error {
	if !validID(k.IngressInterface) || !validID(k.EgressInterface) || len(k.IngressInterface) > 15 || len(k.EgressInterface) > 15 || k.ConntrackZone == 0 || k.FlowMark == 0 || k.EgressPorts.First == 0 || k.EgressPorts.Last < k.EgressPorts.First || int(k.EgressPorts.Last)-int(k.EgressPorts.First)+1 > MaxFlows {
		return ErrInvalid
	}
	return nil
}

// Spec is one lease (13 §5.7): who asked for it (the principal and the realm
// whose directory names the target), which published inbound address of
// which node it reaches, where it listens and its budget. It carries no
// secret.
type Spec struct {
	ID string `json:"id"`
	// RealmID is the realm the principal's account belongs to: this node's
	// realm in the tree whose directory names the target.
	RealmID realm.RealmID `json:"realm_id"`
	// Principal is the requester's inbound principal, for quota and
	// revocation. Only realm and grant principals hold leases.
	Principal realm.Principal `json:"principal"`
	// Epoch is the epoch of the credential the request came with; a new
	// epoch revokes the lease.
	Epoch           realm.Epoch     `json:"epoch"`
	TargetNode      identity.NodeID `json:"target_node"`
	TargetInboundID string          `json:"target_inbound_id"`
	// TargetLocatorID is the target address exactly as the target node
	// published it; it must name Target.
	TargetLocatorID       string         `json:"target_locator_id"`
	Protocol              Protocol       `json:"protocol"`
	Listen                netip.AddrPort `json:"listen"`
	Target                netip.AddrPort `json:"target"`
	SourceIP              netip.Addr     `json:"source_ip"`
	Ingress               IngressFilter  `json:"ingress"`
	ExpiresAt             time.Time      `json:"expires_at"`
	Limits                Limits         `json:"limits"`
	Preference            []Backend      `json:"preference,omitempty"`
	RequireEndToEndTCP    bool           `json:"require_end_to_end_tcp"`
	RequireWirePacketRate bool           `json:"require_wire_packet_rate"`
	Kernel                *KernelSpec    `json:"kernel,omitempty"`
}

// Evidence is returned only by the transit service's authorizer, never
// decoded from network input.
type Evidence struct {
	ScopeDigest string
	Generation  string
	Binding     BindingStrength
	ValidUntil  time.Time
	Revocation  context.Context
}

// Authorizer must honor context and cancel the returned immutable generation's
// Revocation context BEFORE publishing authority/source-policy changes. Periodic
// rechecks supplement this fence; they are not instantaneous global revocation.
type Authorizer func(context.Context, Spec, Phase) (Evidence, error)

type Handle struct {
	ID              string `json:"id"`
	OwnerGeneration string `json:"owner_generation"`
	Generation      string `json:"generation"`
	Fence           uint64 `json:"fence"`
}
type Attempt struct {
	Backend  Backend `json:"backend"`
	Reason   string  `json:"reason"`
	Selected bool    `json:"selected"`
}
type View struct {
	Handle                      Handle          `json:"handle"`
	Spec                        Spec            `json:"spec"`
	Backend                     Backend         `json:"backend"`
	Semantics                   Semantics       `json:"transport_semantics"`
	Binding                     BindingStrength `json:"binding_strength"`
	State                       string          `json:"state"`
	Attempts                    []Attempt       `json:"attempts"`
	Bytes                       uint64          `json:"bytes"`
	Packets                     uint64          `json:"packets"`
	Dropped                     uint64          `json:"dropped"`
	ActiveFlows                 int             `json:"active_flows"`
	PeerVerified                bool            `json:"peer_verified"`
	PacketRateEnforced          bool            `json:"packet_rate_enforced"`
	AmplificationCreditEnforced bool            `json:"amplification_credit_enforced"`
	CountersAvailable           bool            `json:"counters_available"`
	Accounting                  string          `json:"accounting"`
}

// JournalStore is single-owner, private, durable and atomic. Load nil means a
// genuinely unenrolled store, not missing prior ownership evidence.
type JournalStore interface {
	Load(context.Context) ([]byte, error)
	Save(context.Context, []byte) error
}
type Options struct {
	Store            JournalStore
	Authorize        Authorizer
	Kernel           KernelDriver
	MaxLeases        int
	MaxFlows         int
	MaxReservedBytes uint64
	ByteRate         uint64
	PacketRate       uint64
	OpenRate         uint64
}

func validHex(v string, n int) bool {
	if len(v) != n*2 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func validID(v string) bool {
	if len(v) < 1 || len(v) > 64 {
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
func validIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Is4In6() && ip.Zone() == ""
}
func validEndpoint(ep netip.AddrPort) bool { return validIP(ep.Addr()) && ep.Port() != 0 }
func cloneSpec(s Spec) Spec {
	s.Preference = append([]Backend(nil), s.Preference...)
	if s.Kernel != nil {
		k := *s.Kernel
		s.Kernel = &k
	}
	return s
}

// validPrincipal accepts the principals that may hold a lease: a valid realm
// or grant principal of realm id at epoch.
func validPrincipal(p realm.Principal, id realm.RealmID, epoch realm.Epoch) bool {
	if p.Validate() != nil || p.Class != realm.ClassRealm && p.Class != realm.ClassGrant {
		return false
	}
	return p.Realm == id && p.Epoch == epoch
}

// validLocator reports that locator is a published address of target: the
// same port, and the same address unless the host is a name, which the
// verifier resolved to target before proving it.
func validLocator(locator string, target netip.AddrPort) bool {
	host, portText, err := net.SplitHostPort(locator)
	if err != nil || len(locator) > 255 || portText != strconv.FormatUint(uint64(target.Port()), 10) || host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.Unmap() == target.Addr()
	}
	for _, c := range host {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func ValidateSpec(s Spec) error {
	if !validID(s.ID) || !s.RealmID.Valid() || !validPrincipal(s.Principal, s.RealmID, s.Epoch) || !validID(s.TargetInboundID) || s.Protocol != TCP && s.Protocol != UDP || !validEndpoint(s.Listen) || !validEndpoint(s.Target) || !validIP(s.SourceIP) || s.Listen == s.Target || s.Listen.Addr().Is4() != s.Target.Addr().Is4() || s.SourceIP.Is4() != s.Target.Addr().Is4() || s.Listen.Addr().IsLinkLocalUnicast() || s.Target.Addr().IsLinkLocalUnicast() || s.SourceIP.IsLinkLocalUnicast() || s.ExpiresAt.IsZero() {
		return ErrInvalid
	}
	if _, err := identity.ParseNodeID(string(s.TargetNode)); err != nil || !validLocator(s.TargetLocatorID, s.Target) {
		return ErrInvalid
	}
	if !s.Ingress.Prefix.IsValid() || s.Ingress.Prefix != s.Ingress.Prefix.Masked() || s.Ingress.Prefix.Bits() == 0 || s.Ingress.Prefix.Addr().Is4() != s.Listen.Addr().Is4() || !validIP(s.Ingress.Prefix.Addr()) {
		return ErrInvalid
	}
	l := s.Limits
	if l.MaxBytes < 1 || l.MaxBytes > 1<<50 || l.ByteRate < 1 || l.ByteRate > 1<<40 || l.PacketRate < 1 || l.PacketRate > 1<<20 || l.OpenRate < 1 || l.OpenRate > 1<<16 || l.MaxFlows < 1 || l.MaxFlows > MaxFlows || l.IdleTimeout < MinIdleTimeout || l.IdleTimeout > 10*time.Minute || l.MaxDatagram < 1 || l.MaxDatagram > MaxDatagram || l.AmplificationFactor < 1 || l.AmplificationFactor > 3 {
		return ErrInvalid
	}
	if len(s.Preference) > 3 {
		return ErrInvalid
	}
	unique := map[Backend]bool{}
	for _, b := range s.Preference {
		if b != KernelNFT && b != UserspaceStream && b != UserspacePacket || unique[b] {
			return ErrInvalid
		}
		// UDP never uses the kernel backend (13 §5.1).
		if b == KernelNFT && s.Protocol == UDP {
			return ErrInvalid
		}
		unique[b] = true
	}
	if k := s.Kernel; k != nil && (s.Protocol != TCP || ValidateKernelSpec(*k) != nil) {
		return ErrInvalid
	}
	return nil
}

func normalizedPreference(s Spec) []Backend {
	if len(s.Preference) > 0 {
		return append([]Backend(nil), s.Preference...)
	}
	if s.Protocol == TCP {
		return []Backend{KernelNFT, UserspaceStream}
	}
	return []Backend{UserspacePacket}
}
