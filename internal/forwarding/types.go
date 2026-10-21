// Package forwarding owns finite opaque forwarding leases. It never terminates
// Xray, NodeSession, or Rendr, and a source tuple never becomes node identity.
package forwarding

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

const (
	MaxLeaseLifetime     = time.Hour
	OperationTimeout     = 5 * time.Second
	AuthorizationTimeout = time.Second
	MaxLeases            = 64
	MaxFlows             = 1024
	MaxDatagram          = 65507
	MaxJournalBytes      = 1 << 20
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

type BindingStrength string

const (
	ExactTuple   BindingStrength = "exact_tuple"
	SourcePrefix BindingStrength = "source_prefix"
)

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
	// AmplificationFactor is enforced by the userspace packet backend. Kernel
	// UDP requires verified exact ingress and has PPS/byte/conntrack limits;
	// its status explicitly reports no userspace reply-credit enforcement.
	AmplificationFactor uint32 `json:"amplification_factor"`
}
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// KernelSpec names resources reserved for this operator/forwarding owner.
// Authorize must verify interface/source ownership and zone/mark/range allocation.
// It must reject punched sockets/native handoff and interfaces with offload that
// can bypass per-packet lease checks; no automatic host sysctl change is made.
type KernelSpec struct {
	IngressInterface string    `json:"ingress_interface"`
	EgressInterface  string    `json:"egress_interface"`
	ConntrackZone    uint16    `json:"conntrack_zone"`
	FlowMark         uint32    `json:"flow_mark"`
	EgressPorts      PortRange `json:"egress_ports"`
}

type Spec struct {
	ID                    string            `json:"id"`
	BookID                string            `json:"book_id"`
	Origin                identity.NodeID   `json:"origin"`
	Forward               identity.NodeID   `json:"forward"`
	TargetNode            identity.NodeID   `json:"target_node"`
	OrderedHops           []identity.NodeID `json:"ordered_hops"`
	ManifestDigest        string            `json:"manifest_digest"`
	CheckpointDigest      string            `json:"checkpoint_digest"`
	AuthorizationRevision uint64            `json:"authorization_revision"`
	TargetInboundID       string            `json:"target_inbound_id"`
	TargetLocatorID       string            `json:"target_locator_id"`
	Protocol              Protocol          `json:"protocol"`
	Listen                netip.AddrPort    `json:"listen"`
	Target                netip.AddrPort    `json:"target"`
	SourceIP              netip.Addr        `json:"source_ip"`
	Ingress               IngressFilter     `json:"ingress"`
	ExpiresAt             time.Time         `json:"expires_at"`
	Limits                Limits            `json:"limits"`
	Preference            []Backend         `json:"preference,omitempty"`
	RequireEndToEndTCP    bool              `json:"require_end_to_end_tcp"`
	RequireWirePacketRate bool              `json:"require_wire_packet_rate"`
	RequireExactIngress   bool              `json:"require_exact_ingress"`
	Kernel                *KernelSpec       `json:"kernel,omitempty"`
}

// Evidence is returned only by the parent's trusted governance/manifest/
// channel-receipt validator, never decoded from network input. ExactTuple needs
// verified B-directed socket/preflight evidence named by SourceProofDigest.
type Evidence struct {
	ScopeDigest       string
	Generation        string
	Binding           BindingStrength
	SourceProofDigest string
	ValidUntil        time.Time
	Revocation        context.Context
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
	s.OrderedHops = append([]identity.NodeID(nil), s.OrderedHops...)
	s.Preference = append([]Backend(nil), s.Preference...)
	if s.Kernel != nil {
		k := *s.Kernel
		s.Kernel = &k
	}
	return s
}

func ValidateSpec(s Spec) error {
	if !validID(s.ID) || !validHex(s.BookID, 32) || !validHex(s.ManifestDigest, 32) || !validHex(s.CheckpointDigest, 32) || s.AuthorizationRevision == 0 || !validID(s.TargetInboundID) || !validID(s.TargetLocatorID) || s.Protocol != TCP && s.Protocol != UDP || !validEndpoint(s.Listen) || !validEndpoint(s.Target) || !validIP(s.SourceIP) || s.Listen == s.Target || s.Listen.Addr().Is4() != s.Target.Addr().Is4() || s.SourceIP.Is4() != s.Target.Addr().Is4() || s.Listen.Addr().IsLinkLocalUnicast() || s.Target.Addr().IsLinkLocalUnicast() || s.SourceIP.IsLinkLocalUnicast() || s.ExpiresAt.IsZero() {
		return ErrInvalid
	}
	if !s.Ingress.Prefix.IsValid() || s.Ingress.Prefix != s.Ingress.Prefix.Masked() || s.Ingress.Prefix.Bits() == 0 || s.Ingress.Prefix.Addr().Is4() != s.Listen.Addr().Is4() || !validIP(s.Ingress.Prefix.Addr()) {
		return ErrInvalid
	}
	if len(s.OrderedHops) < 3 || len(s.OrderedHops) > 16 || s.OrderedHops[0] != s.Origin {
		return ErrInvalid
	}
	index := -1
	seen := map[identity.NodeID]bool{}
	for i, id := range s.OrderedHops {
		if _, err := identity.ParseNodeID(string(id)); err != nil || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
		if id == s.Forward {
			index = i
		}
	}
	if index < 1 || index+1 >= len(s.OrderedHops) || s.OrderedHops[index+1] != s.TargetNode {
		return ErrInvalid
	}
	l := s.Limits
	if l.MaxBytes < 1 || l.MaxBytes > 1<<50 || l.ByteRate < 1 || l.ByteRate > 1<<40 || l.PacketRate < 1 || l.PacketRate > 1<<20 || l.OpenRate < 1 || l.OpenRate > 1<<16 || l.MaxFlows < 1 || l.MaxFlows > MaxFlows || l.IdleTimeout < time.Second || l.IdleTimeout > 10*time.Minute || l.MaxDatagram < 1 || l.MaxDatagram > MaxDatagram || l.AmplificationFactor < 1 || l.AmplificationFactor > 3 {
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
		unique[b] = true
	}
	if k := s.Kernel; k != nil {
		if !validID(k.IngressInterface) || !validID(k.EgressInterface) || len(k.IngressInterface) > 15 || len(k.EgressInterface) > 15 || k.ConntrackZone == 0 || k.FlowMark == 0 || k.EgressPorts.First == 0 || k.EgressPorts.Last < k.EgressPorts.First || int(k.EgressPorts.Last)-int(k.EgressPorts.First)+1 > MaxFlows {
			return ErrInvalid
		}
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
	return []Backend{KernelNFT, UserspacePacket}
}
