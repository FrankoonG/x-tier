// Package traversal implements a bounded, single-component UDP connectivity
// profile. It owns no route selection, TCP hole punching, discovery or NodeID
// authentication. Its nominated transport remains an unreliable PacketConn.
package traversal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/identity"
)

const (
	MaxCandidates      = 8
	MaxSessions        = 32
	MaxControlDatagram = 1200
	MaxPayload         = 65507
	MaxSignalBytes     = 16 << 10
	MaxTicketLifetime  = 5 * time.Minute
	MaxCheckDuration   = 10 * time.Second
)

var (
	ErrInvalid     = errors.New("traversal: invalid explicit UDP traversal request")
	ErrDenied      = errors.New("traversal: verified ticket and peer acceptance required")
	ErrReplay      = errors.New("traversal: ticket already consumed")
	ErrCapacity    = errors.New("traversal: bounded resource limit reached")
	ErrClosed      = errors.New("traversal: socket owner closed")
	ErrStale       = errors.New("traversal: candidate or authority generation changed")
	ErrIntegrity   = errors.New("traversal: STUN authentication failed")
	ErrUnsupported = errors.New("traversal: unsupported transport substrate")
	ErrNoPair      = errors.New("traversal: no authenticated UDP candidate pair")
	ErrConsent     = errors.New("traversal: peer consent expired")
)

type CandidateKind string

const (
	Host      CandidateKind = "host"
	Reflexive CandidateKind = "server_reflexive"
	Mapped    CandidateKind = "mapped"
)

type Candidate struct {
	ID               string         `json:"id"`
	Kind             CandidateKind  `json:"kind"`
	Endpoint         netip.AddrPort `json:"endpoint"`
	Base             netip.AddrPort `json:"base"`
	SocketGeneration string         `json:"socket_generation"`
	SourceGeneration string         `json:"source_generation"`
	Priority         uint32         `json:"priority"`
	EvidenceDigest   string         `json:"evidence_digest"`
	ValidUntil       time.Time      `json:"valid_until"`
}
type Credentials struct {
	UsernameFragment string `json:"ufrag"`
	Password         string `json:"password"`
}

func (Credentials) String() string   { return "[private STUN credentials]" }
func (Credentials) GoString() string { return "[private STUN credentials]" }
func NewCredentials() (Credentials, error) {
	var raw [36]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Credentials{}, err
	}
	defer clear(raw[:])
	return Credentials{UsernameFragment: base64.RawURLEncoding.EncodeToString(raw[:12]), Password: base64.RawURLEncoding.EncodeToString(raw[12:])}, nil
}
func NewSocketGeneration() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

type Peer struct {
	NodeID           identity.NodeID `json:"node_id"`
	SocketGeneration string          `json:"socket_generation"`
	SourceGeneration string          `json:"source_generation"`
	Credentials      Credentials     `json:"credentials"`
	Candidates       []Candidate     `json:"candidates"`
}

func (Peer) String() string   { return "[private traversal peer]" }
func (Peer) GoString() string { return "[private traversal peer]" }

type Budget struct {
	CheckDuration     time.Duration `json:"check_duration"`
	MaxControlPackets uint32        `json:"max_control_packets"`
	MaxControlBytes   uint64        `json:"max_control_bytes"`
	ControlRate       uint32        `json:"control_rate"`
	DataByteRate      uint64        `json:"data_byte_rate"`
	DataPacketRate    uint32        `json:"data_packet_rate"`
	MaxDataBytes      uint64        `json:"max_data_bytes"`
	MaxPayload        int           `json:"max_payload"`
}

// Ticket is input to the trusted validator, never authority by its mere shape.
// All route hops and the edge index are immutable throughout nomination.
type Ticket struct {
	Version                 uint32            `json:"version"`
	ID                      string            `json:"id"`
	BookID                  string            `json:"book_id"`
	Initiator               identity.NodeID   `json:"initiator"`
	Target                  identity.NodeID   `json:"target"`
	Helpers                 []identity.NodeID `json:"helpers"`
	PathID                  string            `json:"path_id"`
	OrderedHops             []identity.NodeID `json:"ordered_hops"`
	EdgeIndex               int               `json:"edge_index"`
	ManifestDigest          string            `json:"manifest_digest"`
	CandidateDigest         string            `json:"candidate_digest"`
	CredentialDigest        string            `json:"credential_digest"`
	InitiatorChannelBinding string            `json:"initiator_channel_binding"`
	TargetAcceptDigest      string            `json:"target_accept_digest"`
	NotBefore               time.Time         `json:"not_before"`
	ExpiresAt               time.Time         `json:"expires_at"`
	Budget                  Budget            `json:"budget"`
}
type Role string

const (
	Controlling Role = "controlling"
	Controlled  Role = "controlled"
)

type Request struct {
	Ticket        Ticket
	Local, Remote Peer
	Source        connectivity.Selection
	Role          Role
	TieBreaker    uint64
}

func (Request) String() string   { return "[private authorized traversal request]" }
func (Request) GoString() string { return "[private authorized traversal request]" }

type Evidence struct {
	TicketDigest string
	Generation   string
	ValidUntil   time.Time
	Revocation   context.Context
}

// Authorize verifies signatures, fresh membership/capabilities, bilateral target
// acceptance and channel bindings. It must cancel Revocation before replacing
// the immutable authority generation and honor the supplied context deadline.
type Authorizer func(context.Context, Request) (Evidence, error)

// ReplayStore is atomic and restart-persistent; an existing ticket fails even
// when its digest matches. Retain keys through expiresAt plus caller's skew.
type ReplayStore interface {
	Claim(context.Context, string, string, time.Time) error
}
type Options struct {
	Authorize            Authorizer
	Replay               ReplayStore
	ValidateSource       func(context.Context, connectivity.Selection) error
	MaxSessions          int
	MaxPerPeer           int
	MaxPerBook           int
	MaxPerTarget         int
	MaxPerInitiator      int
	MaxPerHelper         int
	ControlRate          uint32
	ReservedControlBytes uint64
	ReservedDataByteRate uint64
}

type Failure struct {
	Code     string `json:"code"`
	TicketID string `json:"ticket_id"`
	Attempts int    `json:"attempts"`
	cause    error
}

func (f *Failure) Error() string { return "traversal: " + f.Code }
func (f *Failure) Unwrap() error { return f.cause }

type State string

const (
	Checking  State = "checking"
	Nominated State = "nominated"
	Failed    State = "failed"
	Closed    State = "closed"
)

type Status struct {
	State                                            State  `json:"state"`
	TicketID                                         string `json:"ticket_id"`
	Generation                                       string `json:"generation"`
	Role                                             Role   `json:"role"`
	Local, Remote                                    netip.AddrPort
	ValidUntil                                       time.Time
	ControlPackets, ControlBytes, DataBytes, Dropped uint64
	FailureCode                                      string `json:"failure_code,omitempty"`
	NodeAuthenticated                                bool   `json:"node_authenticated"`
}

func hash(value any) string {
	raw, _ := json.Marshal(value)
	defer clear(raw)
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
func TicketDigest(t Ticket) string { return hash(t) }
func PeerDigests(initiator, target Peer) (candidates, credentials string) {
	candidates = hash(struct{ Initiator, Target []Candidate }{initiator.Candidates, target.Candidates})
	credentials = hash(struct {
		InitiatorID, TargetID                   identity.NodeID
		InitiatorGeneration, TargetGeneration   string
		InitiatorCredentials, TargetCredentials Credentials
	}{initiator.NodeID, target.NodeID, initiator.SocketGeneration, target.SocketGeneration, initiator.Credentials, target.Credentials})
	return
}
func validHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func token(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
func endpoint(ep netip.AddrPort) bool {
	ip := ep.Addr()
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Is4In6() && !ip.IsLinkLocalUnicast() && ip.Zone() == "" && ep.Port() != 0
}
func clonePeer(p Peer) Peer { p.Candidates = append([]Candidate(nil), p.Candidates...); return p }
func cloneRequest(r Request) Request {
	r.Local = clonePeer(r.Local)
	r.Remote = clonePeer(r.Remote)
	r.Ticket.Helpers = append([]identity.NodeID(nil), r.Ticket.Helpers...)
	r.Ticket.OrderedHops = append([]identity.NodeID(nil), r.Ticket.OrderedHops...)
	return r
}

func ValidateRequest(r Request) error {
	if r.Ticket.Version != 1 {
		return ErrInvalid
	}
	t := r.Ticket
	b := t.Budget
	now := time.Now()
	if !token(t.ID, 64) || !validHex(t.BookID, 32) || !token(t.PathID, 64) || !validHex(t.ManifestDigest, 32) || !validHex(t.CandidateDigest, 32) || !validHex(t.CredentialDigest, 32) || !validHex(t.InitiatorChannelBinding, 32) || !validHex(t.TargetAcceptDigest, 32) || t.NotBefore.After(now) || !t.ExpiresAt.After(now) || t.ExpiresAt.Sub(t.NotBefore) > MaxTicketLifetime || r.Role != Controlling && r.Role != Controlled || r.TieBreaker == 0 {
		return ErrInvalid
	}
	if len(t.OrderedHops) < 2 || len(t.OrderedHops) > 16 || t.EdgeIndex < 0 || t.EdgeIndex+1 >= len(t.OrderedHops) || t.OrderedHops[t.EdgeIndex] != t.Initiator || t.OrderedHops[t.EdgeIndex+1] != t.Target || len(t.Helpers) > 4 {
		return ErrInvalid
	}
	for _, id := range append(append([]identity.NodeID(nil), t.OrderedHops...), t.Helpers...) {
		if _, err := identity.ParseNodeID(string(id)); err != nil {
			return ErrInvalid
		}
	}
	seenHops := map[identity.NodeID]bool{}
	for _, id := range t.OrderedHops {
		if seenHops[id] {
			return ErrInvalid
		}
		seenHops[id] = true
	}
	if r.Local.NodeID == r.Remote.NodeID || r.Local.NodeID != t.Initiator && r.Local.NodeID != t.Target || r.Remote.NodeID != t.Initiator && r.Remote.NodeID != t.Target {
		return ErrInvalid
	}
	if b.CheckDuration < time.Second || b.CheckDuration > MaxCheckDuration || b.MaxControlPackets < 8 || b.MaxControlPackets > 1024 || b.MaxControlBytes < 4096 || b.MaxControlBytes > 1<<20 || b.ControlRate < 1 || b.ControlRate > 100 || b.DataByteRate < 1 || b.DataByteRate > 1<<34 || b.DataPacketRate < 1 || b.DataPacketRate > 1<<20 || b.MaxDataBytes < 1 || b.MaxDataBytes > 1<<40 || b.MaxPayload < 1 || b.MaxPayload > MaxPayload {
		return ErrInvalid
	}
	for _, peer := range []Peer{r.Local, r.Remote} {
		if !validHex(peer.SocketGeneration, 16) || !validHex(peer.SourceGeneration, 32) || !token(peer.Credentials.UsernameFragment, 32) || len(peer.Credentials.UsernameFragment) < 8 || !token(peer.Credentials.Password, 64) || len(peer.Credentials.Password) < 22 || len(peer.Candidates) == 0 || len(peer.Candidates) > MaxCandidates {
			return ErrInvalid
		}
		seen := map[netip.AddrPort]bool{}
		for _, c := range peer.Candidates {
			if !token(c.ID, 64) || !endpoint(c.Endpoint) || !endpoint(c.Base) || c.SocketGeneration != peer.SocketGeneration || c.SourceGeneration != peer.SourceGeneration || c.Priority == 0 || !validHex(c.EvidenceDigest, 32) || c.ValidUntil.Before(t.ExpiresAt) || seen[c.Endpoint] || c.Kind != Host && c.Kind != Reflexive && c.Kind != Mapped {
				return ErrInvalid
			}
			if c.Kind == Host && c.Endpoint != c.Base {
				return ErrInvalid
			}
			seen[c.Endpoint] = true
		}
	}
	if r.Source.Generation != r.Local.SourceGeneration || r.Source.InterfaceIndex <= 0 {
		return ErrInvalid
	}
	initiator, target := r.Local, r.Remote
	if initiator.NodeID != t.Initiator {
		initiator, target = target, initiator
	}
	candidates, credentials := PeerDigests(initiator, target)
	if candidates != t.CandidateDigest || credentials != t.CredentialDigest {
		return ErrDenied
	}
	return nil
}
