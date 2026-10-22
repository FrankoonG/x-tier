// Package traversal implements a bounded, single-component UDP connectivity
// check profile. It owns no route selection, TCP hole punching, discovery,
// signalling, authorization or NodeID authentication: a caller that already
// agreed a Check with its peer out of band starts it on one exclusively owned
// socket. Its nominated transport remains an unreliable PacketConn.
package traversal

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
)

const (
	MaxCandidates      = 8
	MaxControlDatagram = 1200
	MaxPayload         = 65507
	MaxCheckLifetime   = 5 * time.Minute
	MaxCheckDuration   = 10 * time.Second
)

var (
	ErrInvalid     = errors.New("traversal: invalid explicit UDP connectivity check")
	ErrCapacity    = errors.New("traversal: bounded resource limit reached")
	ErrClosed      = errors.New("traversal: socket owner closed")
	ErrStale       = errors.New("traversal: candidate or source generation changed")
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

// Peer is one end's socket, STUN credentials and candidates.
type Peer struct {
	SocketGeneration string      `json:"socket_generation"`
	SourceGeneration string      `json:"source_generation"`
	Credentials      Credentials `json:"credentials"`
	Candidates       []Candidate `json:"candidates"`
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

type Role string

const (
	Controlling Role = "controlling"
	Controlled  Role = "controlled"
)

// Check is one connectivity check both ends agreed on out of band. It is not
// authority: whoever starts a check has already decided that it may run.
// Binding is carried in every STUN message, so checks of different
// agreements never answer each other even with reused credentials.
type Check struct {
	ID            string
	Binding       [32]byte
	Local, Remote Peer
	Source        connectivity.Selection
	Role          Role
	TieBreaker    uint64
	Budget        Budget
	ExpiresAt     time.Time
}

func (Check) String() string   { return "[private traversal check]" }
func (Check) GoString() string { return "[private traversal check]" }

type Failure struct {
	Code     string `json:"code"`
	CheckID  string `json:"check_id"`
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
	CheckID                                          string `json:"check_id"`
	Generation                                       string `json:"generation"`
	Role                                             Role   `json:"role"`
	Local, Remote                                    netip.AddrPort
	ValidUntil                                       time.Time
	ControlPackets, ControlBytes, DataBytes, Dropped uint64
	FailureCode                                      string `json:"failure_code,omitempty"`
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
func cloneCheck(c Check) Check {
	c.Local = clonePeer(c.Local)
	c.Remote = clonePeer(c.Remote)
	return c
}

func ValidateCheck(c Check) error {
	b := c.Budget
	now := time.Now()
	if !token(c.ID, 64) || c.Binding == ([32]byte{}) || !c.ExpiresAt.After(now) || c.ExpiresAt.Sub(now) > MaxCheckLifetime || c.Role != Controlling && c.Role != Controlled || c.TieBreaker == 0 {
		return ErrInvalid
	}
	if b.CheckDuration < time.Second || b.CheckDuration > MaxCheckDuration || b.MaxControlPackets < 8 || b.MaxControlPackets > 1024 || b.MaxControlBytes < 4096 || b.MaxControlBytes > 1<<20 || b.ControlRate < 1 || b.ControlRate > 100 || b.DataByteRate < 1 || b.DataByteRate > 1<<34 || b.DataPacketRate < 1 || b.DataPacketRate > 1<<20 || b.MaxDataBytes < 1 || b.MaxDataBytes > 1<<40 || b.MaxPayload < 1 || b.MaxPayload > MaxPayload {
		return ErrInvalid
	}
	if c.Local.Credentials == c.Remote.Credentials {
		return ErrInvalid
	}
	for _, peer := range []Peer{c.Local, c.Remote} {
		if !validHex(peer.SocketGeneration, 16) || !validHex(peer.SourceGeneration, 32) || !token(peer.Credentials.UsernameFragment, 32) || len(peer.Credentials.UsernameFragment) < 8 || !token(peer.Credentials.Password, 64) || len(peer.Credentials.Password) < 22 || len(peer.Candidates) == 0 || len(peer.Candidates) > MaxCandidates {
			return ErrInvalid
		}
		seen := map[netip.AddrPort]bool{}
		for _, candidate := range peer.Candidates {
			if !token(candidate.ID, 64) || !endpoint(candidate.Endpoint) || !endpoint(candidate.Base) || candidate.SocketGeneration != peer.SocketGeneration || candidate.SourceGeneration != peer.SourceGeneration || candidate.Priority == 0 || !validHex(candidate.EvidenceDigest, 32) || candidate.ValidUntil.Before(c.ExpiresAt) || seen[candidate.Endpoint] || candidate.Kind != Host && candidate.Kind != Reflexive && candidate.Kind != Mapped {
				return ErrInvalid
			}
			if candidate.Kind == Host && candidate.Endpoint != candidate.Base {
				return ErrInvalid
			}
			seen[candidate.Endpoint] = true
		}
	}
	if c.Source.Generation != c.Local.SourceGeneration || c.Source.InterfaceIndex <= 0 {
		return ErrInvalid
	}
	return nil
}
