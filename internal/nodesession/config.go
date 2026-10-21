// Package nodesession implements a bounded TLS 1.3 mutual-authentication
// component for known peer keysets. It does not implement governance,
// membership discovery, an Xray admission gate, relay, or Runtime reservation.
package nodesession

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const (
	ALPN                  = "xtier-node-session/1"
	IndependentALPN       = "xtier-node-session/2"
	RoutedALPN            = "xtier-node-session/3"
	HandshakeTimeout      = 15 * time.Second
	MaxSessionLifetime    = time.Hour
	AuthorizationTimeout  = time.Second
	AuthorizationInterval = 250 * time.Millisecond
	MaxBindingBytes       = 4096
	MaxKeySetBytes        = 8192
	MaxCertificateBytes   = 4096
	MaxIOChunk            = 32 << 10
	MaxOwnerSessions      = 128
)

var (
	ErrConfig        = errors.New("nodesession: trusted configuration is incomplete")
	ErrCapacity      = errors.New("nodesession: owner capacity reached")
	ErrClosed        = errors.New("nodesession: session is closed")
	ErrAuthorization = errors.New("nodesession: authorization is no longer valid")
	ErrExpired       = errors.New("nodesession: authorization or key lifetime expired")
	ErrPeer          = errors.New("nodesession: TLS peer identity was not verified")
	ErrBinding       = errors.New("nodesession: expected session binding was not confirmed")
	ErrHandshake     = errors.New("nodesession: secure handshake failed")
	ErrProof         = errors.New("nodesession: proof belongs to another binding or TLS channel")
	ErrTransport     = errors.New("nodesession: transport failed")
	ErrIngress       = errors.New("nodesession: terminal ingress was not verified")
)

type Mode string

const (
	Hop      Mode = "hop"
	Terminal Mode = "terminal"
)

type Service string

const (
	AddressSync Service = "address-sync"
	Admin       Service = "admin"
	Relay       Service = "relay"
	Forward     Service = "forward"
	Credentials Service = "credential-delivery"
	Bootstrap   Service = "bootstrap"
	Rendr       Service = "rendr"
)

// ExpectedBinding comes from trusted operation/admission state. No value in
// this object is learned by trusting a peer's network JSON or bearer assertion.
// Hop binds its actual immediate source principal; Terminal leaves all four
// hop principal fields empty and validates the server's ingress separately.
type ExpectedBinding struct {
	BookID           string          `json:"book_id"`
	SourceNodeID     identity.NodeID `json:"source_node_id"`
	TargetNodeID     identity.NodeID `json:"target_node_id"`
	InboundID        string          `json:"inbound_id,omitempty"`
	ClaimedPrincipal string          `json:"claimed_principal,omitempty"`
	ClaimedNodeID    identity.NodeID `json:"claimed_node_id,omitempty"`
	PrincipalClass   string          `json:"principal_class,omitempty"`
	Mode             Mode            `json:"mode"`
	Service          Service         `json:"service"`
	ManifestDigest   string          `json:"manifest_digest"`
	RequestID        string          `json:"request_id"`
	Nonce            string          `json:"nonce"`
}
type Phase string

const (
	HandshakePhase Phase = "handshake"
	ReadyPhase     Phase = "ready"
	IOPhase        Phase = "io"
	MonitorPhase   Phase = "monitor"
	ProofPhase     Phase = "proof"
)

// VerificationView must be a fresh, detached authorization snapshot.
// The callback checks actual membership/capability/freshness for Binding.
// This component independently reruns nodekeys.Verify with the current clock.
// It never promotes a bearer principal into a cryptographic NodeID.
type VerificationView struct {
	Local              nodekeys.VerificationContext
	Peer               nodekeys.VerificationContext
	LocalAuthorization AuthorizationSnapshot
	PeerAuthorization  AuthorizationSnapshot
}
type Authorizer func(context.Context, ExpectedBinding, Phase) (VerificationView, error)

// AuthorizationSnapshot names one authority's already accepted decision view.
// Revisions are compared only with the same source/target snapshot; independent
// authorities need not share a revision counter. ValidUntil may narrow an
// existing session, never extend it. Authorizer verifies the actual capability.
type AuthorizationSnapshot struct {
	Authority        identity.NodeID `json:"authority"`
	Revision         uint64          `json:"revision"`
	ScopeDigest      string          `json:"scope_digest"`
	CapabilityDigest string          `json:"capability_digest"`
	ValidUntil       time.Time       `json:"valid_until"`
}

type IngressMode string

const (
	IngressDirect        IngressMode = "direct"
	IngressOpaqueForward IngressMode = "opaque-forward"
	IngressProtocolRelay IngressMode = "protocol-relay"
)

// IngressContext is trusted local input, not a verified receipt in itself and
// never part of the origin/terminal wire binding. The real gate must construct
// it from an opaque verified HopSession receipt. ValidateIngress must check that
// receipt and the immutable manifest predecessor, not a bearer field or bool.
type IngressContext struct {
	Mode            IngressMode
	ImmediateNodeID identity.NodeID
	InboundID       string
	AccountHandle   string
	PrincipalClass  string
	ManifestDigest  string
}
type IngressValidator func(context.Context, ExpectedBinding, IngressContext, Phase) error

type Config struct {
	// IndependentViews is the explicitly versioned address-sync profile. Each
	// endpoint enforces its own accepted governance view, while both views are
	// bound to the authenticated TLS transcript. Peer assertions confer no rights.
	IndependentViews bool
	// RoutedViews is an explicit v3 profile for independently authorized relay
	// and terminal views. Received view metadata never supplies local permission.
	RoutedViews bool
	// RequireTerminalProof gates application IO until the actual Rendr ingress
	// reservation has completed its channel-bound proof exchange.
	RequireTerminalProof bool
	Binding              ExpectedBinding
	LocalKeySet          []byte
	PeerKeySet           []byte
	LocalMaterial        *nodekeys.KeyMaterial
	Authorize            Authorizer
	// HandshakeBudget defaults to HandshakeTimeout. An explicit positive
	// budget may shorten the limit, but may never exceed it.
	HandshakeBudget time.Duration
	// SessionLifetime may tighten the component ceiling using accepted policy.
	// It never extends a signed/key lease or changes wire authority snapshots.
	SessionLifetime time.Duration
	// ServerIngress and ValidateIngress are required only by Terminal Server.
	// The callback must verify the real HopSession receipt and manifest
	// predecessor at every phase; the public ingress fields alone prove neither.
	ServerIngress   *IngressContext
	ValidateIngress IngressValidator
	// Revocation must be canceled by the owner for immediate invalidation.
	// Polling independently catches changed views; it is not a promise of
	// instantaneous global epoch/revocation propagation.
	Revocation context.Context
	Owner      *Owner
}
type role uint8

const (
	clientRole role = iota + 1
	serverRole
)

// NewRequestBinding supplies fresh request ID and nonce only. It does not
// discover peers or authorize the other fields, which must already be trusted.
func NewRequestBinding(binding ExpectedBinding) (ExpectedBinding, error) {
	var request [16]byte
	var nonce [32]byte
	if _, err := rand.Read(request[:]); err != nil {
		return ExpectedBinding{}, ErrConfig
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return ExpectedBinding{}, ErrConfig
	}
	binding.RequestID = hex.EncodeToString(request[:])
	binding.Nonce = hex.EncodeToString(nonce[:])
	return binding, nil
}
func knownService(service Service) bool {
	switch service {
	case AddressSync, Admin, Relay, Forward, Credentials, Bootstrap, Rendr:
		return true
	default:
		return false
	}
}
func canonicalHex(value string, bytes int) bool {
	if len(value) != bytes*2 || strings.ToLower(value) != value {
		return false
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	var nonzero byte
	for _, value := range raw {
		nonzero |= value
	}
	return nonzero != 0
}
func token(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:/-", c) {
			continue
		}
		return false
	}
	return true
}
func validateConfig(cfg Config, side role) error {
	b := cfg.Binding
	if cfg.RoutedViews && (cfg.IndependentViews || !(b.Mode == Hop && (b.Service == Relay || b.Service == Forward || b.Service == Rendr) || b.Mode == Terminal && b.Service == Rendr)) {
		return ErrConfig
	}
	if cfg.IndependentViews && (b.Mode != Hop || b.Service != AddressSync) {
		return ErrConfig
	}
	if cfg.RequireTerminalProof && (b.Mode != Terminal || b.Service != Rendr) {
		return ErrConfig
	}
	if cfg.Authorize == nil || cfg.Revocation == nil || cfg.Owner == nil || cfg.LocalMaterial == nil ||
		!canonicalHex(b.BookID, 32) || !canonicalHex(b.ManifestDigest, 32) ||
		!canonicalHex(b.RequestID, 16) || !canonicalHex(b.Nonce, 32) ||
		(b.Mode != Hop && b.Mode != Terminal) || !knownService(b.Service) || cfg.Owner.service != b.Service ||
		len(cfg.LocalKeySet) == 0 || len(cfg.LocalKeySet) > MaxKeySetBytes || len(cfg.PeerKeySet) == 0 || len(cfg.PeerKeySet) > MaxKeySetBytes ||
		b.SourceNodeID == b.TargetNodeID || cfg.HandshakeBudget < 0 || cfg.HandshakeBudget > HandshakeTimeout || cfg.SessionLifetime < 0 || cfg.SessionLifetime > MaxSessionLifetime {
		return ErrConfig
	}
	if _, err := identity.ParseNodeID(string(b.SourceNodeID)); err != nil {
		return ErrConfig
	}
	if _, err := identity.ParseNodeID(string(b.TargetNodeID)); err != nil {
		return ErrConfig
	}
	if b.Mode == Hop {
		if !token(b.InboundID, 64) || !token(b.ClaimedPrincipal, 128) || b.ClaimedNodeID != b.SourceNodeID || b.PrincipalClass != "node" || cfg.ServerIngress != nil || cfg.ValidateIngress != nil {
			return ErrConfig
		}
	} else {
		if b.InboundID != "" || b.ClaimedPrincipal != "" || b.ClaimedNodeID != "" || b.PrincipalClass != "" {
			return ErrConfig
		}
		if side == serverRole {
			if cfg.ServerIngress == nil || cfg.ValidateIngress == nil || !validIngress(*cfg.ServerIngress, b) {
				return ErrConfig
			}
		} else if cfg.ServerIngress != nil || cfg.ValidateIngress != nil {
			return ErrConfig
		}
	}
	return nil
}

func validIngress(ingress IngressContext, binding ExpectedBinding) bool {
	if ingress.PrincipalClass != "node" || !token(ingress.InboundID, 64) || !token(ingress.AccountHandle, 128) || ingress.ManifestDigest != binding.ManifestDigest {
		return false
	}
	if _, err := identity.ParseNodeID(string(ingress.ImmediateNodeID)); err != nil {
		return false
	}
	switch ingress.Mode {
	case IngressDirect, IngressOpaqueForward:
		return ingress.ImmediateNodeID == binding.SourceNodeID
	case IngressProtocolRelay:
		return true
	default:
		return false
	}
}

// Client and Server take exclusive ownership of raw, including deadlines and
// Close, on every return path. raw.Close must promptly unblock Read/Write and
// the handshake has an active abort watchdog even if SetDeadline is a no-op.
// Application SetDeadline still requires a functioning carrier deadline or a
// separate adapter; this component does not repair that carrier contract.
// Authorize/ValidateIngress must honor their context and return promptly. ctx is
// the connection lifetime, not only a dial/handshake scope: canceling it after
// ready intentionally closes the returned connection.
func Client(ctx context.Context, raw net.Conn, cfg Config) (*Conn, error) {
	return connect(ctx, raw, cfg, clientRole)
}
func Server(ctx context.Context, raw net.Conn, cfg Config) (*Conn, error) {
	return connect(ctx, raw, cfg, serverRole)
}
