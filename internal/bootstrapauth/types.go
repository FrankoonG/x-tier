// Package bootstrapauth implements the reviewed direct bootstrap application
// profile over TLS 1.3. Its messages are an X-Tier application protocol, not a
// TLS authentication standard. It supplies no production listener or storage.
package bootstrapauth

import (
	"context"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const ALPN = "xtier-bootstrap/1"
const proofPurpose identity.SignaturePurpose = "bootstrap-channel-proof/v1"

var (
	ErrConfig    = errors.New("bootstrapauth: invalid trusted configuration")
	ErrProtocol  = errors.New("bootstrapauth: invalid application frame or binding")
	ErrAuthority = errors.New("bootstrapauth: current authority unavailable")
	ErrPeer      = errors.New("bootstrapauth: server identity not verified")
	ErrExpired   = errors.New("bootstrapauth: session deadline expired")
	ErrClosed    = errors.New("bootstrapauth: session closed")
	ErrCapacity  = errors.New("bootstrapauth: owner capacity reached")
	ErrReceipt   = errors.New("bootstrapauth: receipt is not live for this operation")
	ErrTransport = errors.New("bootstrapauth: transport failed")
)

type Phase string

const (
	Initial        Phase = "initial"
	TLSPhase       Phase = "tls"
	ChallengePhase Phase = "challenge"
	ProofPhase     Phase = "proof"
	ConsumePhase   Phase = "consume"
	ResultPhase    Phase = "result"
	MonitorPhase   Phase = "monitor"
)

type Limits struct {
	MaxSessions         int
	SessionBudget       time.Duration
	AuthorizationBudget time.Duration
	MonitorInterval     time.Duration
}
type ActualIngress struct {
	Helper    identity.NodeID
	InboundID string
	Service   string
}

// AuthProvider is trusted daemon code, not a network DTO. It must evaluate
// exact applicant/group/helper/inbound scope at the requested stage and return
// detached current snapshots. Calls are serialized per session and must honor
// context; no network work belongs in this callback.
type AuthProvider interface {
	Snapshot(context.Context, enrollment.VerifiedJoin, enrollment.InviteHeader, Phase, time.Time) (SecuritySnapshot, error)
}
type SecuritySnapshot struct {
	Admin              identity.NodeID
	PolicyEpoch        uint64
	KeyContext         nodekeys.VerificationContext
	TrustBindingDigest addressbook.Digest
	TrustValidUntil    time.Time
	Admit              membership.Authorization
	Helper             membership.Authorization
}
type GrantRecipe struct {
	Header  addressbook.Header         `json:"header"`
	Payload membership.MembershipGrant `json:"payload"`
}
type RecipeProvider interface {
	// PrepareRecipe must load the protected exact pending Invite/Join and
	// reserve/freeze the grant ID and header before returning. Core verifies
	// signatures and approved terms; it cannot infer durable pending state.
	PrepareRecipe(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, time.Time) (GrantRecipe, error)
}

// Consumer must use Call.ChannelVerifier in its protected enrollment.Consume
// transaction, and return exact committed artifact bytes. It must not return a
// new signature after an uncertain commit, or perform network I/O/store reentry
// in the transaction's authorization/claim callbacks.
type Consumer interface {
	Consume(context.Context, ConsumeCall) (Artifacts, error)
}
type Artifacts struct {
	Membership []byte
	// Checkpoint is the complete bounded post-admission proof for Join v2.
	// It is never a caller-trusted checkpoint or a reusable local state snapshot.
	Checkpoint []byte
}

// AdmissionVerifier verifies the exact post-admission proof against the trusted
// join, invitation and frozen grant recipe. Implementations must verify the
// governance root, complete checkpoint closure and exact applicant key/grant
// bindings, and must honor ctx without network I/O. This callback does not
// install a book or confer authority beyond that verified result.
//
// Core first verifies membership and all Result byte/digest/size bindings. The
// callback receives detached copies. Join v1 never invokes it; Join v2 requires
// it at both endpoints and cannot fall back to membership-only success.
type AdmissionVerifier interface {
	Verify(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, GrantRecipe, []byte, []byte, time.Time) error
}
type ServerConfig struct {
	BookID            addressbook.BookID
	ServerNodeID      identity.NodeID
	ServerKeySet      nodekeys.VerifiedKeySet
	Material          *nodekeys.KeyMaterial
	Authority         enrollment.Authority
	AuthProvider      AuthProvider
	Recipes           RecipeProvider
	Consumer          Consumer
	AdmissionVerifier AdmissionVerifier
	Revocation        context.Context
	Clock             func() time.Time
	Limits            Limits
	EnrollmentLimits  enrollment.Limits
}
type ClientConfig struct {
	BookID            addressbook.BookID
	ServerNodeID      identity.NodeID
	ServerKeySet      nodekeys.VerifiedKeySet
	Join              enrollment.VerifiedJoin
	Invite            enrollment.VerifiedInvite
	Ingress           ActualIngress
	Authority         enrollment.Authority
	AuthProvider      AuthProvider
	Authenticator     *ApplicantAuthenticator
	AdmissionVerifier AdmissionVerifier
	Revocation        context.Context
	Clock             func() time.Time
	Limits            Limits
	EnrollmentLimits  enrollment.Limits
}
type Outcome struct {
	State            string             `json:"state"`
	Reason           string             `json:"reason"`
	InstanceID       string             `json:"instance_id"`
	InviteDigest     addressbook.Digest `json:"invite_digest"`
	MembershipDigest addressbook.Digest `json:"membership_digest"`
	// CheckpointDigest hashes the exact complete proof wire, not its inner CP.
	CheckpointDigest addressbook.Digest `json:"checkpoint_digest"`
	Membership       []byte             `json:"-"`
	Checkpoint       []byte             `json:"-"`
}

// ConsumeCall cannot be deserialized or minted outside a completed owned TLS
// session. Accessors return copies; its verifier retains the real TLS owner.
type ConsumeCall struct {
	s        *serverSession
	recipe   GrantRecipe
	evidence []byte
}

func (c ConsumeCall) Join() enrollment.VerifiedJoin {
	if c.s == nil {
		return enrollment.VerifiedJoin{}
	}
	return c.s.join
}
func (c ConsumeCall) Invite() enrollment.VerifiedInvite {
	if c.s == nil {
		return enrollment.VerifiedInvite{}
	}
	return c.s.invite
}
func (c ConsumeCall) Recipe() GrantRecipe                         { return clone(c.recipe) }
func (c ConsumeCall) Evidence() []byte                            { return append([]byte(nil), c.evidence...) }
func (c ConsumeCall) ChannelVerifier() enrollment.ChannelVerifier { return &receiptVerifier{s: c.s} }
func (ConsumeCall) MarshalJSON() ([]byte, error)                  { return nil, ErrReceipt }
func (*ConsumeCall) UnmarshalJSON([]byte) error                   { return ErrReceipt }
func (ConsumeCall) String() string                                { return "[REDACTED bootstrap consume call]" }
func (ConsumeCall) GoString() string                              { return "[REDACTED bootstrap consume call]" }
