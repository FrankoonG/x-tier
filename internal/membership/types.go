// Package membership verifies the single-admin, non-delegating-sponsor
// governance foundation. It owns no storage, transport, clocks or goroutines.
// Its decisions concern book governance; execution adapters still enforce
// local target policy, OS permissions, visibility and operation boundaries.
package membership

import (
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const Version = 1
const Governance = "single-admin-nondelegating-sponsor-v1"
const FullBook = "full-book"
const InvalidatePrevious = "invalidate-previous-grants"
const GovernanceRevocations = "governance"
const SponsorRevocations = "sponsor"
const maxInteger = uint64(1<<53 - 1)
const maxUnix = uint64(253402300799)

type Record = addressbook.SignedRecord

type Action string

const (
	Membership         Action = "membership"
	Admit              Action = "admit"
	Sync               Action = "sync"
	Relay              Action = "relay"
	Forward            Action = "forward"
	Admin              Action = "admin"
	UserEgress         Action = "user-egress"
	CredentialDelivery Action = "credential-delivery"
	BootstrapAction    Action = "bootstrap"
)

type Reason string

const (
	Allowed           Reason = "allowed"
	Invalid           Reason = "invalid"
	Unsupported       Reason = "unsupported"
	UntrustedGenesis  Reason = "untrusted-genesis"
	UnknownAuthority  Reason = "authority-unrecognized"
	DependencyMissing Reason = "dependency-missing"
	InvalidSignature  Reason = "signature-invalid"
	WrongBook         Reason = "wrong-book"
	Stale             Reason = "stale"
	InvalidTransition Reason = "invalid-transition"
	Quarantined       Reason = "quarantined"
	Revoked           Reason = "revoked"
	Expired           Reason = "expired"
	ScopeDenied       Reason = "scope-denied"
	CheckpointMissing Reason = "checkpoint-missing"
	CheckpointStale   Reason = "checkpoint-stale"
	InsufficientProof Reason = "insufficient-control-proof"
	LimitExceeded     Reason = "limit-exceeded"
)

type Error struct{ Reason Reason }

func (e *Error) Error() string { return "membership: " + string(e.Reason) }
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && e.Reason == other.Reason
}
func reject(reason Reason) error { return &Error{Reason: reason} }

type Authority struct {
	Identity   identity.PublicIdentity `json:"identity"`
	KeyID      string                  `json:"key_id"`
	Generation uint64                  `json:"generation"`
	NotBefore  uint64                  `json:"not_before"`
	ExpiresAt  uint64                  `json:"expires_at"`
}

// GenesisAnchor is already verified by the caller's local trust/admission
// process. Never populate it from the untrusted bundle being applied.
// PolicyCommitment commits the canonical initial Policy payload. BookID uses
// the existing bookstore Genesis codec; this package defines no new BookID.
type GenesisAnchor struct {
	BookID           addressbook.BookID `json:"book_id"`
	Admin            Authority          `json:"admin"`
	PolicyCommitment addressbook.Digest `json:"policy_commitment"`
}
type SLA struct {
	Immediate bool          `json:"immediate"`
	Drain     time.Duration `json:"drain_ns"`
}
type Parameters struct {
	Records               addressbook.Limits `json:"records"`
	MaxCheckpointAge      time.Duration      `json:"max_checkpoint_age_ns"`
	MaxCheckpointLifetime time.Duration      `json:"max_checkpoint_lifetime_ns"`
	MaxGrantLifetime      time.Duration      `json:"max_grant_lifetime_ns"`
	MaxSessionLifetime    time.Duration      `json:"max_session_lifetime_ns"`
	MaxControlHeads       int                `json:"max_control_heads"`
	MaxRevocations        int                `json:"max_revocations"`
	MaxDependencies       int                `json:"max_dependencies"`
	RevocationSLA         map[Action]SLA     `json:"revocation_sla"`
	ExpirySLA             map[Action]SLA     `json:"expiry_sla"`
}
type Rules struct {
	Governance         string   `json:"governance"`
	GrantCompatibility string   `json:"grant_compatibility"`
	ControlVisibility  string   `json:"control_visibility"`
	CommonSettings     []string `json:"common_settings"`
}
type Payload interface{ recordKind() addressbook.Kind }
type Policy struct {
	Version  uint32             `json:"version"`
	BookID   addressbook.BookID `json:"book_id"`
	Epoch    uint64             `json:"policy_epoch"`
	Previous addressbook.Digest `json:"previous_policy_digest"`
	Admin    Authority          `json:"active_admin"`
	Rules    Rules              `json:"rules"`
}

func (Policy) recordKind() addressbook.Kind { return addressbook.BookPolicy }

type GrantRef struct {
	Issuer identity.NodeID `json:"issuer_node_id"`
	ID     string          `json:"grant_id"`
}

// Scope has no implicit wildcard. AnyAdmitSubject applies only to admission,
// still bounded by Groups and book cardinality. Operational target/resources
// are exact sets. Empty operational sets authorize nothing.
type Scope struct {
	AnyAdmitSubject bool              `json:"any_admit_subject"`
	AdmitSubjects   []identity.NodeID `json:"admit_subjects"`
	Groups          []string          `json:"groups"`
	Targets         []identity.NodeID `json:"targets"`
	Resources       []string          `json:"resources"`
	Operations      []Operation       `json:"operations"`
}
type CapabilityGrant struct {
	Version            uint32             `json:"version"`
	BookID             addressbook.BookID `json:"book_id"`
	ResourceID         string             `json:"resource_id"`
	ID                 string             `json:"grant_id"`
	Parent             GrantRef           `json:"parent_grant"`
	Issuer             identity.NodeID    `json:"issuer_node_id"`
	Subject            identity.NodeID    `json:"subject_node_id"`
	Action             Action             `json:"action"`
	Scope              Scope              `json:"scope"`
	MaxDelegationDepth uint32             `json:"max_delegation_depth"`
	NotBefore          uint64             `json:"not_before"`
	ExpiresAt          uint64             `json:"expires_at"`
	PolicyEpoch        uint64             `json:"policy_epoch"`
}

func (CapabilityGrant) recordKind() addressbook.Kind { return addressbook.CapabilityGrant }

type MembershipGrant struct {
	Version     uint32                  `json:"version"`
	BookID      addressbook.BookID      `json:"book_id"`
	ResourceID  string                  `json:"resource_id"`
	ID          string                  `json:"grant_id"`
	Parent      GrantRef                `json:"parent_grant"`
	Issuer      identity.NodeID         `json:"issuer_node_id"`
	Subject     identity.PublicIdentity `json:"subject"`
	Action      Action                  `json:"action"`
	Scope       Scope                   `json:"scope"`
	NotBefore   uint64                  `json:"not_before"`
	ExpiresAt   uint64                  `json:"expires_at"`
	PolicyEpoch uint64                  `json:"policy_epoch"`
}

func (MembershipGrant) recordKind() addressbook.Kind { return addressbook.MembershipGrant }

type TargetKind string

const (
	RevokeGrant TargetKind = "grant"
	RevokeNode  TargetKind = "node"
	RevokeKey   TargetKind = "key"
)

type RevocationTarget struct {
	Kind      TargetKind      `json:"kind"`
	Grant     GrantRef        `json:"grant"`
	Node      identity.NodeID `json:"node_id"`
	KeyID     string          `json:"key_id"`
	Emergency bool            `json:"emergency"`
}
type Revocation struct {
	ResourceID  string             `json:"resource_id"`
	Version     uint32             `json:"version"`
	BookID      addressbook.BookID `json:"book_id"`
	Issuer      identity.NodeID    `json:"issuer_node_id"`
	PolicyEpoch uint64             `json:"policy_epoch"`
	Targets     []RevocationTarget `json:"targets"`
}

func (Revocation) recordKind() addressbook.Kind { return addressbook.Revocation }

type Head struct {
	StreamID   addressbook.Digest `json:"stream_id"`
	Kind       addressbook.Kind   `json:"kind"`
	Owner      string             `json:"logical_owner"`
	ResourceID string             `json:"resource_id"`
	KeyEpoch   uint64             `json:"key_epoch"`
	Sequence   uint64             `json:"sequence"`
	Digest     addressbook.Digest `json:"digest"`
}
type Frontier struct {
	Issuer identity.NodeID `json:"issuer_node_id"`
	Head   Head            `json:"head"`
}
type Checkpoint struct {
	Version            uint32             `json:"version"`
	BookID             addressbook.BookID `json:"book_id"`
	Sequence           uint64             `json:"checkpoint_sequence"`
	Previous           addressbook.Digest `json:"previous_checkpoint_digest"`
	PolicyEpoch        uint64             `json:"policy_epoch"`
	PolicyDigest       addressbook.Digest `json:"policy_digest"`
	ControlRoot        addressbook.Digest `json:"control_heads_root"`
	Heads              []Head             `json:"control_heads"`
	RevocationFrontier []Frontier         `json:"revocation_frontier"`
}

func (Checkpoint) recordKind() addressbook.Kind { return addressbook.BookCheckpoint }

// BootstrapAnchor comes from a separately authenticated trusted joining flow.
// It pins current heads and their signer, not an untrusted peer's "latest" claim.
type BootstrapAnchor struct {
	Genesis        GenesisAnchor      `json:"genesis"`
	PolicyHead     Head               `json:"policy_head"`
	PolicySigner   Authority          `json:"policy_signer"`
	CurrentAdmin   Authority          `json:"current_admin"`
	CheckpointHead Head               `json:"checkpoint_head"`
	ControlRoot    addressbook.Digest `json:"control_root"`
	// These are already verified historical dependencies of the pinned heads,
	// not authority records discovered in the incoming bundle. Only exact
	// checkpoint-committed envelopes may use them during bootstrap.
	PolicyAuthorities []PolicyAuthority         `json:"policy_authorities"`
	OperationalKeys   []nodekeys.VerifiedKeySet `json:"operational_keys"`
}
type PolicyAuthority struct {
	Epoch     uint64    `json:"epoch"`
	Authority Authority `json:"authority"`
}

type Operation string

const (
	NodeInboundOperation   Operation = "node-inbound"
	NodeOutboundOperation  Operation = "node-outbound"
	CommonSettingOperation Operation = "common-setting"
	UserOperation          Operation = "user"
	UserVPNOperation       Operation = "user-vpn"
	LandingOperation       Operation = "landing-egress"
	WebOperation           Operation = "web"
	SecretOperation        Operation = "secret"
)

// Request identifies facts obtained by a trusted admission/operation adapter.
// LocalAdminResources must come from target-local policy, never RPC input.
type Request struct {
	Subject             identity.NodeID `json:"subject"`
	Action              Action          `json:"action"`
	Target              identity.NodeID `json:"target"`
	Group               string          `json:"group"`
	Resource            string          `json:"resource"`
	Operation           Operation       `json:"operation"`
	PrincipalClass      string          `json:"principal_class"`
	LocalAdminResources []string        `json:"local_admin_resources"`
}
type DecisionState string

const (
	Ready   DecisionState = "authorized_ready"
	Denied  DecisionState = "denied"
	Unknown DecisionState = "unknown"
)

type Decision struct {
	BookID              addressbook.BookID `json:"book_id"`
	State               DecisionState      `json:"state"`
	Reason              Reason             `json:"reason"`
	Revision            uint64             `json:"revision"`
	PolicyEpoch         uint64             `json:"policy_epoch"`
	SubjectKeyEpoch     uint64             `json:"subject_key_epoch"`
	SubjectKeySetDigest string             `json:"subject_keyset_digest"`
	TargetKeyEpoch      uint64             `json:"target_key_epoch"`
	TargetKeySetDigest  string             `json:"target_keyset_digest"`
	PolicyDigest        addressbook.Digest `json:"policy_digest"`
	CheckpointDigest    addressbook.Digest `json:"checkpoint_digest"`
	CapabilityDigest    addressbook.Digest `json:"capability_digest"`
	Grants              []GrantRef         `json:"grants"`
	ValidUntil          time.Time          `json:"valid_until"`
	MaxSessionLifetime  time.Duration      `json:"max_session_lifetime_ns"`
}
type Authorization struct {
	decision    Decision
	subject     identity.NodeID
	action      Action
	initialized bool
}

func (a Authorization) Decision() Decision {
	d := a.decision
	d.Grants = append([]GrantRef(nil), d.Grants...)
	return d
}
func (a Authorization) Subject() identity.NodeID { return a.subject }
func (a Authorization) Action() Action           { return a.action }

// Valid reports a successfully constructed snapshot, not a fresh permission.
// Call Evaluate/Authorize against current State at every operation boundary.
func (a Authorization) Valid() bool { return a.initialized }

// RuntimeEffect asks the existing owner to reevaluate affected sessions. If
// denied/revoked, the supplied immediate/deadline rule bounds their teardown;
// an ordinary new control fact does not itself grant or terminate traffic.
type RuntimeEffect struct {
	Subject   identity.NodeID `json:"subject"`
	Action    Action          `json:"action"`
	Immediate bool            `json:"immediate"`
	Deadline  time.Time       `json:"deadline"`
}
type Change struct {
	Outcome  addressbook.Outcome `json:"outcome"`
	Revision uint64              `json:"revision"`
	BookWide bool                `json:"book_wide"`
	Subjects []identity.NodeID   `json:"subjects"`
	Grants   []GrantRef          `json:"grants"`
	Keys     []RevocationTarget  `json:"keys"`
	Runtime  []RuntimeEffect     `json:"runtime"`
}
