// Package enrollment supplies directed enrollment artifacts and a consumption
// transaction contract. It implements no TLS/Noise bootstrap channel, network
// service, membership store, or authorization policy. A signed request proves
// its creation, not live possession on a later connection.
package enrollment

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

const Version = 1

// OperationalJoinVersion binds the applicant's initial public operational
// records. Invite, HPKE suite and private enrollment-key storage remain v1.
const OperationalJoinVersion uint32 = 2
const BootstrapService = "bootstrap"
const joinPurpose identity.SignaturePurpose = "enrollment-join/v1"
const operationalJoinPurpose identity.SignaturePurpose = "enrollment-join/v2"
const inviteDomain = "xtier/enrollment/invite/v1"
const encryptionInfo = "xtier/enrollment/bootstrap-hpke/v1"

type Reason string

const (
	Invalid          Reason = "invalid"
	Unsupported      Reason = "unsupported"
	WrongBinding     Reason = "wrong-binding"
	WrongRecipient   Reason = "wrong-recipient"
	WrongSponsor     Reason = "wrong-sponsor"
	Unauthorized     Reason = "unauthorized"
	Expired          Reason = "expired"
	LimitExceeded    Reason = "limit-exceeded"
	Replay           Reason = "replay"
	NotPending       Reason = "not-pending"
	ChannelRequired  Reason = "secure-channel-required"
	SecretBoundary   Reason = "secret-boundary"
	DecryptionFailed Reason = "decryption-failed"
	CommitUnknown    Reason = "commit-unknown"
)

type Error struct{ Reason Reason }

func (e *Error) Error() string { return "enrollment: " + string(e.Reason) }
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && e.Reason == other.Reason
}
func fail(reason Reason) error { return &Error{Reason: reason} }

type Suite struct {
	Mode uint8  `json:"mode"`
	KEM  uint16 `json:"kem"`
	KDF  uint16 `json:"kdf"`
	AEAD uint16 `json:"aead"`
}

var fixedSuite = Suite{Mode: 0, KEM: 0x20, KDF: 0x01, AEAD: 0x01}

type Limits struct {
	MaxJoinBytes         int           `json:"max_join_bytes"`
	MaxInviteBytes       int           `json:"max_invite_bytes"`
	MaxBootstrapBytes    int           `json:"max_bootstrap_bytes"`
	MaxProofBytes        int           `json:"max_proof_bytes"`
	MaxHelpers           int           `json:"max_helpers"`
	MaxPendingPerBook    int           `json:"max_pending_per_book"`
	MaxPendingPerSponsor int           `json:"max_pending_per_sponsor"`
	MaxRecordsPerBook    int           `json:"max_records_per_book"`
	MaxRecordsPerSponsor int           `json:"max_records_per_sponsor"`
	MaxJoinLifetime      time.Duration `json:"max_join_lifetime_ns"`
	MaxInviteLifetime    time.Duration `json:"max_invite_lifetime_ns"`
	FutureSkew           time.Duration `json:"future_skew_ns"`
}
type JoinBody struct {
	Version            uint32                  `json:"version"`
	Suite              Suite                   `json:"suite"`
	BookID             addressbook.BookID      `json:"book_id"`
	Identity           identity.PublicIdentity `json:"identity"`
	EnrollmentKey      string                  `json:"enrollment_key"`
	RequestID          string                  `json:"request_id"`
	Nonce              string                  `json:"nonce"`
	Group              string                  `json:"group"`
	IssuedAt           uint64                  `json:"issued_at"`
	ExpiresAt          uint64                  `json:"expires_at"`
	OperationalRecords *OperationalRecordWires `json:"operational_records,omitempty"`
}

// OperationalRecords contains exact public addressbook envelopes, not private
// key material or a membership assertion. Constructors verify both records.
type OperationalRecords struct {
	KeySet  []byte
	Profile []byte
}

// OperationalRecordWires is the closed Join v2 wire representation. Each value
// is the exact envelope encoded as canonical unpadded base64url.
type OperationalRecordWires struct {
	KeySet  string `json:"node_keyset_wire"`
	Profile string `json:"node_profile_wire"`
}
type Helper struct {
	NodeID    identity.NodeID `json:"node_id"`
	InboundID string          `json:"inbound_id"`
}
type InviteHeader struct {
	Version       uint32             `json:"version"`
	Suite         Suite              `json:"suite"`
	BookID        addressbook.BookID `json:"book_id"`
	InviteID      string             `json:"invite_id"`
	Nonce         string             `json:"nonce"`
	JoinDigest    addressbook.Digest `json:"join_digest"`
	RequestID     string             `json:"request_id"`
	IntendedNode  identity.NodeID    `json:"intended_node_id"`
	EnrollmentKey string             `json:"enrollment_key"`
	Sponsor       identity.NodeID    `json:"sponsor_node_id"`
	SignerKeyID   string             `json:"signer_key_id"`
	SignerEpoch   uint64             `json:"signer_epoch"`
	Group         string             `json:"group"`
	Helpers       []Helper           `json:"helper_scope"`
	Services      []string           `json:"service_scope"`
	IssuedAt      uint64             `json:"issued_at"`
	ExpiresAt     uint64             `json:"expires_at"`
}
type Phase string

const (
	IssuePhase   Phase = "issue"
	VerifyPhase  Phase = "verify"
	ConsumePhase Phase = "consume"
)

// Authority is injected by trusted service code. It must evaluate the exact
// header's intended node/group/helpers against current membership policy. In
// particular, an opaque membership permit for another target is not reusable.
// It must also authorize each helper for its exact bootstrap inbound and
// sponsor; the package has no "all members may invite/help" fallback.
type Authority interface {
	Authorize(context.Context, InviteHeader, Phase, time.Time) (Approval, error)
}
type Approval struct {
	TrustBindingDigest addressbook.Digest
	Binding            addressbook.Digest
	Sponsor            membership.Authorization
	Helpers            []membership.Authorization
	PublicKey          ed25519.PublicKey
	KeyID              string
	KeyEpoch           uint64
	// Exact grant recipe validated by the sponsor's current evaluator. The
	// returned membership must match these values, not enlarge its parent or
	// validity window merely because the invite itself has not expired.
	MembershipGrantID     string
	MembershipParent      membership.GrantRef
	MembershipPolicyEpoch uint64
	MembershipNotBefore   uint64
	MembershipExpiresAt   uint64
}
type Config struct {
	Sponsor   identity.NodeID
	KeyID     string
	KeyEpoch  uint64
	Signer    addressbook.RecordSigner
	Authority Authority
	Store     AtomicStore
	Clock     func() time.Time
	Limits    Limits
}
type SignedJoin struct {
	body   JoinBody
	wire   []byte
	digest addressbook.Digest
}

func (j SignedJoin) Bytes() []byte              { return append([]byte(nil), j.wire...) }
func (j SignedJoin) Digest() addressbook.Digest { return j.digest }
func (j SignedJoin) Version() uint32            { return j.body.Version }
func (j SignedJoin) Body() JoinBody {
	body := j.body
	if body.OperationalRecords != nil {
		copy := *body.OperationalRecords
		body.OperationalRecords = &copy
	}
	return body
}

type VerifiedJoin struct {
	SignedJoin
	verified bool
}

// OperationalRecords returns detached, verified exact wires only for Join v2.
// Absence on v1 is explicit; a consumer requiring operational admission must
// reject that absence rather than promote a historical request.
func (j VerifiedJoin) OperationalRecords() (OperationalRecords, bool) {
	if !j.verified || j.Version() != OperationalJoinVersion || j.body.OperationalRecords == nil {
		return OperationalRecords{}, false
	}
	keyset, err := decodeOperationalWire(j.body.OperationalRecords.KeySet)
	if err != nil {
		return OperationalRecords{}, false
	}
	profile, err := decodeOperationalWire(j.body.OperationalRecords.Profile)
	if err != nil {
		return OperationalRecords{}, false
	}
	return OperationalRecords{KeySet: keyset, Profile: profile}, true
}

type Invite struct {
	header InviteHeader
	wire   []byte
	digest addressbook.Digest
}

func (i Invite) Bytes() []byte              { return append([]byte(nil), i.wire...) }
func (i Invite) Digest() addressbook.Digest { return i.digest }
func (i Invite) Header() InviteHeader       { return cloneHeader(i.header) }

type VerifiedInvite struct {
	Invite
	join     VerifiedJoin
	verified bool
}

type InviteKey struct {
	BookID       addressbook.BookID `json:"book_id"`
	InviteID     string             `json:"invite_id"`
	IntendedNode identity.NodeID    `json:"intended_node_id"`
}
type EntryState string

const (
	Pending  EntryState = "pending"
	Consumed EntryState = "consumed"
	Revoked  EntryState = "revoked"
)

// Entry is read only from an externally protected transaction, never decoded
// from a consume request. Missing enrollment state is not a new pending invite.
type Entry struct {
	Key          InviteKey
	Sponsor      identity.NodeID
	JoinDigest   addressbook.Digest
	InviteDigest addressbook.Digest
	// Exact public artifacts commit with pending/replay state so an unknown
	// outcome or lost reply can recover the original nonce/HPKE ciphertext.
	// Never regenerate an invite under an already registered join digest.
	InviteWire     []byte
	JoinWire       []byte
	ExpiresAt      uint64
	State          EntryState
	Membership     []byte
	ChannelBinding addressbook.Digest
}
type Transaction interface {
	// These adapters use this transaction's already-loaded immutable authority
	// snapshot and completed live-channel receipt. They must be bounded,
	// synchronous, and perform no network I/O or nested store/ConfigLock calls.
	Authority() Authority
	Channel() ChannelVerifier
	Issuer() MembershipIssuer
	Get(InviteKey) (Entry, bool, error)
	FindJoin(addressbook.BookID, addressbook.Digest) (InviteKey, bool, error)
	PendingCount(addressbook.BookID, identity.NodeID) (book, sponsor int, err error)
	// Stored counts include consumed/revoked replay tombstones. Expiration is
	// not permission to forget replay state or silently reclaim enrollment IDs.
	StoredCount(addressbook.BookID, identity.NodeID) (book, sponsor int, err error)
	CreatePending(Entry) error
	CommitConsumed(Entry) error
}

// AtomicStore serializes the callback, rolls back on error, and atomically
// commits invite consumption, join uniqueness and Membership bytes together.
// The implementation belongs to the sponsor's protected store. It must return
// CommitUnknown when durable outcome cannot be determined, never false success.
type AtomicStore interface {
	Transact(context.Context, func(Transaction) error) error
}
type ChannelBinding struct {
	SponsorCapabilityDigest addressbook.Digest
	HelperCapabilityDigest  addressbook.Digest
	TrustBindingDigest      addressbook.Digest
	BookID                  addressbook.BookID
	InviteID                string
	IntendedNode            identity.NodeID
	EnrollmentKey           string
	Sponsor                 identity.NodeID
	Helper                  Helper
	Service                 string
	Binding                 addressbook.Digest
	ValidUntil              time.Time
}

// ChannelVerifier is a trusted adapter for an independently reviewed secure
// bootstrap channel. Verify must prove both the NodeID and enrollment private
// key on this exact live channel; evidence is opaque, not a caller's bool.
// The handshake must already have completed outside the protected transaction.
// Verify only checks its retained live receipt and cannot start network I/O. It
// returns the already reserved owner-bound lease, including on an error if that
// lease needs retirement. Consume settles every returned lease after Transact
// exits; callers must retire their reservation on failures before Verify runs.
type ChannelVerifier interface {
	Verify(context.Context, VerifiedInvite, []byte, time.Time) (ChannelBinding, ConsumeLease, error)
}

type ConsumeOutcome string

const (
	ConsumeCommitted ConsumeOutcome = "committed"
	ConsumeRetired   ConsumeOutcome = "retired"
	ConsumeUncertain ConsumeOutcome = "uncertain"
)

// ConsumeLease is a capability retained by the actual secure-channel owner,
// never deserialized from evidence bytes. Claim is the final logical consume
// point: atomically compare the exact expected binding, frozen complete grant
// recipe, connection/receipt identity and current authorization generation;
// reject observed cancellation, revocation, expiry or any earlier claim.
//
// Claim executes with the store transaction lock already held. It may take only
// a short owner lock, performs no I/O, and must never acquire ConfigLock again.
// Cancellation observed after Claim does not undo it or reopen the receipt.
// Settle runs after Transact has returned and released the store lock. It must
// be bounded, idempotent, perform no I/O and permanently retire the receipt on
// every outcome. Uncertain means reconciliation is required, never pending.
type ConsumeLease interface {
	Claim(context.Context, ChannelBinding, addressbook.SignedRecord, time.Time) error
	Settle(ConsumeOutcome)
}

// MembershipIssuer returns a validated signed grant without publishing or
// persisting it. The enclosing protected transaction owns its publication.
// Prepare must dry-run membership.Apply against the transaction's current
// snapshot, and must not reacquire the store lock or perform network I/O.
type MembershipIssuer interface {
	Prepare(context.Context, VerifiedInvite, ChannelBinding, time.Time) (addressbook.SignedRecord, error)
}
type Receipt struct {
	Key              InviteKey          `json:"key"`
	InviteDigest     addressbook.Digest `json:"invite_digest"`
	MembershipDigest addressbook.Digest `json:"membership_digest"`
	State            string             `json:"state"`
}
