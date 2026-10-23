package configops

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
)

// RealmRuntime is the daemon's realm service as the control surface uses it
// (14 WP2.6 implements it on the daemon's status provider). The operations in
// this package validate requests, compute previews and shape every answer;
// the runtime only performs what needs the realm channel or the node's state:
// creating, joining (it syncs with a seed member first), delivering rotation
// and leave records, and recompiling inbound accounts afterwards.
//
// No method returns key material except ExportToken, whose text is the realm
// key by design (11 §11.1) and goes only to the token route's response or the
// CLI's stdout or 0600 file.
type RealmRuntime interface {
	// RealmState is the realm state machine; the control surface only
	// reads it.
	RealmState() RealmState
	// RealmDirectory returns the directory view of a tree this node is a
	// current member of; ok is false when none is available yet.
	RealmDirectory(tree realm.TreeID) (view realmdir.View, ok bool)
	// NodeAccounts lists the node accounts compiled on this node's node and
	// both inbounds (12 §9.1), without any credential.
	NodeAccounts() []NodeAccount

	// CreateRealm makes a realm with this node as its only member.
	CreateRealm(ctx context.Context, name string) (realmstate.RealmInfo, error)
	// RenameRealm publishes a new display name (realm_info).
	RenameRealm(ctx context.Context, id realm.RealmID, name string) error
	// ExportToken encodes the realm's join token with seed members taken
	// from the directory.
	ExportToken(ctx context.Context, id realm.RealmID) (realmkey.TokenText, error)
	// PreviewJoin syncs with a seed member and reports what joining would
	// do without changing anything (realmstate.Store.PrepareJoin).
	PreviewJoin(ctx context.Context, token realmkey.JoinToken) (realmstate.JoinPreview, error)
	// JoinRealm syncs with a seed member, joins and publishes this node's
	// member profile.
	JoinRealm(ctx context.Context, token realmkey.JoinToken) (realmstate.RealmInfo, error)
	// LeaveRealm leaves (realmstate.Store.Leave) and delivers the signed
	// leave request to a reachable member, which rotates.
	LeaveRealm(ctx context.Context, id realm.RealmID, force bool) (LeaveOutcome, error)
	// KickMembers rotates the realm without nodes and pushes the record to
	// every reachable key holder at once.
	KickMembers(ctx context.Context, id realm.RealmID, nodes []identity.NodeID) (RotationOutcome, error)
	// RotateRealm resets the realm key without removing anyone (10 T1).
	RotateRealm(ctx context.Context, id realm.RealmID) (RotationOutcome, error)
}

// RealmState is the read side of realmstate.Store the control surface uses.
type RealmState interface {
	Realms() []realmstate.RealmInfo
	Realm(id realm.RealmID) (realmstate.RealmInfo, bool)
	Members(id realm.RealmID) ([]realmstate.MemberInfo, error)
	Events(id realm.RealmID) ([]realmstate.Event, error)
}

var _ RealmState = (*realmstate.Store)(nil)

// RealmLinkObserver is implemented by a runtime that samples how this node
// reaches other nodes directly (16 §3.3 "链路", §4.7): health and latency of
// a connection to each member's published inbound. Without it, or a way
// from a RealmWayObserver, every link reads "unobserved", as does a node
// not sampled yet.
type RealmLinkObserver interface {
	RealmLinks() map[identity.NodeID]LinkView
}

// RealmWayObserver is implemented by a runtime that decides how this node
// reaches the targets of its routes (the transit planner, 13 §4), per tree:
// a node in two of this node's trees is reached apart in each. A decided
// way takes the place of the direct sample; a direct way keeps the
// sample's health and latency.
type RealmWayObserver interface {
	RealmWays() map[realm.TreeID]map[identity.NodeID]LinkView
}

// NodeAccount is one compiled node account: which inbound carries it, which
// principal it admits and whether it is live. It never holds the credential.
type NodeAccount struct {
	InboundID string
	Protocol  string
	Class     realm.PrincipalClass
	Realm     realm.RealmID
	Epoch     realm.Epoch
	// Grantee and GranteeEpoch are set on grant accounts (M3).
	Grantee      realm.RealmID
	GranteeEpoch realm.Epoch
	// State is AccountActive, AccountPending or AccountFailed.
	State string
	// RestartsOnRotation is true when the inbound's protocol cannot swap
	// accounts in place, so a rotation restarts its listener (12 §12.3).
	RestartsOnRotation bool
}

// Node account states (16 §3.6).
const (
	AccountActive  = "active"
	AccountPending = "pending"
	AccountFailed  = "failed"
)

// LeaveOutcome reports what LeaveRealm did.
type LeaveOutcome struct {
	// Removed: the local record and keys are gone.
	Removed bool
	// RequestDelivered: a member received the leave request and rotates.
	RequestDelivered bool
}

// RotationOutcome reports a rotation this node wrote.
type RotationOutcome struct {
	FromEpoch realm.Epoch
	ToEpoch   realm.Epoch
	// Delivered counts the key holders the record reached at once;
	// Pending the ones that will catch up by pulling (11 §10.6).
	Delivered int
	Pending   int
}

// Errors a RealmRuntime wraps so the control surface can name them.
var (
	// ErrRealmUnavailable: the daemon has no realm service (no identity
	// yet, or not the owning daemon).
	ErrRealmUnavailable = errors.New("configops: realm service unavailable")
	// ErrSeedUnreachable: no seed member of a token answered.
	ErrSeedUnreachable = errors.New("configops: no seed member of the token is reachable")
	// ErrNoMemberReachable: a leave request could not reach any member;
	// only a forced, local leave is possible (11 K5).
	ErrNoMemberReachable = errors.New("configops: no member of the realm is reachable")
	// ErrRealmOutcomeUnknown: the operation may have taken effect (for
	// example the state committed but its reconciliation did not answer);
	// read the realm back before retrying.
	ErrRealmOutcomeUnknown = errors.New("configops: realm operation outcome unknown")
	// ErrNoSeedInbound: this node has no node inbound a join token can
	// describe (raw TCP with TLS or REALITY, or Hysteria2), so it cannot
	// hand out a token.
	ErrNoSeedInbound = errors.New("configops: no node inbound can seed a join token")
	// ErrSyncBusy: the seed members reached refused the sync because this
	// node asked them too often from its address (the summary rate, 12
	// §6.2). Nothing changed; the same request succeeds after the wait the
	// runtime names in the error text (at most realmsync.SummaryInterval).
	ErrSyncBusy = errors.New("configops: the seed member is limiting sync requests from this node")
)

// Realm error codes (14 WP2.7: the realm. namespace, never domain.request_*).
const (
	CodeRealmUnavailable         = "realm.unavailable"
	CodeRealmRequestInvalid      = "realm.request_invalid"
	CodeRealmNameInvalid         = "realm.name_invalid"
	CodeRealmUnknown             = "realm.unknown"
	CodeRealmNotMember           = "realm.not_member"
	CodeRealmKicked              = "realm.kicked"
	CodeRealmEpochBehind         = "realm.epoch_behind"
	CodeRealmAlreadyMember       = "realm.already_member"
	CodeRealmTreeConflict        = "realm.tree_conflict"
	CodeRealmFull                = "realm.full"
	CodeRealmTokenInvalid        = "realm.token_invalid"
	CodeRealmTokenSuperseded     = "realm.token_superseded"
	CodeRealmMemberUnknown       = "realm.member_unknown"
	CodeRealmRecipientUnknown    = "realm.recipient_unknown"
	CodeRealmRotationPending     = "realm.rotation_pending"
	CodeRealmCredentialCollision = "realm.credential_collision"
	CodeRealmSeedUnreachable     = "realm.seed_unreachable"
	CodeRealmNoMemberReachable   = "realm.no_member_reachable"
	CodeRealmLeavePending        = "realm.leave_pending"
	CodeRealmStateCorrupt        = "realm.state_corrupt"
	CodeRealmOutcomeUnknown      = "realm.outcome_unknown"
	CodeRealmNoSeedInbound       = "realm.no_seed_inbound"
	CodeRealmSyncBusy            = "realm.sync_busy"
	CodeRealmNotTopLevel         = "realm.not_top_level"
	CodeRealmNotChild            = "realm.not_child"
	CodeRealmNoParent            = "realm.no_parent"
	CodeRealmTreeCycle           = "realm.tree_cycle"
	CodeRealmTreeInvalid         = "realm.tree_invalid"
	CodeRealmFailed              = "realm.failed"
)

// realmError gives an error its public realm code. Error text is diagnostic;
// the control server answers with the code only.
func realmError(code string, err error) error {
	if err == nil {
		err = errors.New(code)
	}
	return publicerr.Wrap(code, err)
}

// RealmErrorCode maps an error of the realm store or runtime to its code.
func RealmErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrRealmUnavailable):
		return CodeRealmUnavailable
	case errors.Is(err, ErrSeedUnreachable):
		return CodeRealmSeedUnreachable
	case errors.Is(err, ErrNoMemberReachable):
		return CodeRealmNoMemberReachable
	case errors.Is(err, ErrRealmOutcomeUnknown):
		return CodeRealmOutcomeUnknown
	case errors.Is(err, ErrNoSeedInbound):
		return CodeRealmNoSeedInbound
	case errors.Is(err, ErrSyncBusy):
		return CodeRealmSyncBusy
	case errors.Is(err, realmkey.ErrInvalidToken):
		return CodeRealmTokenInvalid
	case errors.Is(err, xraycredential.ErrCredentialCollision):
		return CodeRealmCredentialCollision
	case errors.Is(err, realmstate.ErrUnknownRealm):
		return CodeRealmUnknown
	case errors.Is(err, realmstate.ErrNotMember):
		return CodeRealmNotMember
	case errors.Is(err, realmstate.ErrBehind):
		return CodeRealmEpochBehind
	case errors.Is(err, realmstate.ErrAlreadyMember):
		return CodeRealmAlreadyMember
	case errors.Is(err, realmstate.ErrTreeConflict):
		return CodeRealmTreeConflict
	case errors.Is(err, realmstate.ErrRealmFull):
		return CodeRealmFull
	case errors.Is(err, realmstate.ErrTokenSuperseded):
		return CodeRealmTokenSuperseded
	case errors.Is(err, realmstate.ErrUnknownMember):
		return CodeRealmMemberUnknown
	case errors.Is(err, realmstate.ErrRecipientUnknown):
		return CodeRealmRecipientUnknown
	case errors.Is(err, realmstate.ErrRotationPending):
		return CodeRealmRotationPending
	case errors.Is(err, realmstate.ErrCorruptState):
		return CodeRealmStateCorrupt
	case errors.Is(err, realmstate.ErrNotTopLevel):
		return CodeRealmNotTopLevel
	case errors.Is(err, realmstate.ErrNotChild):
		return CodeRealmNotChild
	case errors.Is(err, realmstate.ErrTopLevel):
		return CodeRealmNoParent
	case errors.Is(err, realmstate.ErrTreeCycle):
		return CodeRealmTreeCycle
	case errors.Is(err, realm.ErrInvalidTree):
		return CodeRealmTreeInvalid
	case errors.Is(err, realmstate.ErrInvalidArgument):
		return CodeRealmRequestInvalid
	}
	return publicerr.Code(err, CodeRealmFailed)
}

// classify wraps a store or runtime error with its realm code.
func classify(err error) error {
	if err == nil {
		return nil
	}
	return realmError(RealmErrorCode(err), err)
}

// ParseRealmID reads a realm ID from a request.
func ParseRealmID(text string) (realm.RealmID, error) {
	id, err := realm.ParseRealmID(text)
	if err != nil || !id.Valid() {
		return "", realmError(CodeRealmRequestInvalid, errors.New("a valid realm ID is required"))
	}
	return id, nil
}

// ValidRealmName applies the display-name rule of the realm store
// (realmstate.MaxNameBytes, UTF-8, no control characters) for previews.
func ValidRealmName(name string) error {
	if name == "" || len(name) > realmstate.MaxNameBytes || !utf8.ValidString(name) {
		return realmError(CodeRealmNameInvalid, fmt.Errorf("a realm name is 1 to %d bytes of UTF-8", realmstate.MaxNameBytes))
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return realmError(CodeRealmNameInvalid, errors.New("a realm name has no control characters"))
		}
	}
	return nil
}

// parseKickTargets reads, deduplicates and bounds the nodes of a kick.
func parseKickTargets(nodes []string) ([]identity.NodeID, error) {
	if len(nodes) == 0 || len(nodes) > realm.MaxRealmMembers {
		return nil, realmError(CodeRealmRequestInvalid, fmt.Errorf("a kick names 1 to %d nodes", realm.MaxRealmMembers))
	}
	out := make([]identity.NodeID, 0, len(nodes))
	for _, text := range nodes {
		id, err := identity.ParseNodeID(text)
		if err != nil {
			return nil, realmError(CodeRealmRequestInvalid, errors.New("a kick names nodes by NodeID"))
		}
		out = append(out, id)
	}
	slices.Sort(out)
	if len(slices.Compact(slices.Clone(out))) != len(out) {
		return nil, realmError(CodeRealmRequestInvalid, errors.New("a kick names each node once"))
	}
	return out, nil
}

// requireRuntime fails closed when the daemon has no realm service.
func requireRuntime(runtime RealmRuntime) error {
	if runtime == nil || runtime.RealmState() == nil {
		return realmError(CodeRealmUnavailable, ErrRealmUnavailable)
	}
	return nil
}

// actingRealm returns the summary of a realm this node may act for: held,
// current and caught up (11 §10.6: a behind node acts only after catching
// up). memberOnly refuses a realm held as an ancestor (M3): an ancestor acts
// like a member (10 §4.3) except for what only a member does, leaving and
// handing out its own token.
func actingRealm(state RealmState, id realm.RealmID, memberOnly bool) (realmstate.RealmInfo, error) {
	info, ok := state.Realm(id)
	if !ok {
		return info, realmError(CodeRealmUnknown, realmstate.ErrUnknownRealm)
	}
	switch info.Status {
	case realmstate.StatusKicked:
		return info, realmError(CodeRealmKicked, errors.New("this node was removed from the realm"))
	case realmstate.StatusLeft:
		return info, realmError(CodeRealmNotMember, realmstate.ErrNotMember)
	case realmstate.StatusBehind:
		return info, realmError(CodeRealmEpochBehind, realmstate.ErrBehind)
	}
	if memberOnly && info.Role != realmstate.RoleMember {
		return info, realmError(CodeRealmNotMember, errors.New("this node holds the key as an ancestor, not as a member"))
	}
	if info.Leaving {
		return info, realmError(CodeRealmLeavePending, errors.New("this node is leaving the realm"))
	}
	return info, nil
}
