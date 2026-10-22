// Package realmdir is the realm directory of one tree (12 §2-§7): the signed
// records each node publishes about itself, the realm-level records written
// by key holders, the rules that admit them, the view formula that decides
// which records flow where, and the locally derived events.
//
// A Directory belongs to one tree and is keyed by this node's realm in it.
// It holds one addressbook.State per home realm in view, the 11 key-class
// records stored beside them, the carried realm-level values and the event
// log. It is an immutable value: every change returns a new Directory, which
// the caller persists in the RealmDirectory statestore object (14 §10).
//
// Admission (12 §3.2): every record is signed by its author's identity. A
// record whose home realm key this node holds must carry a MAC under that
// realm's current directory key. A record of a realm whose key this node does
// not hold (an ancestor or a sibling) is accepted on its signature only when
// it came from a peer holding this node's realm key; see Source.
//
// Which realms are in view, and every tier, comes from realm.Evaluate on the
// tree built from the directory's own child links; this package does not
// decide tiers itself.
package realmdir

import (
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

var (
	// ErrInvalid reports a malformed argument or directory document.
	ErrInvalid = errors.New("realmdir: invalid directory input")
	// ErrForbidden reports a principal that may not use the requested
	// directory service (12 §5.4, §10.2). It never says why.
	ErrForbidden = errors.New("realmdir: not permitted")
	// ErrNotHeld reports a write to a realm whose key this node lacks.
	ErrNotHeld = errors.New("realmdir: realm key is not held")
	// ErrLimit reports a directory limit (12 §6.2).
	ErrLimit = errors.New("realmdir: directory limit exceeded")
)

// Default record lifetimes and refresh intervals (12 §2.1).
const (
	ProfileLifetime  = 24 * time.Hour
	ProfileRefresh   = 12 * time.Hour
	PresenceLifetime = 5 * time.Minute
	PresenceRefresh  = 2 * time.Minute
	LocatorLifetime  = 24 * time.Hour
	LocatorRefresh   = 12 * time.Hour
	RealmLifetime    = 24 * time.Hour
	RealmRefresh     = 12 * time.Hour
)

// Directory limits (12 §6.2).
const (
	// MaxBundleBytes bounds one sync batch.
	MaxBundleBytes = 1 << 20
	// MaxEventsPerRealm bounds the local event log of one realm.
	MaxEventsPerRealm = 64
	// MaxKeyRecordsPerRealm bounds the key-class records kept per realm.
	MaxKeyRecordsPerRealm = 64
	// MaxKeyRecordBytes bounds one key-class record.
	MaxKeyRecordBytes = 1 << 20
)

func lifetime(kind addressbook.Kind) time.Duration {
	switch kind {
	case addressbook.MemberProfile:
		return ProfileLifetime
	case addressbook.MemberPresence:
		return PresenceLifetime
	case addressbook.InboundLocator:
		return LocatorLifetime
	default:
		return RealmLifetime
	}
}

// Keys is the trusted key state the directory reads, backed by the realm
// state machine and the keyring.
type Keys interface {
	// DirectoryKey returns directory_key(id, e) at id's current epoch when
	// this node holds id's key: its own realm and the descendants it
	// recognises. ok is false for every other realm.
	DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool)
	// BaseRoster returns the roster the last accepted rotation fixed for
	// id's current epoch (11 §10.5 rule 3), or nil before the first
	// rotation. Nodes that later publish a profile under the current epoch's
	// MAC join on top of it (12 §3.3).
	BaseRoster(id realm.RealmID) []identity.NodeID
}

// Evaluator is the tier decision. Production code passes nil, which selects
// realm.Evaluate, the single evaluator of 10 §4.2.
type Evaluator func(self, target realm.RealmID, tree realm.TreeSnapshot) realm.Decision

// Env is what a directory operation reads besides the directory itself.
type Env struct {
	Keys     Keys
	Evaluate Evaluator
	Now      time.Time
}

func (e Env) evaluate() Evaluator {
	if e.Evaluate != nil {
		return e.Evaluate
	}
	return realm.Evaluate
}

func (e Env) valid() bool { return e.Keys != nil && e.Now.Unix() > 0 }
