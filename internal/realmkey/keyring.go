package realmkey

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

const (
	// CatchupWindow is how long a superseded epoch's key is kept so stale
	// accounts can still reach catchup (11 §10.6).
	CatchupWindow = 30 * 24 * time.Hour
	// CatchupEpochs is how many superseded epochs are kept at most; whichever
	// of CatchupWindow and CatchupEpochs is reached first prunes a key.
	CatchupEpochs = 16
)

// EpochKey is one realm key at one epoch as held in the keyring.
type EpochKey struct {
	Realm realm.RealmID
	Epoch realm.Epoch
	Key   Key
	// SupersededAt is when a newer epoch replaced this one; zero while the
	// epoch is current. It drives catch-up retention.
	SupersededAt time.Time
}

// KeyRing is the in-memory form of the RealmKeyring statestore object
// (14 §10, 11 §13.1): for each realm held, the current key and the superseded
// keys still inside the catch-up window, covering this node's own realms and
// the recognised descendants it holds, plus unwrapped forward grants. It is
// safe for concurrent use.
type KeyRing struct {
	mu     sync.RWMutex
	realms map[realm.RealmID][]EpochKey
	grants map[grantKey]Grant
}

type grantKey struct{ ancestor, grantee realm.RealmID }

// NewKeyRing returns an empty keyring.
func NewKeyRing() *KeyRing { return &KeyRing{} }

// Realms lists the realms whose keys the ring holds.
func (r *KeyRing) Realms() []realm.RealmID { return nil }

// Current returns the newest key held for id.
func (r *KeyRing) Current(id realm.RealmID) (EpochKey, bool) { return EpochKey{}, false }

// At returns the key of id at epoch, current or still inside the window.
func (r *KeyRing) At(id realm.RealmID, epoch realm.Epoch) (EpochKey, bool) {
	return EpochKey{}, false
}

// Epochs returns every key held for id, newest first: the current epoch and
// the superseded ones still inside the catch-up window. The compiler uses it
// to emit the stale accounts of 12 §9.1 (old realm accounts, and old grant
// accounts of each recognised descendant's past epochs).
func (r *KeyRing) Epochs(id realm.RealmID) []EpochKey { return nil }

// Install records the key of id at epoch, superseding the current one at
// time at. It refuses an epoch not newer than the current one; restoring an
// older epoch goes through ImportKeyRing and leaves the realm behind.
func (r *KeyRing) Install(id realm.RealmID, epoch realm.Epoch, key Key, at time.Time) error {
	return errors.ErrUnsupported
}

// ReplaceCurrent swaps the key of id's current epoch for the one chosen by
// concurrent-rotation resolution (11 §10.5 rule 6), when this node had
// already moved to that epoch on a record that lost. It refuses any epoch
// other than the current one, so it cannot roll an epoch back or skip one.
// Grants derived from the replaced key become invalid and are dropped.
func (r *KeyRing) ReplaceCurrent(id realm.RealmID, epoch realm.Epoch, key Key) error {
	return errors.ErrUnsupported
}

// Grant returns the newest unwrapped forward grant from ancestor to grantee.
func (r *KeyRing) Grant(ancestor, grantee realm.RealmID) (Grant, bool) { return Grant{}, false }

// InstallGrant records an unwrapped forward grant, replacing an older one for
// the same ancestor and grantee.
func (r *KeyRing) InstallGrant(grant Grant) error { return errors.ErrUnsupported }

// Forget drops every key of id and every grant to or from it (leave, kicked,
// released, last-layer cut).
func (r *KeyRing) Forget(id realm.RealmID) {}

// Prune drops superseded keys outside CatchupWindow or CatchupEpochs at now.
func (r *KeyRing) Prune(now time.Time) {}

// ExportSecret serializes the ring for the RealmKeyring statestore object
// and the encrypted backup only. It is a reviewed exit point.
func (r *KeyRing) ExportSecret() ([]byte, error) { return nil, errors.ErrUnsupported }

// ImportKeyRing parses bytes written by ExportSecret.
func ImportKeyRing(data []byte) (*KeyRing, error) { return nil, errors.ErrUnsupported }

func (*KeyRing) String() string                 { return "[REDACTED realm keyring]" }
func (*KeyRing) GoString() string               { return "realmkey.KeyRing{[REDACTED]}" }
func (r *KeyRing) Format(f fmt.State, _ rune)   { redactedFormat(f, r.String()) }
func (*KeyRing) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (*KeyRing) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (*KeyRing) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*KeyRing) UnmarshalJSON([]byte) error     { return ErrSecretExport }
