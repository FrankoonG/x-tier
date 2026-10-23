package realmkey

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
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
	// keyringVersion is the version of the ExportSecret document.
	keyringVersion = 1
	// MaxKeyRingSize bounds the document ImportKeyRing accepts.
	MaxKeyRingSize = 4 << 20
)

var (
	// ErrStaleEpoch reports an Install or ReplaceCurrent that would not
	// move the realm forward, or a key already used at another epoch.
	ErrStaleEpoch = errors.New("realmkey: epoch is not the next one for this realm")
	// ErrStaleGrant reports an InstallGrant older than the grant held for
	// the same ancestor and grantee, or a different grant at the same epochs.
	ErrStaleGrant = errors.New("realmkey: grant is older than or conflicts with the one held")
	// ErrInvalidKeyRing reports an exported keyring that does not parse. It
	// never carries key text.
	ErrInvalidKeyRing = errors.New("realmkey: invalid keyring document")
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

// Realms lists the realms whose keys the ring holds, sorted.
func (r *KeyRing) Realms() []realm.RealmID {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]realm.RealmID, 0, len(r.realms))
	for id := range r.realms {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Current returns the newest key held for id.
func (r *KeyRing) Current(id realm.RealmID) (EpochKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	epochs := r.realms[id]
	if len(epochs) == 0 {
		return EpochKey{}, false
	}
	return epochs[0], true
}

// At returns the key of id at epoch, current or still inside the window.
func (r *KeyRing) At(id realm.RealmID, epoch realm.Epoch) (EpochKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, held := range r.realms[id] {
		if held.Epoch == epoch {
			return held, true
		}
	}
	return EpochKey{}, false
}

// Epochs returns every key held for id, newest first: the current epoch and
// the superseded ones still inside the catch-up window. The compiler uses it
// to emit the stale accounts of 12 §9.1 (old realm accounts, and old grant
// accounts of each recognised descendant's past epochs).
func (r *KeyRing) Epochs(id realm.RealmID) []EpochKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]EpochKey(nil), r.realms[id]...)
}

// Install records the key of id at epoch, superseding the current one at
// time at. It refuses an epoch not newer than the current one; restoring an
// older epoch goes through ImportKeyRing and leaves the realm behind. It may
// skip epochs (a node joining by token starts at the token's epoch); whether
// a delivered epoch is exactly the next one is the state machine's check
// (11 §10.3). A key already held for id at any epoch is refused: rotation
// always draws a fresh key (11 §3.1), so a repeated key means a replay.
// Grants are left alone: an older grant is still what a lagging node uses to
// reach catch-up.
func (r *KeyRing) Install(id realm.RealmID, epoch realm.Epoch, key Key, at time.Time) error {
	if err := validEpochKey(id, epoch, key); err != nil {
		return err
	}
	if at.IsZero() {
		return fmt.Errorf("realmkey: install time is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	held := r.realms[id]
	if len(held) > 0 && epoch <= held[0].Epoch {
		return ErrStaleEpoch
	}
	if heldKey(held, key) {
		return ErrStaleEpoch
	}
	next := make([]EpochKey, 0, len(held)+1)
	next = append(next, EpochKey{Realm: id, Epoch: epoch, Key: key})
	for index, old := range held {
		if index == 0 {
			old.SupersededAt = at
		}
		next = append(next, old)
	}
	if r.realms == nil {
		r.realms = make(map[realm.RealmID][]EpochKey)
	}
	r.realms[id] = next
	return nil
}

// ReplaceCurrent swaps the key of id's current epoch for the one chosen by
// concurrent-rotation resolution (11 §10.5 rule 6), when this node had
// already moved to that epoch on a record that lost. It refuses any epoch
// other than the current one, so it cannot roll an epoch back or skip one,
// and a key already held at another epoch. Grants that came from the
// replaced key are dropped: those issued by id at that epoch, and those to id
// at that epoch, which were unwrapped with a root of the losing key and must
// be fetched again.
func (r *KeyRing) ReplaceCurrent(id realm.RealmID, epoch realm.Epoch, key Key) error {
	if err := validEpochKey(id, epoch, key); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	held := r.realms[id]
	if len(held) == 0 || held[0].Epoch != epoch {
		return ErrStaleEpoch
	}
	if held[0].Key.Equal(key) {
		return nil
	}
	if heldKey(held[1:], key) {
		return ErrStaleEpoch
	}
	next := append([]EpochKey(nil), held...)
	next[0].Key = key
	r.realms[id] = next
	for pair, grant := range r.grants {
		if (grant.ancestor == id && grant.ancestorEpoch == epoch) || (grant.grantee == id && grant.granteeEpoch == epoch) {
			delete(r.grants, pair)
		}
	}
	return nil
}

func validEpochKey(id realm.RealmID, epoch realm.Epoch, key Key) error {
	if _, err := realmIDBytes(id); err != nil {
		return err
	}
	if epoch < realm.FirstEpoch {
		return errInvalidEpoch
	}
	if key.IsZero() {
		return ErrInvalidKey
	}
	return nil
}

func heldKey(held []EpochKey, key Key) bool {
	for _, old := range held {
		if old.Key.Equal(key) {
			return true
		}
	}
	return false
}

// Grant returns the newest unwrapped forward grant from ancestor to grantee.
func (r *KeyRing) Grant(ancestor, grantee realm.RealmID) (Grant, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	grant, ok := r.grants[grantKey{ancestor, grantee}]
	return grant, ok
}

// Grants returns every unwrapped forward grant held, ordered by ancestor
// then grantee. Like the keys, they stay in their redacting carriers.
func (r *KeyRing) Grants() []Grant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Grant, 0, len(r.grants))
	for _, grant := range r.grants {
		out = append(out, grant)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ancestor != out[j].ancestor {
			return out[i].ancestor < out[j].ancestor
		}
		return out[i].grantee < out[j].grantee
	})
	return out
}

// InstallGrant records an unwrapped forward grant, replacing an older one for
// the same ancestor and grantee. Older means neither epoch is newer and one
// is older; a grant with one epoch newer and the other older, or a different
// grant at the same epochs, is refused with ErrStaleGrant. Installing the
// grant already held is a no-op.
func (r *KeyRing) InstallGrant(grant Grant) error {
	if grant.IsZero() || grant.ancestor == grant.grantee {
		return ErrInvalidKey
	}
	if _, err := realmIDBytes(grant.ancestor); err != nil {
		return err
	}
	if _, err := realmIDBytes(grant.grantee); err != nil {
		return err
	}
	if grant.ancestorEpoch < realm.FirstEpoch || grant.granteeEpoch < realm.FirstEpoch {
		return errInvalidEpoch
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	pair := grantKey{grant.ancestor, grant.grantee}
	if held, ok := r.grants[pair]; ok {
		switch {
		case held.Equal(grant):
			return nil
		case grant.ancestorEpoch < held.ancestorEpoch || grant.granteeEpoch < held.granteeEpoch:
			return ErrStaleGrant
		case grant.ancestorEpoch == held.ancestorEpoch && grant.granteeEpoch == held.granteeEpoch:
			return ErrStaleGrant
		}
	}
	if r.grants == nil {
		r.grants = make(map[grantKey]Grant)
	}
	r.grants[pair] = grant
	return nil
}

// ForgetGrant drops the grant from ancestor to grantee, if held: the
// ancestor no longer recognises the grantee (a last layer between them, a
// release or a detach), so the grant opens nothing any more.
func (r *KeyRing) ForgetGrant(ancestor, grantee realm.RealmID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.grants, grantKey{ancestor, grantee})
}

// ReplaceAll makes r hold exactly what src holds, in place, so every holder
// of r sees the change. The realm store uses it when it reloads the
// committed keyring after a failed commit: a fresh ring would leave the
// inbound compiler on the old one, still serving keys the store has rolled
// back and missing every later rotation. src must not be used afterwards.
func (r *KeyRing) ReplaceAll(src *KeyRing) {
	if r == src {
		return
	}
	var realms map[realm.RealmID][]EpochKey
	var grants map[grantKey]Grant
	if src != nil {
		src.mu.Lock()
		realms, grants = src.realms, src.grants
		src.realms, src.grants = nil, nil
		src.mu.Unlock()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.realms, r.grants = realms, grants
}

// Forget drops every key of id and every grant to or from it (leave, kicked,
// released, last-layer cut).
func (r *KeyRing) Forget(id realm.RealmID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.realms, id)
	for pair := range r.grants {
		if pair.ancestor == id || pair.grantee == id {
			delete(r.grants, pair)
		}
	}
}

// Prune drops superseded keys outside CatchupWindow or CatchupEpochs at now.
// The current key of a realm is never pruned.
func (r *KeyRing) Prune(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, held := range r.realms {
		if len(held) == 0 {
			delete(r.realms, id)
			continue
		}
		kept := held[:1:1]
		for index, old := range held[1:] {
			if index < CatchupEpochs && now.Sub(old.SupersededAt) <= CatchupWindow {
				kept = append(kept, old)
			}
		}
		r.realms[id] = kept
	}
}

// The ExportSecret document. Keys and grants are unpadded base64url; realms
// and grants are sorted so the same ring always exports the same bytes.
type keyringWire struct {
	Version int               `json:"version"`
	Realms  []keyringRealm    `json:"realms"`
	Grants  []keyringGrantDoc `json:"grants"`
}

type keyringRealm struct {
	Realm  string         `json:"realm"`
	Epochs []keyringEpoch `json:"epochs"`
}

type keyringEpoch struct {
	Epoch        uint64     `json:"epoch"`
	Key          string     `json:"key"`
	SupersededAt *time.Time `json:"superseded_at,omitempty"`
}

type keyringGrantDoc struct {
	Ancestor      string `json:"ancestor"`
	AncestorEpoch uint64 `json:"ancestor_epoch"`
	Grantee       string `json:"grantee"`
	GranteeEpoch  uint64 `json:"grantee_epoch"`
	Grant         string `json:"grant"`
}

// ExportSecret serializes the ring for the RealmKeyring statestore object
// and the encrypted backup only. It is a reviewed exit point: the result
// holds every key in plain form and must go nowhere else.
func (r *KeyRing) ExportSecret() ([]byte, error) {
	r.mu.RLock()
	wire := keyringWire{Version: keyringVersion, Realms: []keyringRealm{}, Grants: []keyringGrantDoc{}}
	for id, held := range r.realms {
		doc := keyringRealm{Realm: string(id)}
		for _, epoch := range held {
			entry := keyringEpoch{Epoch: uint64(epoch.Epoch), Key: base64.RawURLEncoding.EncodeToString(epoch.Key.value.bytes())}
			if !epoch.SupersededAt.IsZero() {
				at := epoch.SupersededAt.UTC()
				entry.SupersededAt = &at
			}
			doc.Epochs = append(doc.Epochs, entry)
		}
		wire.Realms = append(wire.Realms, doc)
	}
	for _, grant := range r.grants {
		wire.Grants = append(wire.Grants, keyringGrantDoc{
			Ancestor: string(grant.ancestor), AncestorEpoch: uint64(grant.ancestorEpoch),
			Grantee: string(grant.grantee), GranteeEpoch: uint64(grant.granteeEpoch),
			Grant: base64.RawURLEncoding.EncodeToString(grant.value.bytes()),
		})
	}
	r.mu.RUnlock()
	sort.Slice(wire.Realms, func(i, j int) bool { return wire.Realms[i].Realm < wire.Realms[j].Realm })
	sort.Slice(wire.Grants, func(i, j int) bool {
		if wire.Grants[i].Ancestor != wire.Grants[j].Ancestor {
			return wire.Grants[i].Ancestor < wire.Grants[j].Ancestor
		}
		return wire.Grants[i].Grantee < wire.Grants[j].Grantee
	})
	out, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("realmkey: export keyring")
	}
	return out, nil
}

// ImportKeyRing parses bytes written by ExportSecret. It accepts only a
// well-formed ring: known fields, canonical realm IDs, keys of the right
// size, strictly decreasing epochs per realm with only the newest current,
// no repeated key within a realm and no duplicate realm or grant pair.
// Errors wrap ErrInvalidKeyRing and name no key material.
func ImportKeyRing(data []byte) (*KeyRing, error) {
	if len(data) == 0 || len(data) > MaxKeyRingSize {
		return nil, ErrInvalidKeyRing
	}
	var wire keyringWire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return nil, ErrInvalidKeyRing
	}
	if wire.Version != keyringVersion {
		return nil, fmt.Errorf("%w: version", ErrInvalidKeyRing)
	}
	ring := &KeyRing{realms: make(map[realm.RealmID][]EpochKey), grants: make(map[grantKey]Grant)}
	for index, doc := range wire.Realms {
		id := realm.RealmID(doc.Realm)
		if _, err := realmIDBytes(id); err != nil {
			return nil, fmt.Errorf("%w: realms[%d].realm", ErrInvalidKeyRing, index)
		}
		if _, duplicate := ring.realms[id]; duplicate || len(doc.Epochs) == 0 {
			return nil, fmt.Errorf("%w: realms[%d]", ErrInvalidKeyRing, index)
		}
		held := make([]EpochKey, 0, len(doc.Epochs))
		for position, entry := range doc.Epochs {
			field := fmt.Sprintf("realms[%d].epochs[%d]", index, position)
			key, err := decodeSecret(entry.Key)
			if err != nil {
				return nil, fmt.Errorf("%w: %s.key", ErrInvalidKeyRing, field)
			}
			epoch := realm.Epoch(entry.Epoch)
			current := position == 0
			if epoch < realm.FirstEpoch || (!current && epoch >= held[position-1].Epoch) ||
				current != (entry.SupersededAt == nil) || heldKey(held, key) {
				return nil, fmt.Errorf("%w: %s", ErrInvalidKeyRing, field)
			}
			item := EpochKey{Realm: id, Epoch: epoch, Key: key}
			if entry.SupersededAt != nil {
				if entry.SupersededAt.IsZero() {
					return nil, fmt.Errorf("%w: %s.superseded_at", ErrInvalidKeyRing, field)
				}
				item.SupersededAt = *entry.SupersededAt
			}
			held = append(held, item)
		}
		ring.realms[id] = held
	}
	for index, doc := range wire.Grants {
		field := fmt.Sprintf("grants[%d]", index)
		key, err := decodeSecret(doc.Grant)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.grant", ErrInvalidKeyRing, field)
		}
		grant := Grant{
			ancestor: realm.RealmID(doc.Ancestor), ancestorEpoch: realm.Epoch(doc.AncestorEpoch),
			grantee: realm.RealmID(doc.Grantee), granteeEpoch: realm.Epoch(doc.GranteeEpoch),
			value: key.value,
		}
		pair := grantKey{grant.ancestor, grant.grantee}
		if _, duplicate := ring.grants[pair]; duplicate {
			return nil, fmt.Errorf("%w: %s", ErrInvalidKeyRing, field)
		}
		if err := ring.InstallGrant(grant); err != nil {
			return nil, fmt.Errorf("%w: %s", ErrInvalidKeyRing, field)
		}
	}
	return ring, nil
}

func decodeSecret(text string) (Key, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	defer clear(raw)
	if err != nil {
		return Key{}, ErrInvalidKey
	}
	return NewKey(raw)
}

func (*KeyRing) String() string                 { return "[REDACTED realm keyring]" }
func (*KeyRing) GoString() string               { return "realmkey.KeyRing{[REDACTED]}" }
func (r *KeyRing) Format(f fmt.State, _ rune)   { redactedFormat(f, r.String()) }
func (*KeyRing) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (*KeyRing) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (*KeyRing) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*KeyRing) UnmarshalJSON([]byte) error     { return ErrSecretExport }
