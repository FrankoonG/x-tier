// Package realmstate is the realm state machine (14 WP2.2): which realms this
// node holds keys for, at which epoch, with which roster, and how that changes
// on create, join, leave, kick, reset and on rotations written elsewhere,
// including concurrent rotations (11 §10.5) and catching up after missing
// some (11 §10.6).
//
// Keys live in the realmkey keyring (RealmKeyring object); everything else is
// a non-secret ledger kept in the RealmDirectory object next to the directory
// engine state. Neither object goes anywhere else. The store does no I/O
// besides those two objects: the realm channel (WP2.6) carries records and
// leave requests, and the directory reports members it has verified.
//
// Ordering keeps the two objects consistent across crashes. Creating and
// joining commit the keyring first: a key without a ledger entry is dropped on
// the next start. Rotations commit the ledger first: the rotation record in it
// carries this node's sealed copy of the new key, so a key missing from the
// keyring is recovered from the record on the next start.
package realmstate

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var (
	ErrUnknownRealm     = errors.New("realmstate: unknown realm")
	ErrNotMember        = errors.New("realmstate: this node no longer holds the realm's key")
	ErrBehind           = errors.New("realmstate: realm is behind; catch up first")
	ErrAlreadyMember    = errors.New("realmstate: already a member of the realm")
	ErrTreeConflict     = errors.New("realmstate: already in another realm of the same tree")
	ErrRealmFull        = errors.New("realmstate: realm member limit reached")
	ErrTokenSuperseded  = errors.New("realmstate: the realm has rotated since the token was made")
	ErrUnknownMember    = errors.New("realmstate: node is not a member of the realm")
	ErrRecipientUnknown = errors.New("realmstate: a key holder has no known recipient key")
	ErrRejected         = errors.New("realmstate: rotation record rejected")
	ErrLateFork         = errors.New("realmstate: concurrent rotation arrived after the fork window")
	ErrStaleRecord      = errors.New("realmstate: rotation record is older than this node's history")
	ErrCatchupSources   = errors.New("realmstate: catch-up needs the chain from two former members")
	ErrRotationPending  = errors.New("realmstate: a concurrent rotation is still being settled")
	// ErrWriterNotPlaced: a rotation record verified under the realm's key
	// was written by a node the view does not place in any realm yet, so it
	// cannot be checked to be a holder. Right after an adoption the view
	// may not reach the ancestor realm whose member wrote a cascade; the
	// caller keeps the record and offers it again once the view grows.
	ErrWriterNotPlaced = errors.New("realmstate: the rotation's writer is not placed in this node's view yet")
	ErrInvalidArgument = errors.New("realmstate: invalid argument")
)

const (
	// ForkWindow is how long after the first record of an epoch transition
	// concurrent records are still merged (11 §10.5 rule 1, default).
	ForkWindow = 10 * time.Minute
	// MaxNameBytes bounds a realm display name.
	MaxNameBytes = 64
)

// Persistence is the part of statestore.Store the realm store uses.
type Persistence interface {
	ReadRealmObject(statestore.Object) (statestore.RealmObjectState, error)
	CommitRealmObject(statestore.Object, uint64, []byte) (uint64, error)
}

// Config opens a Store.
type Config struct {
	State     Persistence
	Identity  *identity.Identity
	Recipient realmkey.RecipientKey
	// Now defaults to time.Now.
	Now func() time.Time
}

// View is what the directory knows about the tree around a realm: the tree
// snapshot and the recipient keys of the nodes in it. Rotations use it to
// find the ancestor members who hold the key too (10 §3.5, 11 §10.3). With a
// single-layer realm it may be empty.
type View struct {
	Tree       realm.TreeSnapshot
	Recipients map[identity.NodeID]realmkey.RecipientPublicKey
}

// Store is the realm state machine. It is safe for concurrent use.
type Store struct {
	mu                       sync.Mutex
	persist                  Persistence
	node                     *identity.Identity
	keys                     keyBackend
	now                      func() time.Time
	realms                   map[realm.RealmID]*entry
	directory                json.RawMessage
	keyringRev, directoryRev uint64
	loading                  bool
	broken                   error
	// staleSince is when TreeTasks first found a realm's key held by a realm
	// that no longer recognises it; it is kept in memory only.
	staleSince map[realm.RealmID]time.Time
}

// Open loads the realm state, reconciles keyring and ledger after a crash and
// marks every realm behind when either object was restored from a backup.
func Open(config Config) (*Store, error) {
	if config.State == nil || config.Identity == nil {
		return nil, ErrInvalidArgument
	}
	return open(config.State, config.Identity, newRealmkeyBackend(config.Recipient), config.Now)
}

func open(persist Persistence, node *identity.Identity, keys keyBackend, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	store := &Store{persist: persist, node: node, keys: keys, now: now}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.loadLocked(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) self() identity.NodeID { return s.node.NodeID() }

func (s *Store) loadLocked() error {
	s.loading = true
	defer func() { s.loading = false }()
	keyring, err := s.persist.ReadRealmObject(statestore.RealmKeyring)
	if err != nil {
		return err
	}
	defer clear(keyring.Data)
	if err := s.keys.importSecret(keyring.Data); err != nil {
		return fmt.Errorf("%w: keyring", ErrCorruptState)
	}
	directory, err := s.persist.ReadRealmObject(statestore.RealmDirectory)
	if err != nil {
		return err
	}
	realms, records := map[realm.RealmID]*entry{}, json.RawMessage(nil)
	if directory.Data != nil {
		if realms, records, err = decodeDirectory(directory.Data, s.self()); err != nil {
			return err
		}
	}
	s.realms, s.directory = realms, records
	s.keyringRev, s.directoryRev = keyring.Revision, directory.Revision
	restored := keyring.Restored || directory.Restored
	if s.reconcileLocked(restored) || restored {
		return s.commitLocked(true, true, false)
	}
	return nil
}

// reconcileLocked brings the keyring in line with the ledger after a crash
// between the two commits, and reports whether anything changed.
func (s *Store) reconcileLocked(restored bool) bool {
	changed := false
	now := s.now()
	for _, id := range s.keys.realms() {
		if value, known := s.realms[id]; !known || value.KeysDropped {
			s.keys.forget(id)
			changed = true
		}
	}
	for _, value := range s.realms {
		if !value.active() {
			if !value.KeysDropped && !now.Before(value.RemovedAt.Add(ForkWindow)) {
				s.keys.forget(value.ID)
				value.KeysDropped = true
				changed = true
			}
			continue
		}
		if restored {
			value.Status = StatusBehind
			value.event(Event{At: now, Kind: EventRestored, FromEpoch: value.Epoch})
			changed = true
		}
		if s.reconcileKeyLocked(value) {
			changed = true
		}
	}
	return changed
}

func (s *Store) reconcileKeyLocked(value *entry) bool {
	epoch, key, held := s.keys.current(value.ID)
	if held && epoch == value.Epoch {
		if fingerprint, err := s.keys.fingerprint(key, value.ID, epoch); err == nil && fingerprint == value.Fingerprint {
			return false
		}
		if recovered, ok := s.recoverChosenLocked(value, epoch); ok && s.keys.replaceCurrent(value.ID, epoch, recovered) == nil {
			return true
		}
	} else if !held || epoch < value.Epoch {
		if recovered, ok := s.recoverChosenLocked(value, value.Epoch); ok && s.keys.install(value.ID, value.Epoch, recovered, s.now()) == nil {
			return true
		}
		if held && epoch+1 == value.Epoch {
			// The rotation is in the ledger but its key is not: step back to
			// the epoch the keyring holds and catch up from there.
			value.Epoch, value.Members = epoch, value.PrevMembers
			value.Fingerprint, _ = s.keys.fingerprint(key, value.ID, epoch)
		}
	} else {
		value.Epoch = epoch
		value.Fingerprint, _ = s.keys.fingerprint(key, value.ID, epoch)
	}
	value.Status = StatusBehind
	value.event(Event{At: s.now(), Kind: EventSecurity, Code: "keyring_mismatch", FromEpoch: value.Epoch})
	return true
}

// recoverChosenLocked opens this node's copy of the key adopted into epoch.
func (s *Store) recoverChosenLocked(value *entry, epoch realm.Epoch) (keyMaterial, bool) {
	previous := value.level(epoch - 1)
	if previous == nil || previous.Chosen == "" {
		return nil, false
	}
	record, ok := previous.record(previous.Chosen)
	if !ok {
		return nil, false
	}
	key, err := s.openCopyLocked(record)
	return key, err == nil
}

func deliveryContext(record RotationRecord, recipient identity.NodeID) (realmkey.DeliveryContext, error) {
	digest, err := record.Header.HeaderDigest()
	if err != nil {
		return realmkey.DeliveryContext{}, err
	}
	return realmkey.DeliveryContext{Realm: record.Header.Realm, Epoch: record.Header.ToEpoch, Recipient: recipient, HeaderDigest: digest}, nil
}

// openCopyLocked opens this node's sealed copy and checks the fingerprint.
func (s *Store) openCopyLocked(record RotationRecord) (keyMaterial, error) {
	sealed, ok := record.copyFor(s.self())
	if !ok {
		return nil, ErrNotMember
	}
	context, err := deliveryContext(record, s.self())
	if err != nil {
		return nil, err
	}
	key, err := s.keys.open(context, sealed.Sealed)
	if err != nil {
		return nil, err
	}
	fingerprint, err := s.keys.fingerprint(key, record.Header.Realm, record.Header.ToEpoch)
	if err != nil || fingerprint != record.Header.Fingerprint {
		return nil, ErrRejected
	}
	return key, nil
}

// commitLocked writes the ledger and/or the keyring. On failure the store
// reloads both objects so memory never runs ahead of what is on disk.
func (s *Store) commitLocked(ledger, keyring, keyringFirst bool) error {
	writeLedger := func() error {
		data, err := encodeDirectory(s.self(), s.realms, s.directory)
		if err != nil {
			return err
		}
		revision, err := s.persist.CommitRealmObject(statestore.RealmDirectory, s.directoryRev, data)
		if err != nil {
			return err
		}
		s.directoryRev = revision
		return nil
	}
	writeKeyring := func() error {
		data, err := s.keys.exportSecret()
		if err != nil {
			return err
		}
		defer clear(data)
		revision, err := s.persist.CommitRealmObject(statestore.RealmKeyring, s.keyringRev, data)
		if err != nil {
			return err
		}
		s.keyringRev = revision
		return nil
	}
	steps := []func() error{}
	if keyring && keyringFirst {
		steps = append(steps, writeKeyring)
	}
	if ledger {
		steps = append(steps, writeLedger)
	}
	if keyring && !keyringFirst {
		steps = append(steps, writeKeyring)
	}
	for _, step := range steps {
		if err := step(); err != nil {
			if !s.loading {
				if reloadErr := s.loadLocked(); reloadErr != nil {
					s.broken = errors.Join(err, reloadErr)
				}
			}
			return err
		}
	}
	return nil
}

func (s *Store) usable() error {
	if s.broken != nil {
		return fmt.Errorf("realmstate: store must be reopened: %w", s.broken)
	}
	return nil
}

// lookupLocked returns an entry this node can act for: a current member.
func (s *Store) lookupLocked(id realm.RealmID) (*entry, error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	value := s.realms[id]
	switch {
	case value == nil:
		return nil, ErrUnknownRealm
	case !value.active():
		return nil, ErrNotMember
	case value.Status == StatusBehind:
		return nil, ErrBehind
	}
	return value, nil
}

func validName(name string) bool {
	if name == "" || len(name) > MaxNameBytes || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *Store) selfMember(epoch realm.Epoch) member {
	public := s.keys.recipientPublic()
	return member{Node: s.self(), Recipient: public[:], Epoch: epoch}
}

// Create makes a new realm with this node as its only member (10 §2.1).
func (s *Store) Create(name string) (RealmInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return RealmInfo{}, err
	}
	if !validName(name) {
		return RealmInfo{}, ErrInvalidArgument
	}
	id, err := realm.NewRealmID()
	if err != nil {
		return RealmInfo{}, err
	}
	key, err := s.keys.generate()
	if err != nil {
		return RealmInfo{}, err
	}
	fingerprint, err := s.keys.fingerprint(key, id, realm.FirstEpoch)
	if err != nil {
		return RealmInfo{}, err
	}
	now := s.now()
	if err := s.keys.install(id, realm.FirstEpoch, key, now); err != nil {
		return RealmInfo{}, err
	}
	value := &entry{
		ID: id, Tree: realm.TreeOf(id), Role: RoleMember, Name: name, Status: StatusCurrent,
		Epoch: realm.FirstEpoch, Fingerprint: fingerprint,
		Members: []member{s.selfMember(realm.FirstEpoch)}, PrevMembers: []member{}, Levels: []level{},
		Events: []Event{{At: now, Kind: EventCreated, Actor: s.self(), ToEpoch: realm.FirstEpoch}},
	}
	s.realms[id] = value
	if err := s.commitLocked(true, true, true); err != nil {
		return RealmInfo{}, err
	}
	return s.infoLocked(value), nil
}

// JoinView is the token realm's tree as synced from a seed member, with the
// recipient keys from the members' verified member_profile records.
type JoinView = View

// JoinPreview is what joining would do, for dry_run.
type JoinPreview struct {
	Realm   realm.RealmID `json:"realm_id"`
	Name    string        `json:"name"`
	Epoch   realm.Epoch   `json:"epoch"`
	Members int           `json:"members"`
	Parent  realm.RealmID `json:"parent,omitempty"`
	Rejoin  bool          `json:"rejoin,omitempty"`
}

// PrepareJoin checks a join without changing anything (the dry_run of
// /v1/domain/realms/join).
func (s *Store) PrepareJoin(token realmkey.JoinToken, view JoinView) (JoinPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	preview, _, err := s.checkJoinLocked(token.RealmID, token.RealmName, token.Epoch, view)
	return preview, err
}

// Join makes this node a member of the token's realm. view must come from the
// sync with a seed member: it decides the tree check (one realm per tree,
// 12 §3.3), the member limit and whether the token is still current.
func (s *Store) Join(token realmkey.JoinToken, view JoinView) (RealmInfo, error) {
	if token.Key.IsZero() {
		return RealmInfo{}, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.joinLocked(token.RealmID, token.RealmName, token.Epoch, s.keys.tokenKey(token), view)
}

func (s *Store) checkJoinLocked(id realm.RealmID, name string, epoch realm.Epoch, view View) (JoinPreview, []member, error) {
	if err := s.usable(); err != nil {
		return JoinPreview{}, nil, err
	}
	if !id.Valid() || epoch < realm.FirstEpoch || (name != "" && !validName(name)) {
		return JoinPreview{}, nil, ErrInvalidArgument
	}
	existing := s.realms[id]
	if existing != nil && existing.active() {
		return JoinPreview{}, nil, ErrAlreadyMember
	}
	if err := view.Tree.Validate(); err != nil {
		return JoinPreview{}, nil, err
	}
	target, ok := view.Tree.Realm(id)
	if !ok {
		return JoinPreview{}, nil, fmt.Errorf("%w: the view does not contain the realm", ErrInvalidArgument)
	}
	if target.Epoch != epoch {
		return JoinPreview{}, nil, ErrTokenSuperseded
	}
	for _, other := range view.Tree.Realms {
		if other.ID == id {
			continue
		}
		if held := s.realms[other.ID]; held != nil && held.active() && held.Role == RoleMember {
			return JoinPreview{}, nil, ErrTreeConflict
		}
		if slices.Contains(other.Members, s.self()) {
			return JoinPreview{}, nil, ErrTreeConflict
		}
	}
	members := []member{}
	for _, node := range target.Members {
		if node == s.self() {
			continue
		}
		public, known := view.Recipients[node]
		if !known {
			return JoinPreview{}, nil, ErrRecipientUnknown
		}
		members = append(members, member{Node: node, Recipient: public[:], Epoch: epoch})
	}
	if len(members) >= realm.MaxRealmMembers {
		return JoinPreview{}, nil, ErrRealmFull
	}
	preview := JoinPreview{Realm: id, Name: name, Epoch: epoch, Members: len(members) + 1, Parent: target.Parent, Rejoin: existing != nil}
	return preview, members, nil
}

func (s *Store) joinLocked(id realm.RealmID, name string, epoch realm.Epoch, key keyMaterial, view View) (RealmInfo, error) {
	preview, members, err := s.checkJoinLocked(id, name, epoch, view)
	if err != nil {
		return RealmInfo{}, err
	}
	fingerprint, err := s.keys.fingerprint(key, id, epoch)
	if err != nil {
		return RealmInfo{}, err
	}
	target, _ := view.Tree.Realm(id)
	now := s.now()
	s.keys.forget(id)
	if err := s.keys.install(id, epoch, key, now); err != nil {
		return RealmInfo{}, err
	}
	members = append(members, s.selfMember(epoch))
	slices.SortFunc(members, func(a, b member) int { return cmp.Compare(a.Node, b.Node) })
	value := &entry{
		ID: id, Tree: realm.TreeOf(id), Role: RoleMember, Name: preview.Name, Parent: target.Parent, LastLayer: target.LastLayer,
		Status: StatusCurrent, Epoch: epoch, Fingerprint: fingerprint,
		Members: members, PrevMembers: []member{}, Levels: []level{}, Events: []Event{},
	}
	if previous := s.realms[id]; previous != nil {
		value.Events = previous.Events
	}
	// The members of recognising ancestors held the key before this node
	// took it from the token; assume they hold it (11 §11.1).
	value.Delivered = ancestorHolders(id, view)
	value.event(Event{At: now, Kind: EventJoined, Actor: s.self(), ToEpoch: epoch})
	s.realms[id] = value
	if err := s.commitLocked(true, true, true); err != nil {
		return RealmInfo{}, err
	}
	return s.infoLocked(value), nil
}

// LeaveResult says what Leave did.
type LeaveResult struct {
	// Removed: the local record and keys are gone (already removed from
	// the realm, the last member, or force).
	Removed bool
	// Request is set when another member must rotate this node out; the
	// realm channel delivers it to any reachable member (11 §10.2).
	Request *LeaveRequest
}

// Leave leaves a realm. A realm this node was already removed from, or whose
// only member it is, is dropped locally. force drops it locally without the
// rotation the other members then still need (11 K5). Otherwise Leave returns
// a signed request: this node never generates the next key itself.
func (s *Store) Leave(id realm.RealmID, force bool) (LeaveResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return LeaveResult{}, err
	}
	value := s.realms[id]
	if value == nil {
		return LeaveResult{}, ErrUnknownRealm
	}
	if !value.active() || force || (len(value.Members) == 1 && value.Members[0].Node == s.self()) {
		delete(s.realms, id)
		s.keys.forget(id)
		if value.Role == RoleMember {
			// The keys of the descendants held through this realm go with
			// it: this node is no longer in their tree.
			for _, other := range s.realms {
				if other.Tree == value.Tree && other.Role == RoleAncestor {
					delete(s.realms, other.ID)
					s.keys.forget(other.ID)
				}
			}
		}
		if err := s.commitLocked(true, true, false); err != nil {
			return LeaveResult{}, err
		}
		return LeaveResult{Removed: true}, nil
	}
	if value.Status == StatusBehind {
		return LeaveResult{}, ErrBehind
	}
	request, err := SignLeaveRequest(s.node, id, value.Epoch)
	if err != nil {
		return LeaveResult{}, err
	}
	value.Leaving = true
	value.event(Event{At: s.now(), Kind: EventLeaveSent, Actor: s.self(), FromEpoch: value.Epoch})
	if err := s.commitLocked(true, false, false); err != nil {
		return LeaveResult{}, err
	}
	return LeaveResult{Request: &request}, nil
}

// Kick removes nodes from a realm with one rotation (10 §2.5, 16 §9). The
// returned record must be pushed to every reachable key holder at once.
func (s *Store) Kick(id realm.RealmID, nodes []identity.NodeID, view View) (RotationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(id)
	if err != nil {
		return RotationRecord{}, err
	}
	if len(nodes) == 0 || len(nodes) > realm.MaxRealmMembers {
		return RotationRecord{}, ErrInvalidArgument
	}
	removed := slices.Clone(nodes)
	slices.Sort(removed)
	if len(slices.Compact(removed)) != len(nodes) {
		return RotationRecord{}, ErrInvalidArgument
	}
	for _, node := range removed {
		if node == s.self() {
			return RotationRecord{}, fmt.Errorf("%w: use leave to remove this node", ErrInvalidArgument)
		}
		if value.memberIndex(node) < 0 {
			return RotationRecord{}, ErrUnknownMember
		}
	}
	return s.rotateLocked(value, CauseKick, removed, nil, nil, view)
}

// Rotate resets the realm key without removing anyone (10 T1).
func (s *Store) Rotate(id realm.RealmID, view View) (RotationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(id)
	if err != nil {
		return RotationRecord{}, err
	}
	return s.rotateLocked(value, CauseReset, nil, nil, nil, view)
}

// RotateForLeave executes another member's signed leave request.
func (s *Store) RotateForLeave(request LeaveRequest, view View) (RotationRecord, error) {
	if err := request.Verify(); err != nil {
		return RotationRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(request.Realm)
	if err != nil {
		return RotationRecord{}, err
	}
	node := request.Node.NodeID
	if request.Epoch != value.Epoch || node == s.self() {
		return RotationRecord{}, ErrInvalidArgument
	}
	if value.memberIndex(node) < 0 {
		return RotationRecord{}, ErrUnknownMember
	}
	return s.rotateLocked(value, CauseLeave, []identity.NodeID{node}, nil, &request, view)
}

func (s *Store) rotateLocked(value *entry, cause Cause, removed []identity.NodeID, cut []realm.RealmID, leave *LeaveRequest, view View) (RotationRecord, error) {
	if pending := value.level(value.Epoch); pending != nil && len(pending.Records) > 0 {
		return RotationRecord{}, ErrRotationPending
	}
	record, err := s.writeRecordLocked(value, value.Epoch, cause, removed, cut, leave, value.tip(value.Epoch), view)
	if err != nil {
		return RotationRecord{}, err
	}
	if _, err := s.addRecordLocked(value, record, view, false); err != nil {
		return RotationRecord{}, err
	}
	if _, err := s.settleLocked(value, value.Epoch, view, false); err != nil {
		return RotationRecord{}, err
	}
	if err := s.commitLocked(true, true, false); err != nil {
		return RotationRecord{}, err
	}
	return record, nil
}

type holder struct {
	node      identity.NodeID
	recipient realmkey.RecipientPublicKey
	as        realm.RealmID
}

// holdersLocked lists the key holders of value at the epoch whose roster is
// members: the roster plus the members of every ancestor in view that
// recognises the realm (11 §10.3), sorted by node. Every roster member must
// have a known recipient key; an ancestor member whose card has not arrived
// yet is left out and is handed the key later (11 §11.2).
func (s *Store) holdersLocked(value *entry, members []member, view View) ([]holder, error) {
	holders := []holder{}
	for _, m := range members {
		public, ok := m.recipientKey()
		if !ok {
			return nil, ErrRecipientUnknown
		}
		holders = append(holders, holder{node: m.Node, recipient: public, as: value.ID})
	}
	for _, h := range ancestorHolders(value.ID, view) {
		if slices.ContainsFunc(holders, func(known holder) bool { return known.node == h.Node }) {
			continue
		}
		public, known := view.Recipients[h.Node]
		if !known {
			continue
		}
		holders = append(holders, holder{node: h.Node, recipient: public, as: h.As})
	}
	slices.SortFunc(holders, func(a, b holder) int { return cmp.Compare(a.node, b.node) })
	return holders, nil
}

// ancestorHolders lists the members of the ancestors that recognise id in
// view (10 §3.1): they hold id's key too. The nearest ancestor wins for a
// node listed twice, which a valid tree never does.
func ancestorHolders(id realm.RealmID, view View) []delivery {
	if _, inView := view.Tree.Realm(id); !inView {
		return nil
	}
	ancestors, err := realm.KeyHolders(id, view.Tree)
	if err != nil {
		return nil
	}
	var out []delivery
	for _, ancestor := range ancestors[1:] {
		listed, _ := view.Tree.Realm(ancestor)
		for _, node := range listed.Members {
			if !slices.ContainsFunc(out, func(d delivery) bool { return d.Node == node }) {
				out = append(out, delivery{Node: node, As: ancestor})
			}
		}
	}
	return out
}

// holdersAt lists the key holders of value at epoch from, the current epoch
// or the one before it, each with the realm it holds the key as (11 §10.3:
// the roster at from and the members of the ancestors recognising the realm
// at from), without needing recipient keys. It reads what this node recorded
// while from was current: the roster, the ancestor members known to hold
// that key (Delivered, kept as PrevHolders once the realm moved on) and the
// copies of the adopted record that led into from. An epoch this node has
// left is so judged by the holders it had then, not by a view of the tree
// that changed since: a last-layer mark hides the realm from an ancestor
// that held its key, and cascaded, at from (15 via/double-handoff). view
// adds the ancestors it shows recognising the realm now, which keeps a
// holder recognised while the tree around the realm is in flux (a parent's
// roster changing under a cascade it brings). A node may be listed with
// more than one realm when the sources disagree.
func holdersAt(value *entry, from realm.Epoch, view View) []delivery {
	var out []delivery
	add := func(node identity.NodeID, as realm.RealmID) {
		if !slices.ContainsFunc(out, func(d delivery) bool { return d.Node == node && d.As == as }) {
			out = append(out, delivery{Node: node, As: as})
		}
	}
	members, ancestors := value.Members, value.Delivered
	if from != value.Epoch {
		members, ancestors = value.PrevMembers, value.PrevHolders
	}
	for _, m := range members {
		add(m.Node, value.ID)
	}
	for _, d := range ancestors {
		add(d.Node, d.As)
	}
	if previous := value.level(from - 1); previous != nil {
		if record, ok := previous.record(previous.Chosen); ok {
			for _, c := range record.Sealed {
				add(c.Recipient, c.As)
			}
		}
	}
	for _, h := range ancestorHolders(value.ID, view) {
		add(h.Node, h.As)
	}
	return out
}

func holds(holders []delivery, node identity.NodeID) bool {
	return slices.ContainsFunc(holders, func(d delivery) bool { return d.Node == node })
}

// ancestorsAt is the PrevHolders snapshot of epoch from, taken as the realm
// leaves it: its holders other than the roster, one realm per node, sorted.
func ancestorsAt(value *entry, from realm.Epoch, view View) []delivery {
	var out []delivery
	for _, d := range holdersAt(value, from, view) {
		if d.As != value.ID && !holds(out, d.Node) && len(out) < MaxSealedCopies {
			out = append(out, delivery{Node: d.Node, As: d.As})
		}
	}
	slices.SortFunc(out, func(a, b delivery) int { return cmp.Compare(a.Node, b.Node) })
	return out
}

// realmMembersLocked tells, for the records of value leaving epoch from, who
// is a member of which realm: what decides whether a node is in a realm a
// record cuts (11 §10.5 rules 2, 3 and 5). It joins the holders of from with
// the realm each held the key as, the realms view lists, this node in its
// own realm, and each record's initiator in the realm its own copy names.
// The last is the writer's word about itself, which every node holding the
// record reads alike: an honest initiator always seals itself a copy as a
// member of its realm, so whether its record is disputed by a cut does not
// depend on what each node's view still shows of that realm. It only ever
// places the initiator itself, so it can put a writer into a cut realm,
// never another node.
func (s *Store) realmMembersLocked(value *entry, from realm.Epoch, records []RotationRecord, view View) func(realm.RealmID) []identity.NodeID {
	byRealm := map[realm.RealmID][]identity.NodeID{}
	add := func(id realm.RealmID, node identity.NodeID) {
		if !slices.Contains(byRealm[id], node) {
			byRealm[id] = append(byRealm[id], node)
		}
	}
	for _, d := range holdersAt(value, from, view) {
		add(d.As, d.Node)
	}
	for _, listed := range view.Tree.Realms {
		for _, node := range listed.Members {
			add(listed.ID, node)
		}
	}
	if own := s.ownRealmLocked(value.Tree); own != nil {
		add(own.ID, s.self())
	}
	for _, record := range records {
		initiator := record.Header.Initiator.NodeID
		if c, ok := record.copyFor(initiator); ok {
			add(c.As, initiator)
		}
	}
	return func(id realm.RealmID) []identity.NodeID { return byRealm[id] }
}

func (s *Store) membersAt(value *entry, from realm.Epoch) []member {
	if from == value.Epoch {
		return value.Members
	}
	return value.PrevMembers
}

func cutMembersOf(view View) func(realm.RealmID) []identity.NodeID {
	return func(id realm.RealmID) []identity.NodeID {
		listed, _ := view.Tree.Realm(id)
		return listed.Members
	}
}

// writeRecordLocked builds, seals, MACs and signs a record leaving epoch from.
func (s *Store) writeRecordLocked(value *entry, from realm.Epoch, cause Cause, removed []identity.NodeID, cut []realm.RealmID, leave *LeaveRequest, prev string, view View) (RotationRecord, error) {
	current, held := s.keys.at(value.ID, from)
	if !held {
		return RotationRecord{}, ErrBehind
	}
	members := s.membersAt(value, from)
	holders, err := s.holdersLocked(value, members, view)
	if err != nil {
		return RotationRecord{}, err
	}
	excluded := outcome{removed: append([]identity.NodeID{}, removed...), cut: append([]realm.RealmID{}, cut...)}
	if value.Role == RoleAncestor {
		// An ancestor learns the realm's roster from its cards; a member it
		// has not observed yet would get no copy and be locked out. Refuse
		// until the roster this node keeps covers the one in view.
		if listed, ok := view.Tree.Realm(value.ID); ok {
			for _, node := range listed.Members {
				if !slices.ContainsFunc(members, func(m member) bool { return m.Node == node }) && !excluded.excludes(node, cutMembersOf(view)) {
					return RotationRecord{}, ErrRecipientUnknown
				}
			}
		}
	}
	var recipients []holder
	for _, h := range holders {
		if !excluded.excludes(h.node, cutMembersOf(view)) {
			recipients = append(recipients, h)
		}
	}
	if !slices.ContainsFunc(recipients, func(h holder) bool { return h.node == s.self() }) {
		return RotationRecord{}, ErrNotMember
	}
	rosterNext := []identity.NodeID{}
	for _, m := range members {
		if !excluded.excludes(m.Node, cutMembersOf(view)) {
			rosterNext = append(rosterNext, m.Node)
		}
	}
	slices.Sort(rosterNext)
	key, err := s.keys.generate()
	if err != nil {
		return RotationRecord{}, err
	}
	fingerprint, err := s.keys.fingerprint(key, value.ID, from+1)
	if err != nil {
		return RotationRecord{}, err
	}
	record := RotationRecord{Header: RotationHeader{
		Version: recordVersion, Realm: value.ID, FromEpoch: from, ToEpoch: from + 1, Prev: prev, Cause: cause,
		Initiator: s.node.Public(), Removed: excluded.removed, Cut: excluded.cut, LeaveRequest: leave,
		RosterNext: rosterNext, Fingerprint: fingerprint,
	}, Sealed: []SealedCopy{}}
	for _, recipient := range recipients {
		context, err := deliveryContext(record, recipient.node)
		if err != nil {
			return RotationRecord{}, err
		}
		sealed, err := s.keys.seal(recipient.recipient, context, key)
		if err != nil {
			return RotationRecord{}, err
		}
		record.Sealed = append(record.Sealed, SealedCopy{Recipient: recipient.node, As: recipient.as, Sealed: sealed})
	}
	input, err := record.macInput()
	if err != nil {
		return RotationRecord{}, err
	}
	if record.MAC, err = s.keys.mac(current, value.ID, from, input); err != nil {
		return RotationRecord{}, err
	}
	message, err := record.signedMessage()
	if err != nil {
		return RotationRecord{}, err
	}
	if record.Signature, err = s.node.Sign(rotationPurpose, message); err != nil {
		return RotationRecord{}, err
	}
	return record, record.Validate()
}
