package realmstate

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// RotationSummary is the public part of the last adopted rotation, for the
// panel's "last rotation reason" (10 §2.6).
type RotationSummary struct {
	Cause     Cause             `json:"cause"`
	Initiator identity.NodeID   `json:"initiator"`
	Removed   []identity.NodeID `json:"removed"`
	// Cut lists the ancestor realms the rotation stopped handing the key
	// to (release, detach, dissolution, last layer).
	Cut       []realm.RealmID `json:"cut,omitempty"`
	FromEpoch realm.Epoch     `json:"from_epoch"`
	ToEpoch   realm.Epoch     `json:"to_epoch"`
}

// RealmInfo is the non-secret summary of one realm on this node. Its JSON
// form contains no key material.
type RealmInfo struct {
	ID            realm.RealmID     `json:"realm_id"`
	Tree          realm.TreeID      `json:"tree"`
	Name          string            `json:"name"`
	Role          Role              `json:"role"`
	Parent        realm.RealmID     `json:"parent,omitempty"`
	LastLayer     bool              `json:"last_layer,omitempty"`
	Status        Status            `json:"status"`
	Epoch         realm.Epoch       `json:"epoch"`
	Fingerprint   string            `json:"fingerprint"`
	Members       int               `json:"members"`
	MembersBehind int               `json:"members_behind"`
	Leaving       bool              `json:"leaving,omitempty"`
	RemovedBy     []identity.NodeID `json:"removed_by,omitempty"`
	LastRotation  *RotationSummary  `json:"last_rotation,omitempty"`
	// Split is set when the realm split (11 §10.5): "realm split" with
	// both chains.
	Split *SplitInfo `json:"split,omitempty"`
}

// MemberInfo is one roster entry as the panel shows it.
type MemberInfo struct {
	Node   identity.NodeID `json:"node_id"`
	Epoch  realm.Epoch     `json:"epoch"`
	Behind bool            `json:"behind"`
	Self   bool            `json:"self,omitempty"`
}

func (s *Store) infoLocked(value *entry) RealmInfo {
	info := RealmInfo{
		ID: value.ID, Tree: value.Tree, Name: value.Name, Role: value.Role, Parent: value.Parent, LastLayer: value.LastLayer,
		Status: value.Status, Epoch: value.Epoch, Fingerprint: value.Fingerprint, Members: len(value.Members),
		Leaving: value.Leaving, RemovedBy: slices.Clone(value.RemovedBy), Split: value.Split.clone(),
	}
	for _, m := range value.Members {
		if m.Epoch < value.Epoch {
			info.MembersBehind++
		}
	}
	for index := len(value.Levels) - 1; index >= 0; index-- {
		l := value.Levels[index]
		if record, ok := l.record(l.Chosen); ok {
			header := record.Header
			info.LastRotation = &RotationSummary{Cause: header.Cause, Initiator: header.Initiator.NodeID, Removed: slices.Clone(header.Removed),
				Cut: slices.Clone(header.Cut), FromEpoch: header.FromEpoch, ToEpoch: header.ToEpoch}
			break
		}
	}
	return info
}

// Realms lists every realm this node holds or was removed from, by ID.
func (s *Store) Realms() []RealmInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]RealmInfo, 0, len(s.realms))
	for _, value := range s.realms {
		result = append(result, s.infoLocked(value))
	}
	slices.SortFunc(result, func(a, b RealmInfo) int { return cmp.Compare(a.ID, b.ID) })
	return result
}

// Realm returns one realm's summary.
func (s *Store) Realm(id realm.RealmID) (RealmInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return RealmInfo{}, false
	}
	return s.infoLocked(value), true
}

// Members returns a realm's roster at its current epoch.
func (s *Store) Members(id realm.RealmID) ([]MemberInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return nil, ErrUnknownRealm
	}
	result := make([]MemberInfo, 0, len(value.Members))
	for _, m := range value.Members {
		result = append(result, MemberInfo{Node: m.Node, Epoch: m.Epoch, Behind: m.Epoch < value.Epoch, Self: m.Node == s.self()})
	}
	return result, nil
}

// RecipientKey returns the recipient key a roster member published.
func (s *Store) RecipientKey(id realm.RealmID, node identity.NodeID) (realmkey.RecipientPublicKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return realmkey.RecipientPublicKey{}, false
	}
	index := value.memberIndex(node)
	if index < 0 {
		return realmkey.RecipientPublicKey{}, false
	}
	return value.Members[index].recipientKey()
}

// Events returns a realm's events, oldest first (at most MaxEvents).
func (s *Store) Events(id realm.RealmID) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return nil, ErrUnknownRealm
	}
	events := slices.Clone(value.Events)
	for index := range events {
		events[index].Nodes = slices.Clone(events[index].Nodes)
	}
	return events, nil
}

// Chain returns every rotation record this node keeps for id that leaves an
// epoch at or after from, every fork included, oldest first. It is what the
// catchup call serves; the caller decides the realm and from with
// realm.Principal.CatchupScope, never from the request.
func (s *Store) Chain(id realm.RealmID, from realm.Epoch) []RotationRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return nil
	}
	var records []RotationRecord
	for _, l := range value.Levels {
		if l.From >= from {
			records = append(records, l.Records...)
		}
	}
	return records
}

// Snapshot returns the realms this node holds keys for in tree, as the
// key-holder part of a realm.TreeSnapshot. The directory adds the realms it
// sees without holding their keys (ancestors, siblings) before evaluating.
func (s *Store) Snapshot(tree realm.TreeID) realm.TreeSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := realm.TreeSnapshot{Tree: tree}
	for _, value := range s.realms {
		if value.Tree != tree || !value.active() {
			continue
		}
		listed := realm.TreeRealm{ID: value.ID, Parent: value.Parent, LastLayer: value.LastLayer, Epoch: value.Epoch}
		for _, m := range value.Members {
			listed.Members = append(listed.Members, m.Node)
		}
		snapshot.Realms = append(snapshot.Realms, listed)
	}
	slices.SortFunc(snapshot.Realms, func(a, b realm.TreeRealm) int { return cmp.Compare(a.ID, b.ID) })
	return snapshot
}

// Token encodes the join token of a realm this node is a current member of
// (11 §11.1). seeds come from the members' inbound_locator records. The token
// is the key: it is a reviewed exit point and goes only to the CLI's stdout
// or 0600 file, or the token route's response.
func (s *Store) Token(id realm.RealmID, seeds []realmkey.TokenSeed) (realmkey.TokenText, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(id)
	if err != nil {
		return realmkey.TokenText{}, err
	}
	if value.Role != RoleMember || value.Leaving {
		return realmkey.TokenText{}, ErrNotMember
	}
	return s.keys.token(id, value.Name, value.Epoch, seeds)
}

// SetName records the realm's display name as last seen in realm_info.
func (s *Store) SetName(id realm.RealmID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	value := s.realms[id]
	if value == nil {
		return ErrUnknownRealm
	}
	if !validName(name) {
		return ErrInvalidArgument
	}
	if value.Name == name {
		return nil
	}
	value.Name = name
	return s.commitLocked(true, false, false)
}

// Directory returns the directory engine state stored next to the ledger in
// the RealmDirectory object (owned by internal/realmdir).
func (s *Store) Directory() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.directory)
}

// SetDirectory replaces the directory engine state and commits the object.
func (s *Store) SetDirectory(state json.RawMessage) error {
	if len(state) > 0 && !json.Valid(state) {
		return ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	s.directory = bytes.Clone(state)
	return s.commitLocked(true, false, false)
}

// KeyRing returns the live keyring for the inbound compiler (WP2.4), which
// only reads it. Fetch it again after every change the store reports.
func (s *Store) KeyRing() *realmkey.KeyRing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys.keyRing()
}

// KeyGeneration changes whenever the keyring is committed: a new key, epoch,
// replaced key or dropped realm. It is the "realm generation" the reconcile
// key combines with the config revision (12 §12.2). Roster and directory
// changes do not move it, because they do not change inbound accounts.
func (s *Store) KeyGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyringRev
}
