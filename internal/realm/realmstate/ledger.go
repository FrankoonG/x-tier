package realmstate

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// ErrCorruptState reports a persisted ledger the store refuses to load.
var ErrCorruptState = errors.New("realmstate: realm state is corrupt")

// Status is this node's standing in a realm.
type Status string

const (
	// StatusCurrent: the node holds the realm's current key.
	StatusCurrent Status = "current"
	// StatusBehind: the node missed a rotation, or its state was restored
	// from a backup, and must catch up before acting for the realm.
	StatusBehind Status = "behind"
	// StatusKicked: a rotation removed this node. Keys are dropped once the
	// fork window closes; the events stay until the record is removed.
	StatusKicked Status = "kicked"
	// StatusLeft: this node left through a rotation another member wrote.
	StatusLeft Status = "left"
)

// Role says why this node holds a realm's key.
type Role string

const (
	// RoleMember: this node is a member of the realm.
	RoleMember Role = "member"
	// RoleAncestor: this node holds the key as a member of an ancestor
	// realm that recognises it (M3).
	RoleAncestor Role = "ancestor"
)

// EventKind names a locally derived realm event (12 §2.1: events are not
// records; they are derived here and kept with the directory object).
type EventKind string

const (
	EventCreated       EventKind = "created"
	EventJoined        EventKind = "joined"
	EventMemberJoined  EventKind = "member_joined"
	EventKicked        EventKind = "kicked"
	EventLeft          EventKind = "left"
	EventReset         EventKind = "reset"
	EventRotated       EventKind = "rotated"
	EventResolved      EventKind = "resolved"
	EventRemovedSelf   EventKind = "removed_self"
	EventRestored      EventKind = "restored"
	EventBehind        EventKind = "behind"
	EventCaughtUp      EventKind = "caught_up"
	EventLeaveSent     EventKind = "leave_requested"
	EventSecurity      EventKind = "security"
	EventRemovalUndone EventKind = "removal_undone"
	// EventSplit: a current member rotated the epoch this node left on
	// another chain and that record arrived after the fork window (11
	// §10.5, a long partition). Nothing is merged; the realm shows both.
	EventSplit EventKind = "split"
	// EventAdopted: this realm adopted Realm as a child (10 §3.2).
	EventAdopted EventKind = "adopted"
	// EventAdoptedBy: this node holds the realm's key since Realm adopted it.
	EventAdoptedBy EventKind = "adopted_by"
	// EventReleased: this realm released its child Realm (11 §11.3).
	EventReleased EventKind = "released"
	// EventHandedOver: this node took the realm's key from a hand-over by
	// Actor (11 §11.2).
	EventHandedOver EventKind = "handed_over"
	// EventPositionChanged: the realm's parent or last-layer mark changed;
	// Realm is the new parent (empty: top-level).
	EventPositionChanged EventKind = "position_changed"
	// EventReleasedFrom: this realm rotated because its parent Realm
	// released it (11 §11.3); it is top-level now.
	EventReleasedFrom EventKind = "released_from"
	// EventDetached: on the realm that detached, it left its parent Realm
	// (11 §11.3); on an ancestor's own realm, Realm detached from below it.
	EventDetached EventKind = "detached"
)

// MaxEvents is the number of events kept per realm (12 §6.2).
const MaxEvents = 64

// Event is one entry of a realm's event list. Code is set for security
// events; it names the failed check, never secret material.
type Event struct {
	At        time.Time         `json:"at"`
	Kind      EventKind         `json:"kind"`
	Actor     identity.NodeID   `json:"actor,omitempty"`
	Nodes     []identity.NodeID `json:"nodes,omitempty"`
	Cause     Cause             `json:"cause,omitempty"`
	FromEpoch realm.Epoch       `json:"from_epoch,omitempty"`
	ToEpoch   realm.Epoch       `json:"to_epoch,omitempty"`
	Code      string            `json:"code,omitempty"`
	// Realm names the other realm of a tree event (adopted, released,
	// position_changed).
	Realm realm.RealmID `json:"realm,omitempty"`
	// LastLayer is the mark a position_changed event reports.
	LastLayer bool `json:"last_layer,omitempty"`
}

// member is one roster entry: the node, the recipient key it published in its
// member_profile (11 §5.2) and the epoch of that profile.
type member struct {
	Node      identity.NodeID `json:"node"`
	Recipient []byte          `json:"recipient"`
	Epoch     realm.Epoch     `json:"epoch"`
}

func (m member) recipientKey() (realmkey.RecipientPublicKey, bool) {
	var key realmkey.RecipientPublicKey
	if len(m.Recipient) != len(key) {
		return key, false
	}
	copy(key[:], m.Recipient)
	return key, true
}

// level holds every verified record that left one epoch (one fork set), the
// digest of the adopted one and when the first of them arrived, which opens
// the fork window (11 §10.5 rule 1).
type level struct {
	From       realm.Epoch      `json:"from"`
	Records    []RotationRecord `json:"records"`
	Chosen     string           `json:"chosen,omitempty"`
	AcceptedAt time.Time        `json:"accepted_at"`
}

// entry is the non-secret state of one realm this node holds a key for, or
// was removed from. The keys themselves are in the keyring.
type entry struct {
	ID          realm.RealmID     `json:"id"`
	Tree        realm.TreeID      `json:"tree"`
	Role        Role              `json:"role"`
	Name        string            `json:"name"`
	Parent      realm.RealmID     `json:"parent,omitempty"`
	LastLayer   bool              `json:"last_layer,omitempty"`
	Status      Status            `json:"status"`
	Epoch       realm.Epoch       `json:"epoch"`
	Fingerprint string            `json:"fingerprint"`
	Members     []member          `json:"members"`
	PrevMembers []member          `json:"prev_members"`
	Levels      []level           `json:"levels"`
	Leaving     bool              `json:"leaving,omitempty"`
	RemovedBy   []identity.NodeID `json:"removed_by,omitempty"`
	RemovedAt   time.Time         `json:"removed_at,omitempty"`
	KeysDropped bool              `json:"keys_dropped,omitempty"`
	Events      []Event           `json:"events"`
	// Split is set once a split was found (11 §10.5); it is never merged
	// automatically (K4).
	Split *SplitInfo `json:"split,omitempty"`
	// Delivered lists the members of ancestor realms known to hold the
	// current key: the copies of the record that moved the realm to its
	// epoch and of every hand-over since (11 §10.3, §11.2). A realm among
	// them that no longer recognises this one must be cut (10 §6), and a
	// recognising member missing from it is handed the key.
	Delivered []delivery `json:"delivered,omitempty"`
	// PrevHolders lists the ancestor members that held the key of the epoch
	// before the current one: Delivered and the recognising ancestors in
	// view as the realm left that epoch. A concurrent record of the epoch
	// left is judged against them, not against a view of the tree that may
	// have changed since (11 §10.5: a last-layer mark hides the realm from
	// an ancestor that held the key, and still wrote a cascade, at that
	// epoch).
	PrevHolders []delivery `json:"prev_holders,omitempty"`
	// Unconfirmed lists the members in Delivered not known to have taken
	// the current key: they were sealed a copy (by the record that moved the
	// realm to its epoch, or by a hand-over this node only saw), but none
	// told this node it took it. A copy in a rotation opens only for a
	// holder of the epoch before, and an ancestor member that did not hold
	// it, or never received the record, would otherwise never be handed the
	// key (15 last/*: C kept E's old epoch, or none). Missing lists them
	// once UnconfirmedGrace has passed; RecordDelivered, on the recipient's
	// answer, confirms them. Delivered still counts them, as the members a
	// cut must rotate away from.
	Unconfirmed []delivery `json:"unconfirmed,omitempty"`
	// Debts lists rotations of ancestor realms that removed nodes or cut
	// realms: this realm must rotate likewise (10 §3.5, 11 §10.4).
	Debts []debt `json:"debts,omitempty"`
	// Children are the direct children of this node's own realm the tree
	// last showed, once ChildrenSeen: a child that appears is an adoption
	// every member records (15 tree/adopt), not only the adopter.
	Children     []realm.RealmID `json:"children,omitempty"`
	ChildrenSeen bool            `json:"children_seen,omitempty"`
}

// delivery is one node holding a realm's current key as a member of As, an
// ancestor realm.
type delivery struct {
	Node identity.NodeID `json:"node"`
	As   realm.RealmID   `json:"as"`
	// Since is, in Unconfirmed, when the copy was sealed or seen.
	Since time.Time `json:"since,omitzero"`
}

// debt is a cascade this realm owes: the rotation of Trigger, an ancestor,
// by Initiator removed Removed and cut Cut (11 §10.4). A rotation of this
// realm that removes and cuts at least as much settles it.
type debt struct {
	Trigger   realm.RealmID     `json:"trigger"`
	Initiator identity.NodeID   `json:"initiator"`
	Removed   []identity.NodeID `json:"removed"`
	Cut       []realm.RealmID   `json:"cut"`
	At        time.Time         `json:"at"`
}

// SplitInfo describes a split realm: the chains that left one epoch on
// either side of a long partition (11 §10.5). It holds no key material.
type SplitInfo struct {
	DetectedAt time.Time    `json:"detected_at"`
	Chains     []SplitChain `json:"chains"`
}

// SplitChain is the record one side adopted: who rotated, whom it removed,
// and its digest. Adopted marks the chain this node is on.
type SplitChain struct {
	Initiator identity.NodeID   `json:"initiator"`
	Removed   []identity.NodeID `json:"removed"`
	FromEpoch realm.Epoch       `json:"from_epoch"`
	ToEpoch   realm.Epoch       `json:"to_epoch"`
	Digest    string            `json:"digest"`
	Adopted   bool              `json:"adopted"`
}

func (s *SplitInfo) clone() *SplitInfo {
	if s == nil {
		return nil
	}
	out := &SplitInfo{DetectedAt: s.DetectedAt, Chains: make([]SplitChain, 0, len(s.Chains))}
	for _, chain := range s.Chains {
		chain.Removed = slices.Clone(chain.Removed)
		out.Chains = append(out.Chains, chain)
	}
	return out
}

func splitChainOf(record RotationRecord, adopted bool) SplitChain {
	header := record.Header
	return SplitChain{Initiator: header.Initiator.NodeID, Removed: slices.Clone(header.Removed), FromEpoch: header.FromEpoch,
		ToEpoch: header.ToEpoch, Digest: recordDigest(record), Adopted: adopted}
}

func (e *entry) active() bool { return e.Status == StatusCurrent || e.Status == StatusBehind }

func (e *entry) level(from realm.Epoch) *level {
	for index := range e.Levels {
		if e.Levels[index].From == from {
			return &e.Levels[index]
		}
	}
	return nil
}

func (e *entry) addLevel(from realm.Epoch, at time.Time) *level {
	e.Levels = append(e.Levels, level{From: from, Records: []RotationRecord{}, AcceptedAt: at})
	slices.SortFunc(e.Levels, func(a, b level) int { return cmp.Compare(a.From, b.From) })
	return e.level(from)
}

func (e *entry) event(event Event) {
	e.Events = append(e.Events, event)
	if len(e.Events) > MaxEvents {
		e.Events = slices.Clone(e.Events[len(e.Events)-MaxEvents:])
	}
}

func (e *entry) memberIndex(node identity.NodeID) int {
	return slices.IndexFunc(e.Members, func(m member) bool { return m.Node == node })
}

// tip returns the digest of the adopted record that led into epoch, if this
// node saw it.
func (e *entry) tip(epoch realm.Epoch) string {
	if previous := e.level(epoch - 1); previous != nil {
		return previous.Chosen
	}
	return ""
}

func (l *level) record(digest string) (RotationRecord, bool) {
	for _, record := range l.Records {
		if recordDigest(record) == digest {
			return record, true
		}
	}
	return RotationRecord{}, false
}

func recordDigest(record RotationRecord) string {
	digest, _ := record.Digest()
	return digest
}

const ledgerVersion = 1

type ledgerDocument struct {
	Version int             `json:"version"`
	Node    identity.NodeID `json:"node"`
	Realms  []*entry        `json:"realms"`
}

// directoryDocument is the RealmDirectory object: this ledger next to the
// directory engine state, which belongs to internal/realmdir and is carried
// here verbatim so both change under one fence (14 §10).
type directoryDocument struct {
	Version   int             `json:"version"`
	Ledger    ledgerDocument  `json:"ledger"`
	Directory json.RawMessage `json:"directory,omitempty"`
}

func encodeDirectory(node identity.NodeID, realms map[realm.RealmID]*entry, directory json.RawMessage) ([]byte, error) {
	document := directoryDocument{Version: ledgerVersion, Ledger: ledgerDocument{Version: ledgerVersion, Node: node, Realms: []*entry{}}, Directory: directory}
	for _, value := range realms {
		document.Ledger.Realms = append(document.Ledger.Realms, value)
	}
	slices.SortFunc(document.Ledger.Realms, func(a, b *entry) int { return cmp.Compare(a.ID, b.ID) })
	return json.Marshal(document)
}

func decodeDirectory(raw []byte, node identity.NodeID) (map[realm.RealmID]*entry, json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document directoryDocument
	if err := decoder.Decode(&document); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, nil, fmt.Errorf("%w: encoding", ErrCorruptState)
	}
	if document.Version != ledgerVersion || document.Ledger.Version != ledgerVersion || document.Ledger.Node != node {
		return nil, nil, fmt.Errorf("%w: version or node", ErrCorruptState)
	}
	realms := map[realm.RealmID]*entry{}
	for _, value := range document.Ledger.Realms {
		if value == nil || validateEntry(value) != nil {
			return nil, nil, fmt.Errorf("%w: realm entry", ErrCorruptState)
		}
		if _, duplicate := realms[value.ID]; duplicate {
			return nil, nil, fmt.Errorf("%w: duplicate realm", ErrCorruptState)
		}
		realms[value.ID] = value
	}
	return realms, document.Directory, nil
}

func validateEntry(e *entry) error {
	switch {
	case !e.ID.Valid(), e.Tree == "", e.Epoch < realm.FirstEpoch:
		return ErrCorruptState
	case e.Role != RoleMember && e.Role != RoleAncestor:
		return ErrCorruptState
	case e.Status != StatusCurrent && e.Status != StatusBehind && e.Status != StatusKicked && e.Status != StatusLeft:
		return ErrCorruptState
	case e.Parent != "" && !e.Parent.Valid():
		return ErrCorruptState
	case len(e.Members) > realm.MaxRealmMembers, len(e.PrevMembers) > realm.MaxRealmMembers, len(e.Events) > MaxEvents:
		return ErrCorruptState
	case len(e.Delivered) > MaxSealedCopies, len(e.Unconfirmed) > MaxSealedCopies, len(e.PrevHolders) > MaxSealedCopies, len(e.Debts) > realm.MaxTreeRealms:
		return ErrCorruptState
	}
	for _, d := range slices.Concat(e.Delivered, e.Unconfirmed, e.PrevHolders) {
		if _, err := identity.ParseNodeID(string(d.Node)); err != nil || !d.As.Valid() || d.As == e.ID {
			return ErrCorruptState
		}
	}
	for _, d := range e.Debts {
		if !d.Trigger.Valid() || d.Trigger == e.ID || !sortedNodes(d.Removed) || !sortedRealms(d.Cut) || len(d.Removed)+len(d.Cut) == 0 ||
			len(d.Removed) > MaxSealedCopies || len(d.Cut) > realm.MaxTreeRealms {
			return ErrCorruptState
		}
	}
	if e.Members == nil || e.PrevMembers == nil || e.Levels == nil || e.Events == nil {
		return ErrCorruptState
	}
	for _, list := range [][]member{e.Members, e.PrevMembers} {
		for index, m := range list {
			if _, err := identity.ParseNodeID(string(m.Node)); err != nil {
				return ErrCorruptState
			}
			if _, ok := m.recipientKey(); !ok {
				return ErrCorruptState
			}
			if slices.IndexFunc(list[:index], func(other member) bool { return other.Node == m.Node }) >= 0 {
				return ErrCorruptState
			}
		}
	}
	for index, l := range e.Levels {
		if index > 0 && e.Levels[index-1].From >= l.From {
			return ErrCorruptState
		}
		for _, record := range l.Records {
			if record.Validate() != nil || record.Header.Realm != e.ID || record.Header.FromEpoch != l.From {
				return ErrCorruptState
			}
		}
		if l.Chosen != "" {
			if _, ok := l.record(l.Chosen); !ok {
				return ErrCorruptState
			}
		}
	}
	return nil
}

func cloneEntry(e *entry) *entry {
	copied := *e
	copied.Members = slices.Clone(e.Members)
	copied.PrevMembers = slices.Clone(e.PrevMembers)
	copied.Levels = slices.Clone(e.Levels)
	for index := range copied.Levels {
		copied.Levels[index].Records = slices.Clone(e.Levels[index].Records)
	}
	copied.RemovedBy = slices.Clone(e.RemovedBy)
	copied.Events = slices.Clone(e.Events)
	copied.Delivered = slices.Clone(e.Delivered)
	copied.PrevHolders = slices.Clone(e.PrevHolders)
	copied.Unconfirmed = slices.Clone(e.Unconfirmed)
	copied.Debts = slices.Clone(e.Debts)
	return &copied
}
