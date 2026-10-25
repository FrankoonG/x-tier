package realmdir

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Directory is the directory of one tree on this node. The zero value is not
// usable; build one with New or Decode.
type Directory struct {
	self       realm.RealmID
	realms     map[realm.RealmID]addressbook.State
	carry      map[realm.RealmID]carried
	events     map[realm.RealmID][]Event
	nextEvent  uint64
	keyRecords map[realm.RealmID][]KeyRecord
	// voided holds, per realm, a link a rotation showed void: its parent
	// was cut above the rotated realm (ApplyRotations). See voidedLink.
	voided map[realm.RealmID]voidedLink
}

// voidedLink is a realm's link that a rotation below it showed void, with
// the realm's epoch the link was written under.
//
// A cut ancestor ends the link only when the realm itself left that epoch:
// a release, a detach and a dissolution all rotate the realm whose link
// they end (11 §11.3), and the ancestor cut cannot write under the new
// epoch. A last-layer mark rotates the realms below the marked one, never
// the marked one itself (11 §12). So the void takes effect once this node
// sees the realm at a later epoch, and covers the cut parent's link
// versions up to the voided one written under that epoch or before. Until
// then the link stays in force: a rotation for a mark that reaches this
// node after the mark was lifted must not undo the lift (15 last/unmark:
// the unmark's link, voided by the mark's late cascade, kept P and S out
// of view below C for good). A newer version (a mark that arrived late, a
// new adoption) and every link written under a later epoch take effect.
//
// Epoch 0 is a void stored before epochs were kept: it covers the versions
// at once, whatever the epoch.
type voidedLink struct {
	Link  ChildLink
	Epoch realm.Epoch
}

// covers reports whether link, written under the realm's epoch written, is
// out of force while the realm is at epoch current.
func (v voidedLink) covers(link ChildLink, written, current realm.Epoch) bool {
	if link.ParentRealmID != v.Link.ParentRealmID || link.Version > v.Link.Version {
		return false
	}
	return v.Epoch == 0 || written <= v.Epoch && current > v.Epoch
}

// carried keeps a realm's effective realm-level values across a rotation
// (12 §3.4): until a key holder rewrites them under the new epoch, the value
// in force at the end of the previous epoch stays in force. A nil field means
// "none" for that epoch.
type carried struct {
	Epoch realm.Epoch `json:"epoch"`
	Info  *RealmInfo  `json:"info,omitempty"`
	Link  *ChildLink  `json:"link,omitempty"`
}

// New returns an empty directory for the tree in which this node is a member
// of self.
func New(self realm.RealmID) (Directory, error) {
	if !addressbook.ValidRealmID(self) {
		return Directory{}, ErrInvalid
	}
	return Directory{self: self, realms: map[realm.RealmID]addressbook.State{}, carry: map[realm.RealmID]carried{},
		events: map[realm.RealmID][]Event{}, keyRecords: map[realm.RealmID][]KeyRecord{}, voided: map[realm.RealmID]voidedLink{}}, nil
}

// Self returns this node's realm in the tree.
func (d Directory) Self() realm.RealmID { return d.self }

// Tree returns the local tree key, realm.TreeOf(Self).
func (d Directory) Tree() realm.TreeID { return realm.TreeOf(d.self) }

// Realms lists the home realms with stored records, sorted.
func (d Directory) Realms() []realm.RealmID {
	out := make([]realm.RealmID, 0, len(d.realms))
	for id := range d.realms {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// State returns the record state of one home realm.
func (d Directory) State(id realm.RealmID) (addressbook.State, bool) {
	state, ok := d.realms[id]
	return state, ok
}

func (d Directory) clone() Directory {
	next := d
	next.realms = make(map[realm.RealmID]addressbook.State, len(d.realms))
	for id, state := range d.realms {
		next.realms[id] = state
	}
	next.carry = make(map[realm.RealmID]carried, len(d.carry))
	for id, value := range d.carry {
		next.carry[id] = value
	}
	next.events = make(map[realm.RealmID][]Event, len(d.events))
	for id, events := range d.events {
		next.events[id] = events
	}
	next.keyRecords = make(map[realm.RealmID][]KeyRecord, len(d.keyRecords))
	for id, records := range d.keyRecords {
		next.keyRecords[id] = records
	}
	next.voided = make(map[realm.RealmID]voidedLink, len(d.voided))
	for id, link := range d.voided {
		next.voided[id] = link
	}
	return next
}

func (d Directory) valid() bool { return d.realms != nil && addressbook.ValidRealmID(d.self) }

// EventKind names a locally derived directory event (12 §2.1). Events are
// never synchronized.
type EventKind string

const (
	// EventMemberJoined: Node published its first current profile in Realm.
	EventMemberJoined EventKind = "member_joined"
	// EventMemberRemoved: a rotation of Realm removed Node.
	EventMemberRemoved EventKind = "member_removed"
	// EventRecordFork: Node wrote two different records at one position.
	EventRecordFork EventKind = "record_fork"
	// EventParentChanged: Realm's effective parent became Other (empty for
	// top-level).
	EventParentChanged EventKind = "parent_changed"
	// EventLastLayerChanged: the parent's last-layer mark on Realm became
	// LastLayer.
	EventLastLayerChanged EventKind = "last_layer_changed"
	// EventParentCut: a rotation of Realm cut ancestor Other.
	EventParentCut EventKind = "parent_cut"
	// EventDuplicateMembership: Node published profiles in two realms of the
	// tree and is left out of both rosters.
	EventDuplicateMembership EventKind = "duplicate_membership"
)

// Event is one entry of a realm's local event log.
type Event struct {
	Seq       uint64          `json:"seq"`
	At        int64           `json:"at"`
	Realm     realm.RealmID   `json:"realm"`
	Kind      EventKind       `json:"kind"`
	Node      identity.NodeID `json:"node,omitempty"`
	Other     realm.RealmID   `json:"other,omitempty"`
	LastLayer bool            `json:"last_layer,omitempty"`
}

// Events returns the event log of one realm, oldest first.
func (d Directory) Events(id realm.RealmID) []Event {
	return slices.Clone(d.events[id])
}

// AddEvent appends an event raised outside the directory, such as a
// rotation's cause; Seq is assigned here.
func (d Directory) AddEvent(event Event, at time.Time) (Directory, error) {
	if !d.valid() || !addressbook.ValidRealmID(event.Realm) || event.Kind == "" {
		return d, ErrInvalid
	}
	next := d.clone()
	next.appendEvent(event, at)
	return next, nil
}

func (d *Directory) appendEvent(event Event, at time.Time) {
	d.nextEvent++
	event.Seq = d.nextEvent
	event.At = at.Unix()
	log := append(slices.Clone(d.events[event.Realm]), event)
	if len(log) > MaxEventsPerRealm {
		log = log[len(log)-MaxEventsPerRealm:]
	}
	d.events[event.Realm] = log
}

// KeyRecordKind names an 11 key-class record kept beside the engine
// (12 §2.1): they are verified by the realm state code, not here.
type KeyRecordKind string

const (
	KeyRecordRotation  KeyRecordKind = "rotation"
	KeyRecordHandover  KeyRecordKind = "key_handover"
	KeyRecordRelease   KeyRecordKind = "release"
	KeyRecordDetach    KeyRecordKind = "detach"
	KeyRecordDissolve  KeyRecordKind = "dissolve"
	keyRecordDigestLen               = 64
)

// KeyRecord is one stored key-class record. Wire holds sealed copies of
// realm keys and must only be served to holders of Realm's key and to the
// record's recipients (12 §2.1).
type KeyRecord struct {
	Realm     realm.RealmID `json:"realm"`
	Kind      KeyRecordKind `json:"kind"`
	FromEpoch realm.Epoch   `json:"from_epoch"`
	Digest    string        `json:"digest"`
	Wire      []byte        `json:"wire"`
}

// PutKeyRecord stores a key-class record the caller has verified by 11.
// A record with a known digest is a no-op.
func (d Directory) PutKeyRecord(record KeyRecord) (Directory, error) {
	switch record.Kind {
	case KeyRecordRotation, KeyRecordHandover, KeyRecordRelease, KeyRecordDetach, KeyRecordDissolve:
	default:
		return d, ErrInvalid
	}
	if !d.valid() || !addressbook.ValidRealmID(record.Realm) || record.FromEpoch < realm.FirstEpoch ||
		!validHex(record.Digest, keyRecordDigestLen/2) || len(record.Wire) == 0 || len(record.Wire) > MaxKeyRecordBytes {
		return d, ErrInvalid
	}
	existing := d.keyRecords[record.Realm]
	for _, known := range existing {
		if known.Digest == record.Digest {
			return d, nil
		}
	}
	if len(existing) >= MaxKeyRecordsPerRealm {
		return d, ErrLimit
	}
	next := d.clone()
	record.Wire = bytes.Clone(record.Wire)
	list := append(slices.Clone(existing), record)
	slices.SortStableFunc(list, func(a, b KeyRecord) int {
		if a.FromEpoch != b.FromEpoch {
			return compareEpoch(a.FromEpoch, b.FromEpoch)
		}
		return compareString(a.Digest, b.Digest)
	})
	next.keyRecords[record.Realm] = list
	return next, nil
}

// KeyRecords returns the key-class records of a realm from epoch from on.
func (d Directory) KeyRecords(id realm.RealmID, from realm.Epoch) []KeyRecord {
	var out []KeyRecord
	for _, record := range d.keyRecords[id] {
		if record.FromEpoch >= from {
			record.Wire = bytes.Clone(record.Wire)
			out = append(out, record)
		}
	}
	return out
}

// DropKeyRecords forgets the key-class records of a realm below epoch
// before (catch-up window pruning, or the realm leaving the tree with
// before = 0 meaning all).
func (d Directory) DropKeyRecords(id realm.RealmID, before realm.Epoch) Directory {
	existing := d.keyRecords[id]
	keep := make([]KeyRecord, 0, len(existing))
	for _, record := range existing {
		if before != 0 && record.FromEpoch >= before {
			keep = append(keep, record)
		}
	}
	if len(keep) == len(existing) {
		return d
	}
	next := d.clone()
	if len(keep) == 0 {
		delete(next.keyRecords, id)
	} else {
		next.keyRecords[id] = keep
	}
	return next
}

func compareEpoch(a, b realm.Epoch) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

const documentFormat = "realm-directory-v1"

type document struct {
	Format     string        `json:"format"`
	Self       realm.RealmID `json:"self"`
	Realms     []storedRealm `json:"realms"`
	Events     []Event       `json:"events"`
	NextEvent  uint64        `json:"next_event"`
	KeyRecords []KeyRecord   `json:"key_records"`
}

type storedRealm struct {
	Realm    realm.RealmID      `json:"realm"`
	Revision uint64             `json:"revision"`
	Digest   addressbook.Digest `json:"digest"`
	Data     []byte             `json:"data"`
	Carry    *carried           `json:"carry,omitempty"`
	Voided   *ChildLink         `json:"voided,omitempty"`
	// VoidedEpoch is the epoch the voided link was written under; 0 for a
	// void stored before it was kept.
	VoidedEpoch realm.Epoch `json:"voided_epoch,omitempty"`
}

// Encode serializes the directory for the RealmDirectory statestore object.
// The output holds no secret: records are public and the key-class records
// carry only sealed copies.
func (d Directory) Encode() ([]byte, error) {
	if !d.valid() {
		return nil, ErrInvalid
	}
	limits := addressbook.DefaultLimits()
	doc := document{Format: documentFormat, Self: d.self, NextEvent: d.nextEvent, Realms: []storedRealm{}, Events: []Event{}, KeyRecords: []KeyRecord{}}
	ids := map[realm.RealmID]bool{}
	for id := range d.realms {
		ids[id] = true
	}
	for id := range d.carry {
		ids[id] = true
	}
	for id := range d.voided {
		ids[id] = true
	}
	for _, id := range sortedRealms(ids) {
		stored := storedRealm{Realm: id}
		if state, ok := d.realms[id]; ok {
			snapshot, err := addressbook.EncodeSnapshot(state, limits)
			if err != nil {
				return nil, err
			}
			stored.Revision, stored.Digest, stored.Data = snapshot.Fence.Revision, snapshot.Fence.Digest, snapshot.Data
		}
		if value, ok := d.carry[id]; ok {
			value := value
			stored.Carry = &value
		}
		if void, ok := d.voided[id]; ok {
			link := void.Link
			stored.Voided, stored.VoidedEpoch = &link, void.Epoch
		}
		doc.Realms = append(doc.Realms, stored)
	}
	for _, id := range sortedKeys(d.events) {
		doc.Events = append(doc.Events, d.events[id]...)
	}
	for _, id := range sortedKeys(d.keyRecords) {
		doc.KeyRecords = append(doc.KeyRecords, d.keyRecords[id]...)
	}
	return json.Marshal(doc)
}

// Decode parses bytes written by Encode, re-verifying every stored record's
// signature and every realm snapshot's digest.
func Decode(data []byte) (Directory, error) {
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || decoder.Decode(new(any)) != io.EOF || doc.Format != documentFormat {
		return Directory{}, ErrInvalid
	}
	d, err := New(doc.Self)
	if err != nil {
		return Directory{}, err
	}
	limits := addressbook.DefaultLimits()
	if len(doc.Realms) > realm.MaxTreeRealms*2 {
		return Directory{}, ErrLimit
	}
	for _, stored := range doc.Realms {
		if !addressbook.ValidRealmID(stored.Realm) {
			return Directory{}, ErrInvalid
		}
		if _, dup := d.realms[stored.Realm]; dup {
			return Directory{}, ErrInvalid
		}
		if _, dup := d.carry[stored.Realm]; dup {
			return Directory{}, ErrInvalid
		}
		if len(stored.Data) > 0 {
			state, err := addressbook.RestoreSnapshot(addressbook.Snapshot{Data: stored.Data,
				Fence: addressbook.Fence{RealmID: stored.Realm, Revision: stored.Revision, Digest: stored.Digest}}, limits)
			if err != nil {
				return Directory{}, err
			}
			d.realms[stored.Realm] = state
		}
		if stored.Carry != nil {
			if stored.Carry.Epoch < realm.FirstEpoch {
				return Directory{}, ErrInvalid
			}
			d.carry[stored.Realm] = *stored.Carry
		}
		if stored.Voided != nil {
			if !addressbook.ValidRealmID(stored.Voided.ParentRealmID) {
				return Directory{}, ErrInvalid
			}
			d.voided[stored.Realm] = voidedLink{Link: *stored.Voided, Epoch: stored.VoidedEpoch}
		} else if stored.VoidedEpoch != 0 {
			return Directory{}, ErrInvalid
		}
	}
	for _, event := range doc.Events {
		if !addressbook.ValidRealmID(event.Realm) || event.Seq == 0 || event.Seq > doc.NextEvent || len(d.events[event.Realm]) >= MaxEventsPerRealm {
			return Directory{}, ErrInvalid
		}
		d.events[event.Realm] = append(d.events[event.Realm], event)
	}
	d.nextEvent = doc.NextEvent
	for _, record := range doc.KeyRecords {
		next, err := d.PutKeyRecord(record)
		if err != nil {
			return Directory{}, err
		}
		d = next
	}
	return d, nil
}

func sortedRealms(set map[realm.RealmID]bool) []realm.RealmID {
	out := make([]realm.RealmID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func sortedKeys[V any](m map[realm.RealmID]V) []realm.RealmID {
	out := make([]realm.RealmID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
