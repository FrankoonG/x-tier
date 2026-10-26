package realmstate

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Tree operations (14 WP3.1): holding the keys of descendant realms as an
// ancestor, handing keys over, cascading rotations down the tree, cutting
// ancestors that stop recognising a realm, and forward grants. Which realms
// recognise which always comes from realm.KeyHolders and realm.Evaluate on
// the tree the caller's directory sees (10 §4.2); this file never decides a
// tier itself.

var (
	// ErrNotTopLevel reports an adoption of a realm that has a parent.
	ErrNotTopLevel = errors.New("realmstate: only a top-level realm can be adopted")
	// ErrNotChild reports a release of a realm that is not a child of this
	// node's realm.
	ErrNotChild = errors.New("realmstate: the realm is not a child of this node's realm")
	// ErrTopLevel reports a detach of a realm that has no parent.
	ErrTopLevel = errors.New("realmstate: the realm has no parent")
	// ErrNothingToHand reports a hand-over with no copy to write.
	ErrNothingToHand = errors.New("realmstate: no recipient needs a key")
)

// CascadeGrace is how long a node that did not cause a cascade waits for the
// node that did before it rotates the descendant itself (11 §10.4): the
// initiator rotates every descendant it holds at once and pushes those
// records with the trigger, so the wait only matters when it crashed.
const CascadeGrace = 2 * time.Minute

// ownRealmLocked returns the realm this node is a current member of in tree.
func (s *Store) ownRealmLocked(tree realm.TreeID) *entry {
	for _, value := range s.realms {
		if value.Tree == tree && value.Role == RoleMember && value.active() {
			return value
		}
	}
	return nil
}

// deliveredBy lists the copies of record sealed to members of ancestors.
func deliveredBy(record RotationRecord, id realm.RealmID) []delivery {
	var out []delivery
	for _, c := range record.Sealed {
		if c.As != id {
			out = append(out, delivery{Node: c.Recipient, As: c.As})
		}
	}
	return out
}

// withoutNode drops node's entry from list.
func withoutNode(list []delivery, node identity.NodeID) []delivery {
	return slices.DeleteFunc(list, func(d delivery) bool { return d.Node == node })
}

// heldBy reports whether list names node as a member of as.
func heldBy(list []delivery, node identity.NodeID, as realm.RealmID) bool {
	return slices.ContainsFunc(list, func(d delivery) bool { return d.Node == node && d.As == as })
}

// UnconfirmedGrace is how long a member sealed a copy of the current key
// (by a rotation, or by a hand-over this node only saw) is given to take it
// that way before the holders hand it the key themselves. A member that
// applies the rotation follows it in its directory (the carried values it
// rewrites, the cascades it owes); one handed the key first would skip
// that, so the hand-over stays the repair it is meant to be.
const UnconfirmedGrace = 90 * time.Second

// noteSeen records, on a realm whose key this node holds, a copy of a
// hand-over it only saw: node was sealed the key as a member of as, but
// whether it took it is unknown. A member already confirmed stays so.
func (e *entry) noteSeen(node identity.NodeID, as realm.RealmID, now time.Time) {
	if heldBy(e.Delivered, node, as) && !slices.ContainsFunc(e.Unconfirmed, func(d delivery) bool { return d.Node == node }) {
		return
	}
	e.Delivered = addDelivered(e.Delivered, node, as)
	if !slices.ContainsFunc(e.Unconfirmed, func(d delivery) bool { return d.Node == node && d.As == as }) {
		e.Unconfirmed = append(withoutNode(e.Unconfirmed, node), delivery{Node: node, As: as, Since: now})
	}
}

// awaitsHandover reports whether node, sealed the current key as a member of
// as, has gone unconfirmed for UnconfirmedGrace.
func (e *entry) awaitsHandover(node identity.NodeID, as realm.RealmID, now time.Time) bool {
	for _, d := range e.Unconfirmed {
		if d.Node == node && d.As == as {
			return !now.Before(d.Since.Add(UnconfirmedGrace))
		}
	}
	return false
}

func addDelivered(list []delivery, node identity.NodeID, as realm.RealmID) []delivery {
	for index, d := range list {
		if d.Node == node {
			list[index].As = as
			return list
		}
	}
	return append(list, delivery{Node: node, As: as})
}

// settles reports whether a rotation leaving with header removes and cuts at
// least what debt d asks for.
func settles(header RotationHeader, d debt) bool {
	for _, node := range d.Removed {
		if _, ok := slices.BinarySearch(header.Removed, node); !ok {
			return false
		}
	}
	for _, id := range d.Cut {
		if _, ok := slices.BinarySearch(header.Cut, id); !ok {
			return false
		}
	}
	return true
}

// parentLocked returns id's parent from view, falling back to the ledger.
func (s *Store) parentLocked(id realm.RealmID, view View) realm.RealmID {
	if listed, ok := view.Tree.Realm(id); ok {
		return listed.Parent
	}
	if value := s.realms[id]; value != nil {
		return value.Parent
	}
	return ""
}

// descendsLocked reports whether ancestor is above id. The walk is bounded
// by the tree limit, so a malformed parent chain cannot loop.
func (s *Store) descendsLocked(id, ancestor realm.RealmID, view View) bool {
	current := id
	for range realm.MaxTreeRealms {
		current = s.parentLocked(current, view)
		if current == "" {
			return false
		}
		if current == ancestor {
			return true
		}
	}
	return false
}

// addDebtsLocked records, on every realm below value this node holds, the
// cascade the adopted rotation header asks for (11 §10.4): who held value's
// key may have held theirs.
func (s *Store) addDebtsLocked(value *entry, header RotationHeader, view View, now time.Time) {
	if len(header.Removed) == 0 && len(header.Cut) == 0 {
		return
	}
	for _, other := range s.realms {
		if other == value || other.Tree != value.Tree || !other.active() || !s.descendsLocked(other.ID, value.ID, view) {
			continue
		}
		removed := slices.DeleteFunc(slices.Clone(header.Removed), func(node identity.NodeID) bool { return node == s.self() })
		cut := slices.DeleteFunc(slices.Clone(header.Cut), func(id realm.RealmID) bool { return id == other.ID })
		if len(removed)+len(cut) == 0 {
			continue
		}
		next := debt{Trigger: value.ID, Initiator: header.Initiator.NodeID, Removed: removed, Cut: cut, At: now}
		if other.cascaded(next) {
			continue
		}
		merged := false
		for index, d := range other.Debts {
			if d.Trigger == next.Trigger && d.Initiator == next.Initiator {
				other.Debts[index].Removed = unionSorted(d.Removed, next.Removed)
				other.Debts[index].Cut = unionSorted(d.Cut, next.Cut)
				merged = true
				break
			}
		}
		if !merged {
			if len(other.Debts) >= realm.MaxTreeRealms {
				// Fold the oldest into the next: the sets only grow.
				other.Debts[1].Removed = unionSorted(other.Debts[0].Removed, other.Debts[1].Removed)
				other.Debts[1].Cut = unionSorted(other.Debts[0].Cut, other.Debts[1].Cut)
				other.Debts = other.Debts[1:]
			}
			other.Debts = append(other.Debts, next)
		}
	}
}

// cascaded reports whether the realm already rotated as d asks, before the
// trigger reached this node (the initiator pushes its cascades with the
// trigger, in any order): the record that moved it to its epoch removes
// and cuts at least as much, and no removed node or cut realm took the
// current key since by a hand-over.
func (e *entry) cascaded(d debt) bool {
	previous := e.level(e.Epoch - 1)
	if previous == nil || previous.Chosen == "" {
		return false
	}
	record, ok := previous.record(previous.Chosen)
	if !ok || !settles(record.Header, d) {
		return false
	}
	for _, held := range e.Delivered {
		if slices.Contains(d.Removed, held.Node) || slices.Contains(d.Cut, held.As) {
			return false
		}
	}
	return true
}

func unionSorted[T cmp.Ordered](a, b []T) []T {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// AdoptView is the adopted realm's directory as synced from one of its
// members with the token's key, and this node's own tree.
type AdoptView struct {
	// Child is the adopted realm's view: its tree and its members' keys.
	Child View
	// Own is this node's view of its own tree.
	Own View
}

// AdoptPreview is what an adoption would do, for dry_run.
type AdoptPreview struct {
	Parent      realm.RealmID `json:"parent"`
	Realm       realm.RealmID `json:"realm_id"`
	Name        string        `json:"name"`
	Epoch       realm.Epoch   `json:"epoch"`
	Members     int           `json:"members"`
	Descendants int           `json:"descendants"`
}

// TreeConflictError is ErrTreeConflict with the nodes that would belong to
// two realms of the tree after an adoption (10 §3.3).
type TreeConflictError struct{ Nodes []identity.NodeID }

func (e *TreeConflictError) Error() string {
	return fmt.Sprintf("%s: %d node(s) would be in two realms of the tree", ErrTreeConflict, len(e.Nodes))
}

func (e *TreeConflictError) Is(target error) bool { return target == ErrTreeConflict }

// RefusedNodes names the nodes in conflict for the refusal's answer
// (10 §3.3: the refusal lists them). NodeIDs are not secret.
func (e *TreeConflictError) RefusedNodes() []identity.NodeID { return slices.Clone(e.Nodes) }

// ErrTreeCycle reports an adoption that would make a realm its own ancestor.
var ErrTreeCycle = errors.New("realmstate: adoption would make a realm its own ancestor")

// PrepareAdopt checks an adoption of the token's realm under parent without
// changing anything (10 §3.2, §3.3; 11 §11.2 step 1): parent is this node's
// realm, the child is top-level at the token's epoch, neither tree contains
// the other's realm, no node would be in two realms, and the merged tree
// stays within the realm limit.
func (s *Store) PrepareAdopt(parent realm.RealmID, child realm.RealmID, name string, epoch realm.Epoch, views AdoptView) (AdoptPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	preview, _, err := s.checkAdoptLocked(parent, child, name, epoch, views)
	return preview, err
}

func (s *Store) checkAdoptLocked(parent, child realm.RealmID, name string, epoch realm.Epoch, views AdoptView) (AdoptPreview, []member, error) {
	own, err := s.lookupLocked(parent)
	if err != nil {
		return AdoptPreview{}, nil, err
	}
	if own.Role != RoleMember || own.Leaving {
		return AdoptPreview{}, nil, ErrNotMember
	}
	if !child.Valid() || child == parent || epoch < realm.FirstEpoch || (name != "" && !validName(name)) {
		return AdoptPreview{}, nil, ErrInvalidArgument
	}
	if held := s.realms[child]; held != nil && held.active() {
		return AdoptPreview{}, nil, ErrAlreadyMember
	}
	if views.Child.Tree.Validate() != nil || views.Own.Tree.Validate() != nil {
		return AdoptPreview{}, nil, realm.ErrInvalidTree
	}
	target, ok := views.Child.Tree.Realm(child)
	if !ok {
		return AdoptPreview{}, nil, fmt.Errorf("%w: the view does not contain the realm", ErrInvalidArgument)
	}
	if target.Epoch != epoch {
		return AdoptPreview{}, nil, ErrTokenSuperseded
	}
	if target.Parent != "" {
		return AdoptPreview{}, nil, ErrNotTopLevel
	}
	if _, inChild := views.Child.Tree.Realm(parent); inChild {
		return AdoptPreview{}, nil, ErrTreeCycle
	}
	if _, inOwn := views.Own.Tree.Realm(child); inOwn {
		return AdoptPreview{}, nil, ErrTreeCycle
	}
	for _, other := range views.Child.Tree.Realms {
		if _, inOwn := views.Own.Tree.Realm(other.ID); inOwn {
			return AdoptPreview{}, nil, ErrTreeCycle
		}
	}
	ownNodes := map[identity.NodeID]bool{s.self(): true}
	for _, listed := range views.Own.Tree.Realms {
		for _, node := range listed.Members {
			ownNodes[node] = true
		}
	}
	var conflicts []identity.NodeID
	for _, listed := range views.Child.Tree.Realms {
		for _, node := range listed.Members {
			if ownNodes[node] {
				conflicts = append(conflicts, node)
			}
		}
	}
	if len(conflicts) > 0 {
		slices.Sort(conflicts)
		return AdoptPreview{}, nil, &TreeConflictError{Nodes: slices.Compact(conflicts)}
	}
	if len(views.Own.Tree.Realms)+len(views.Child.Tree.Realms) > realm.MaxTreeRealms {
		return AdoptPreview{}, nil, ErrRealmFull
	}
	members := []member{}
	for _, node := range target.Members {
		public, known := views.Child.Recipients[node]
		if !known {
			return AdoptPreview{}, nil, ErrRecipientUnknown
		}
		members = append(members, member{Node: node, Recipient: public[:], Epoch: epoch})
	}
	slices.SortFunc(members, func(a, b member) int { return cmp.Compare(a.Node, b.Node) })
	preview := AdoptPreview{Parent: parent, Realm: child, Name: name, Epoch: epoch, Members: len(members),
		Descendants: len(views.Child.Tree.Realms) - 1}
	return preview, members, nil
}

// Adopt takes the token realm's key as a member of parent, which adopts it
// (11 §11.2 step 1): the child realm is held as a descendant from now on. It
// does not rotate the child: the token is the key, and parent's members are
// meant to hold it. The caller then links it, hands the key to the other
// holders and issues the forward grant.
func (s *Store) Adopt(parent realm.RealmID, token realmkey.JoinToken, views AdoptView) (RealmInfo, error) {
	if token.Key.IsZero() {
		return RealmInfo{}, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	preview, members, err := s.checkAdoptLocked(parent, token.RealmID, token.RealmName, token.Epoch, views)
	if err != nil {
		return RealmInfo{}, err
	}
	key := s.keys.tokenKey(token)
	fingerprint, err := s.keys.fingerprint(key, preview.Realm, preview.Epoch)
	if err != nil {
		return RealmInfo{}, err
	}
	own := s.realms[parent]
	now := s.now()
	s.keys.forget(preview.Realm)
	if err := s.keys.install(preview.Realm, preview.Epoch, key, now); err != nil {
		return RealmInfo{}, err
	}
	value := &entry{
		ID: preview.Realm, Tree: own.Tree, Role: RoleAncestor, Name: preview.Name, Parent: parent,
		Status: StatusCurrent, Epoch: preview.Epoch, Fingerprint: fingerprint,
		Members: members, PrevMembers: []member{}, Levels: []level{}, Events: []Event{},
	}
	value.event(Event{At: now, Kind: EventAdoptedBy, Actor: s.self(), Realm: parent, ToEpoch: preview.Epoch})
	own.event(Event{At: now, Kind: EventAdopted, Actor: s.self(), Realm: preview.Realm})
	if own.ChildrenSeen && !slices.Contains(own.Children, preview.Realm) {
		own.Children = append(own.Children, preview.Realm)
		slices.Sort(own.Children)
	}
	s.realms[preview.Realm] = value
	if err := s.commitLocked(true, true, true); err != nil {
		return RealmInfo{}, err
	}
	return s.infoLocked(value), nil
}

// HandoverRecipient is one node a key is handed to, as a member of As.
type HandoverRecipient struct {
	Node identity.NodeID
	As   realm.RealmID
}

// Missing lists, per realm of tree this node holds at its current epoch,
// the members of recognising ancestors in view that are not known to hold
// the current key (11 §11.1, §11.2, §12 "取消标记时"). Members of the realm
// itself always hold it (they joined with it or received it by rotation).
func (s *Store) Missing(tree realm.TreeID, view View) map[realm.RealmID][]HandoverRecipient {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[realm.RealmID][]HandoverRecipient{}
	if s.usable() != nil || s.ownRealmLocked(tree) == nil {
		return out
	}
	now := s.now()
	for _, value := range s.realms {
		if value.Tree != tree || value.Status != StatusCurrent || value.Leaving {
			continue
		}
		for _, h := range ancestorHolders(value.ID, view) {
			if h.Node == s.self() || heldBy(value.Delivered, h.Node, h.As) && !value.awaitsHandover(h.Node, h.As, now) {
				continue
			}
			if _, known := view.Recipients[h.Node]; !known {
				continue
			}
			out[value.ID] = append(out[value.ID], HandoverRecipient{Node: h.Node, As: h.As})
		}
	}
	return out
}

// Handover writes a hand-over record of the current keys of realms to
// recipients (11 §11.2): each recipient gets the keys of those realms its
// realm As holds by the tree in view. Keys are listed parents first. It
// changes nothing; RecordDelivered records the copies a recipient took.
func (s *Store) Handover(realms []realm.RealmID, recipients []HandoverRecipient, view View) (HandoverRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return HandoverRecord{}, err
	}
	depth := func(id realm.RealmID) int {
		d := 0
		for current := id; d <= realm.MaxTreeRealms; d++ {
			if current = s.parentLocked(current, view); current == "" {
				break
			}
		}
		return d
	}
	ordered := slices.Clone(realms)
	slices.SortFunc(ordered, func(a, b realm.RealmID) int {
		if c := cmp.Compare(depth(a), depth(b)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	ordered = slices.Compact(ordered)
	record := HandoverRecord{Header: HandoverHeader{Version: handoverVersion, Initiator: s.node.Public(), Keys: []HandoverKey{}}, Sealed: []HandoverCopy{}}
	keys := map[realm.RealmID]keyMaterial{}
	holders := map[realm.RealmID][]realm.RealmID{}
	for _, id := range ordered {
		value, err := s.lookupLocked(id)
		if err != nil {
			return HandoverRecord{}, err
		}
		key, held := s.keys.at(id, value.Epoch)
		if !held {
			return HandoverRecord{}, ErrBehind
		}
		if previous := value.level(value.Epoch - 1); previous != nil && len(previous.Records) > 1 && s.now().Before(previous.AcceptedAt.Add(ForkWindow)) {
			// Concurrent rotations led into this epoch and the window is
			// still open: the key may still be replaced (11 §10.5 rule 6).
			return HandoverRecord{}, ErrRotationPending
		}
		parent := s.parentLocked(id, view)
		if parent == "" {
			return HandoverRecord{}, ErrTopLevel
		}
		lastLayer := value.LastLayer
		if listed, ok := view.Tree.Realm(id); ok {
			lastLayer = listed.LastLayer
		}
		chain, err := realm.KeyHolders(id, view.Tree)
		if err != nil {
			return HandoverRecord{}, err
		}
		keys[id], holders[id] = key, chain
		record.Header.Keys = append(record.Header.Keys, HandoverKey{Realm: id, Epoch: value.Epoch, Parent: parent, LastLayer: lastLayer, Fingerprint: value.Fingerprint})
	}
	digest, err := record.Header.HeaderDigest()
	if err != nil {
		return HandoverRecord{}, err
	}
	for _, recipient := range recipients {
		public, known := view.Recipients[recipient.Node]
		if !known || recipient.Node == s.self() {
			continue
		}
		for _, key := range record.Header.Keys {
			if recipient.As == key.Realm || !slices.Contains(holders[key.Realm], recipient.As) {
				continue
			}
			context := realmkeyContext(key.Realm, key.Epoch, recipient.Node, digest)
			sealed, err := s.keys.seal(public, context, keys[key.Realm])
			if err != nil {
				return HandoverRecord{}, err
			}
			record.Sealed = append(record.Sealed, HandoverCopy{Recipient: recipient.Node, Realm: key.Realm, As: recipient.As, Sealed: sealed})
		}
	}
	if len(record.Sealed) == 0 {
		return HandoverRecord{}, ErrNothingToHand
	}
	slices.SortFunc(record.Sealed, func(a, b HandoverCopy) int {
		if c := cmp.Compare(a.Recipient, b.Recipient); c != 0 {
			return c
		}
		return cmp.Compare(a.Realm, b.Realm)
	})
	record.Sealed = slices.CompactFunc(record.Sealed, func(a, b HandoverCopy) bool { return a.Recipient == b.Recipient && a.Realm == b.Realm })
	message, err := record.signedMessage()
	if err != nil {
		return HandoverRecord{}, err
	}
	if record.Signature, err = s.node.Sign(handoverPurpose, message); err != nil {
		return HandoverRecord{}, err
	}
	return record, record.Validate()
}

func realmkeyContext(id realm.RealmID, epoch realm.Epoch, recipient identity.NodeID, digest [32]byte) realmkey.DeliveryContext {
	return realmkey.DeliveryContext{Realm: id, Epoch: epoch, Recipient: recipient, HeaderDigest: digest}
}

// RecordDelivered records that recipient holds the keys of realms from the
// copies of record sealed to it, so they are not handed to it again and a
// later cut of its realm knows it held them.
func (s *Store) RecordDelivered(record HandoverRecord, recipient identity.NodeID, realms []realm.RealmID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	changed := false
	for _, c := range record.copiesFor(recipient) {
		if !slices.Contains(realms, c.Realm) {
			continue
		}
		key, _ := record.Header.key(c.Realm)
		value := s.realms[c.Realm]
		if value == nil || !value.active() || value.Epoch != key.Epoch {
			continue
		}
		value.Delivered = addDelivered(value.Delivered, c.Recipient, c.As)
		value.Unconfirmed = withoutNode(value.Unconfirmed, c.Recipient)
		changed = true
	}
	if !changed {
		return nil
	}
	return s.commitLocked(true, false, false)
}

// RecordCollected records that recipient, a member of as, took the keys of
// realms from a hand-over record this node wrote and the recipient
// collected itself (a member nobody can dial, behind a NAT, pulls what is
// sealed to it: 11 §10.6, §11.2). The record must carry this node's own
// signature, and only the copies sealed to recipient as a member of as
// count: an account of one realm never confirms deliveries to another.
// Who confirms is not proven beyond the account (any holder of as's key
// could); that is the trust 11 §1.1 places in a realm's key holders, and a
// false confirmation only stops this node from handing the key again.
func (s *Store) RecordCollected(record HandoverRecord, recipient identity.NodeID, as realm.RealmID, realms []realm.RealmID) error {
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Header.Initiator.NodeID != s.self() || !record.verifySignature() {
		return ErrInvalidArgument
	}
	var taken []realm.RealmID
	for _, c := range record.copiesFor(recipient) {
		if c.As == as && slices.Contains(realms, c.Realm) {
			taken = append(taken, c.Realm)
		}
	}
	if len(taken) == 0 {
		return nil
	}
	return s.RecordDelivered(record, recipient, taken)
}

// HandoverResult says what a received hand-over did.
type HandoverResult struct {
	// Installed lists the realms whose keys this node took.
	Installed []realm.RealmID
	// Held lists the realms of the record whose key, at the record's
	// epoch, this node holds now: taken from it, or held already. The
	// writer records only these as delivered, so a copy this node could not
	// take yet (its view does not recognise the realm yet) is written again.
	Held []realm.RealmID
	// Suspects: see Applied.Suspects.
	Suspects []identity.NodeID
}

// ApplyHandover verifies a hand-over record received on tree and takes the
// keys sealed to this node (11 §11.2, §12):
//
//   - the record is well formed and signed by its initiator;
//   - every handed realm hangs where the record says: a realm this node's
//     view already places must have the same parent, an unknown one must
//     hang below a realm the view or the record places;
//   - the initiator is a member of a realm holding the key and this node's
//     realm holds it too, both by realm.KeyHolders on that tree; a copy for
//     a realm this node's realm does not recognise is dropped unopened
//     ("多余的封装不收");
//   - the copy opens and the key matches the header's fingerprint.
//
// A key at an epoch older than the one held is ignored. Keys this node holds
// already only record who else took them. Failures of an insider's record
// are recorded as security events.
func (s *Store) ApplyHandover(tree realm.TreeID, record HandoverRecord, view View) (HandoverResult, error) {
	if err := record.Validate(); err != nil {
		return HandoverResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return HandoverResult{}, err
	}
	own := s.ownRealmLocked(tree)
	if own == nil {
		return HandoverResult{}, ErrUnknownRealm
	}
	if !record.verifySignature() {
		return HandoverResult{}, ErrRejected
	}
	now := s.now()
	initiator := record.Header.Initiator.NodeID
	security := func(code string) {
		own.event(Event{At: now, Kind: EventSecurity, Code: code, Actor: initiator})
	}
	placed := realm.TreeSnapshot{Tree: view.Tree.Tree, Realms: slices.Clone(view.Tree.Realms)}
	for _, key := range record.Header.Keys {
		if value := s.realms[key.Realm]; value != nil && value.Tree != tree {
			// A realm this node keeps in another tree is never touched by a
			// record of this one: trees do not mix (10 §3.6), and a key
			// holder of this tree must not re-key or re-home a realm of
			// the other.
			security("handover_other_tree")
			_ = s.commitLocked(true, false, false)
			return HandoverResult{}, ErrRejected
		}
		if listed, known := placed.Realm(key.Realm); known {
			if listed.Parent != key.Parent {
				security("handover_misplaced")
				_ = s.commitLocked(true, false, false)
				return HandoverResult{}, ErrRejected
			}
			continue
		}
		if _, known := placed.Realm(key.Parent); !known {
			return HandoverResult{}, fmt.Errorf("%w: hand-over names a realm this node cannot place", ErrRejected)
		}
		placed.Realms = append(placed.Realms, realm.TreeRealm{ID: key.Realm, Parent: key.Parent, LastLayer: key.LastLayer, Epoch: key.Epoch})
	}
	signerRealm, ok := placed.RealmOf(initiator)
	if !ok {
		return HandoverResult{}, fmt.Errorf("%w: hand-over initiator is not in view", ErrRejected)
	}
	digest, err := record.Header.HeaderDigest()
	if err != nil {
		return HandoverResult{}, err
	}
	result := HandoverResult{}
	ledger, keyring := false, false
	for _, key := range record.Header.Keys {
		holders, err := realm.KeyHolders(key.Realm, placed)
		if err != nil {
			return HandoverResult{}, ErrRejected
		}
		if !slices.Contains(holders, signerRealm) {
			security("handover_not_a_holder")
			ledger = true
			continue
		}
		value := s.realms[key.Realm]
		if value != nil && value.active() && value.Epoch == key.Epoch && value.Fingerprint != key.Fingerprint {
			// Two keys for one epoch: concurrent rotations not yet settled
			// on one side. The convergence rule decides, not a hand-over.
			security("handover_key_conflict")
			ledger = true
			continue
		}
		if value != nil && value.active() && value.Epoch == key.Epoch {
			result.Held = append(result.Held, key.Realm)
			// Held already: only note who was sealed it. This node does not
			// learn whether they took it; the writer does (RecordDelivered).
			for _, c := range record.Sealed {
				if c.Realm == key.Realm && slices.Contains(holders, c.As) {
					value.noteSeen(c.Recipient, c.As, now)
					ledger = true
				}
			}
			continue
		}
		var mine *HandoverCopy
		for _, c := range record.copiesFor(s.self()) {
			if c.Realm == key.Realm {
				c := c
				mine = &c
			}
		}
		if mine == nil {
			continue
		}
		if mine.As != own.ID || !slices.Contains(holders, own.ID) || (value != nil && value.Role == RoleMember) {
			continue // not this node's to take
		}
		if value != nil && value.active() && value.Epoch > key.Epoch {
			continue
		}
		if (value == nil || !value.active()) && s.activeInTreeLocked(tree) >= realm.MaxTreeRealms {
			// A tree has at most MaxTreeRealms realms (12 §6.2): a holder
			// below cannot make this node keep realms without bound, such
			// as made-up ones its view will never place.
			security("handover_tree_full")
			ledger = true
			continue
		}
		material, err := s.keys.open(realmkeyContext(key.Realm, key.Epoch, s.self(), digest), mine.Sealed)
		if err != nil {
			security("handover_bad_copy")
			ledger = true
			continue
		}
		if fingerprint, err := s.keys.fingerprint(material, key.Realm, key.Epoch); err != nil || fingerprint != key.Fingerprint {
			security("handover_fingerprint")
			ledger = true
			continue
		}
		if value == nil || !value.active() {
			s.keys.forget(key.Realm)
		}
		if err := s.keys.install(key.Realm, key.Epoch, material, now); err != nil {
			security("handover_install")
			ledger = true
			continue
		}
		listed, _ := placed.Realm(key.Realm)
		next := &entry{
			ID: key.Realm, Tree: tree, Role: RoleAncestor, Name: "", Parent: listed.Parent, LastLayer: listed.LastLayer,
			Status: StatusCurrent, Epoch: key.Epoch, Fingerprint: key.Fingerprint,
			Members: []member{}, PrevMembers: []member{}, Levels: []level{}, Events: []Event{},
		}
		if value != nil {
			next.Name, next.Events = value.Name, value.Events
		}
		for _, node := range listed.Members {
			if public, known := view.Recipients[node]; known {
				next.Members = append(next.Members, member{Node: node, Recipient: append([]byte(nil), public[:]...), Epoch: key.Epoch})
			}
		}
		slices.SortFunc(next.Members, func(a, b member) int { return cmp.Compare(a.Node, b.Node) })
		for _, c := range record.Sealed {
			if c.Realm == key.Realm && slices.Contains(holders, c.As) {
				next.noteSeen(c.Recipient, c.As, now)
			}
		}
		next.event(Event{At: now, Kind: EventHandedOver, Actor: initiator, ToEpoch: key.Epoch})
		s.realms[key.Realm] = next
		result.Installed = append(result.Installed, key.Realm)
		result.Held = append(result.Held, key.Realm)
		ledger, keyring = true, true
	}
	for _, c := range record.Sealed {
		if c.As == own.ID && c.Recipient != s.self() && own.memberIndex(c.Recipient) < 0 && !slices.Contains(result.Suspects, c.Recipient) {
			result.Suspects = append(result.Suspects, c.Recipient)
		}
	}
	if len(result.Suspects) > 0 {
		own.event(Event{At: now, Kind: EventSecurity, Code: "impostor_recipients", Actor: initiator, Nodes: slices.Clone(result.Suspects)})
		ledger = true
	}
	if !ledger && !keyring {
		return result, nil
	}
	if err := s.commitLocked(ledger, keyring, true); err != nil {
		return HandoverResult{}, err
	}
	return result, nil
}

// activeInTreeLocked counts the realms of tree this node holds now, its own
// included.
func (s *Store) activeInTreeLocked(tree realm.TreeID) int {
	count := 0
	for _, value := range s.realms {
		if value.Tree == tree && value.active() {
			count++
		}
	}
	return count
}

// Position is a realm's place in its tree as the directory sees it.
type Position struct {
	Parent    realm.RealmID
	LastLayer bool
}

// SyncTree brings the realms of tree this node holds in line with view
// (10 §3, §6): their parent and last-layer mark follow the directory, the
// roster of a realm held as an ancestor follows its verified cards, and a
// realm held as an ancestor that this node's realm no longer recognises is
// dropped with its keys (a last layer above it, a parent it was taken
// from). A held realm the view does not place yet is left alone: its link
// may still be on its way. It returns the realms dropped.
func (s *Store) SyncTree(tree realm.TreeID, view View) ([]realm.RealmID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	own := s.ownRealmLocked(tree)
	if own == nil || view.Tree.Validate() != nil {
		return nil, nil
	}
	placed := s.placedLocked(tree, view)
	now := s.now()
	changed := false
	var dropped []realm.RealmID
	for _, value := range s.realms {
		if value.Tree != tree {
			continue
		}
		if value.Role == RoleAncestor {
			if _, known := placed.Realm(value.ID); known {
				holders, err := realm.KeyHolders(value.ID, placed)
				if err == nil && !slices.Contains(holders, own.ID) {
					dropped = append(dropped, value.ID)
					continue
				}
			}
		}
		listed, ok := view.Tree.Realm(value.ID)
		if !ok {
			continue
		}
		if value.Parent != listed.Parent || value.LastLayer != listed.LastLayer {
			kind := EventPositionChanged
			if value.Parent == "" && listed.Parent != "" && value.Role == RoleMember {
				// A top-level realm of this node's was adopted (11 §11.2):
				// its members record it as the adopter did.
				kind = EventAdoptedBy
			}
			value.Parent, value.LastLayer = listed.Parent, listed.LastLayer
			value.event(Event{At: now, Kind: kind, Realm: listed.Parent, LastLayer: listed.LastLayer})
			changed = true
		}
	}
	// A child of this node's own realm that appears was adopted: every
	// member records it, not only the adopter (15 tree/adopt). The first
	// look only learns the children there are.
	var children []realm.RealmID
	for _, r := range view.Tree.Realms {
		if r.Parent == own.ID {
			children = append(children, r.ID)
		}
	}
	slices.Sort(children)
	if !slices.Equal(children, own.Children) || !own.ChildrenSeen {
		if own.ChildrenSeen {
			for _, child := range children {
				if !slices.Contains(own.Children, child) && !adoptionNoted(own, child) {
					own.event(Event{At: now, Kind: EventAdopted, Realm: child})
				}
			}
		}
		own.Children, own.ChildrenSeen = children, true
		changed = true
	}
	for _, id := range dropped {
		delete(s.realms, id)
		s.keys.forget(id)
	}
	if !changed && len(dropped) == 0 {
		return nil, nil
	}
	slices.Sort(dropped)
	return dropped, s.commitLocked(true, len(dropped) > 0, false)
}

// adoptionNoted reports whether own already records adopting child since its
// last release or detach of it.
func adoptionNoted(own *entry, child realm.RealmID) bool {
	for index := len(own.Events) - 1; index >= 0; index-- {
		e := own.Events[index]
		if e.Realm != child {
			continue
		}
		switch e.Kind {
		case EventAdopted:
			return true
		case EventReleased, EventDetached:
			return false
		}
	}
	return false
}

// placedLocked is view's tree plus the realms of tree this node holds that
// the view does not show, placed where the ledger last saw them. A realm a
// last layer hides from this node's view is still placed, so this node can
// tell it no longer recognises it (10 §6); one whose parent is not placed
// either stays out.
func (s *Store) placedLocked(tree realm.TreeID, view View) realm.TreeSnapshot {
	placed := realm.TreeSnapshot{Tree: view.Tree.Tree, Realms: slices.Clone(view.Tree.Realms)}
	for range realm.MaxTreeRealms {
		added := false
		for _, value := range s.realms {
			if value.Tree != tree || !value.active() || value.Parent == "" {
				continue
			}
			if _, known := placed.Realm(value.ID); known {
				continue
			}
			if _, parent := placed.Realm(value.Parent); !parent {
				continue
			}
			listed := realm.TreeRealm{ID: value.ID, Parent: value.Parent, LastLayer: value.LastLayer, Epoch: value.Epoch}
			for _, m := range value.Members {
				listed.Members = append(listed.Members, m.Node)
			}
			placed.Realms = append(placed.Realms, listed)
			added = true
		}
		if !added {
			break
		}
	}
	if placed.Validate() != nil {
		return view.Tree
	}
	return placed
}

// DropBelow drops id, held as an ancestor, and every realm of its tree this
// node holds below it (a release, or a child's dissolution). It returns the
// realms dropped.
func (s *Store) DropBelow(id realm.RealmID, view View) ([]realm.RealmID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	value := s.realms[id]
	if value == nil || value.Role != RoleAncestor {
		return nil, ErrUnknownRealm
	}
	dropped := []realm.RealmID{id}
	for _, other := range s.realms {
		if other.Tree == value.Tree && other.Role == RoleAncestor && other.ID != id && s.descendsLocked(other.ID, id, view) {
			dropped = append(dropped, other.ID)
		}
	}
	for _, drop := range dropped {
		delete(s.realms, drop)
		s.keys.forget(drop)
	}
	slices.Sort(dropped)
	return dropped, s.commitLocked(true, true, false)
}

// TreeTask is a rotation the tree asks of a realm this node holds: the
// cascade of an ancestor's rotation (11 §10.4), or a cut of ancestor realms
// that held the key and no longer recognise the realm (10 §6).
type TreeTask struct {
	Realm   realm.RealmID
	Cause   Cause
	Removed []identity.NodeID
	Cut     []realm.RealmID
	// Due is set when this node should rotate now: it caused the cascade,
	// its realm is the topmost holder of the key and the cause's initiator
	// could not reach the realm, or CascadeGrace has passed.
	Due bool
}

// TreeTasks lists the rotations tree asks of the realms this node holds, by
// view.
func (s *Store) TreeTasks(tree realm.TreeID, view View) []TreeTask {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usable() != nil {
		return nil
	}
	own := s.ownRealmLocked(tree)
	if own == nil || own.Status != StatusCurrent || view.Tree.Validate() != nil {
		return nil
	}
	now := s.now()
	var tasks []TreeTask
	for _, value := range s.realms {
		if value.Tree != tree || value.Status != StatusCurrent || value.Leaving {
			continue
		}
		if pending := value.level(value.Epoch); pending != nil && len(pending.Records) > 0 {
			continue
		}
		if _, inView := view.Tree.Realm(value.ID); !inView {
			continue
		}
		holders, err := realm.KeyHolders(value.ID, view.Tree)
		if err != nil || !slices.Contains(holders, own.ID) {
			continue
		}
		// One member writes what the tree asks: the first current member of
		// the topmost realm holding the key. Two writers would make two
		// keys for one epoch, settled only by the convergence rule, and a
		// key handed up in between could be the losing one. The others
		// write it only when CascadeGrace passes without it.
		topmost := holders[len(holders)-1] == own.ID && s.firstMemberLocked(own)
		// Past the grace the first current member of a realm below writes
		// it; the others of that realm wait as long again, so they do not
		// all write at once (two keys for one epoch, settled only by the
		// convergence rule: 15 tier/matrix, where both members of D
		// rotated E at the same moment).
		grace := CascadeGrace
		if !s.firstMemberLocked(own) {
			grace = 2 * CascadeGrace
		}
		task := TreeTask{Realm: value.ID}
		for _, d := range value.Delivered {
			if _, inView := view.Tree.Realm(d.As); inView && !slices.Contains(holders, d.As) {
				task.Cut = append(task.Cut, d.As)
			}
		}
		if len(task.Cut) > 0 {
			if s.staleSince == nil {
				s.staleSince = map[realm.RealmID]time.Time{}
			}
			since, seen := s.staleSince[value.ID]
			if !seen {
				since = now
				s.staleSince[value.ID] = now
			}
			task.Due = topmost || !now.Before(since.Add(grace))
		} else {
			delete(s.staleSince, value.ID)
		}
		for _, d := range value.Debts {
			task.Removed = append(task.Removed, d.Removed...)
			task.Cut = append(task.Cut, d.Cut...)
			initiatorRealm, known := view.Tree.RealmOf(d.Initiator)
			switch {
			case d.Initiator == s.self():
				task.Due = true
			case topmost && (!known || !slices.Contains(holders, initiatorRealm)):
				task.Due = true
			case !now.Before(d.At.Add(grace)):
				task.Due = true
			}
		}
		task.Removed = unionSorted(task.Removed, nil)
		task.Cut = unionSorted(task.Cut, nil)
		task.Removed = slices.DeleteFunc(task.Removed, func(node identity.NodeID) bool { return node == s.self() })
		task.Cut = slices.DeleteFunc(task.Cut, func(id realm.RealmID) bool { return id == value.ID })
		if slices.Contains(task.Cut, own.ID) || len(task.Removed)+len(task.Cut) == 0 {
			continue
		}
		task.Cause = CauseLastLayer
		if len(value.Debts) > 0 || len(task.Cut) == 0 {
			task.Cause = CauseCascade
		}
		tasks = append(tasks, task)
	}
	slices.SortFunc(tasks, func(a, b TreeTask) int { return cmp.Compare(a.Realm, b.Realm) })
	return tasks
}

// firstMemberLocked reports whether this node has the smallest NodeID among
// the members of its realm own that are at its current epoch.
func (s *Store) firstMemberLocked(own *entry) bool {
	for _, m := range own.Members {
		if m.Epoch == own.Epoch && m.Node < s.self() {
			return false
		}
	}
	return true
}

// TreeRotate rotates a realm this node holds for the tree: a cascade, a cut,
// a release, a detach or a dissolution (11 §10.1). removed and cut are
// written as given; the next key is sealed to every holder neither removes.
func (s *Store) TreeRotate(id realm.RealmID, cause Cause, removed []identity.NodeID, cut []realm.RealmID, view View) (RotationRecord, error) {
	switch cause {
	case CauseCascade, CauseLastLayer, CauseRelease, CauseDetach, CauseDissolve, CauseReset:
	default:
		return RotationRecord{}, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(id)
	if err != nil {
		return RotationRecord{}, err
	}
	removed = unionSorted(removed, nil)
	cut = unionSorted(cut, nil)
	if slices.Contains(removed, s.self()) || slices.Contains(cut, id) || len(removed) > MaxSealedCopies || len(cut) > realm.MaxTreeRealms {
		return RotationRecord{}, ErrInvalidArgument
	}
	return s.rotateLocked(value, cause, removed, cut, nil, view)
}

// Detach cuts this node's realm from its parent and every ancestor above
// (11 §11.3): the next key goes to the realm's members only.
func (s *Store) Detach(id realm.RealmID, view View) (RotationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(id)
	if err != nil {
		return RotationRecord{}, err
	}
	if value.Role != RoleMember || value.Leaving {
		return RotationRecord{}, ErrNotMember
	}
	listed, ok := view.Tree.Realm(id)
	if !ok || listed.Parent == "" {
		return RotationRecord{}, ErrTopLevel
	}
	cut := CutAbove(id, view)
	if len(cut) == 0 {
		return RotationRecord{}, ErrTopLevel
	}
	return s.rotateLocked(value, CauseDetach, nil, cut, nil, view)
}

// CutAbove lists every ancestor of id in view: after a release, a detach or
// a dissolution none of them may hold id's next key.
func CutAbove(id realm.RealmID, view View) []realm.RealmID {
	var out []realm.RealmID
	current := id
	for range realm.MaxTreeRealms {
		listed, ok := view.Tree.Realm(current)
		if !ok || listed.Parent == "" {
			break
		}
		out = append(out, listed.Parent)
		current = listed.Parent
	}
	return unionSorted(out, nil)
}

// SignTreeRequest signs a release of child, a child of parent, at the
// child's current epoch, or (kind dissolve) the notice that parent's last
// member leaves it.
func (s *Store) SignTreeRequest(kind TreeRequestKind, child, parent realm.RealmID) (TreeRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[child]
	if value == nil || !value.active() {
		return TreeRequest{}, ErrUnknownRealm
	}
	return SignTreeRequest(s.node, kind, child, value.Epoch, parent)
}

// ExecuteTreeRequest carries out a release or dissolution request of this
// node's realm (11 §11.3): the requester is a member of the parent per view
// (for dissolve, its only member), the request names the realm's current
// epoch and parent, and the realm then rotates with every ancestor cut.
func (s *Store) ExecuteTreeRequest(request TreeRequest, view View) (RotationRecord, error) {
	if err := request.Verify(); err != nil {
		return RotationRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value, err := s.lookupLocked(request.Realm)
	if err != nil {
		return RotationRecord{}, err
	}
	if value.Role != RoleMember || request.Epoch != value.Epoch {
		return RotationRecord{}, ErrInvalidArgument
	}
	listed, ok := view.Tree.Realm(request.Realm)
	parent, known := view.Tree.Realm(request.Parent)
	if !ok || !known || listed.Parent != request.Parent || !slices.Contains(parent.Members, request.Node.NodeID) {
		return RotationRecord{}, ErrNotChild
	}
	cause := CauseRelease
	if request.Kind == TreeDissolve {
		if len(parent.Members) != 1 {
			return RotationRecord{}, ErrInvalidArgument
		}
		cause = CauseDissolve
	}
	return s.rotateLocked(value, cause, nil, CutAbove(request.Realm, view), nil, view)
}

// DropDissolved takes the notice that the last member of a realm this node
// holds as an ancestor left it (10 §2.4, 11 §11.3): the requester is that
// realm's only member by the roster this node keeps, and the realm hangs
// under the parent the request names. The realm and what this node holds
// below it are dropped.
func (s *Store) DropDissolved(request TreeRequest, view View) ([]realm.RealmID, error) {
	if err := request.Verify(); err != nil {
		return nil, err
	}
	if request.Kind != TreeDissolve {
		return nil, ErrInvalidArgument
	}
	s.mu.Lock()
	value := s.realms[request.Realm]
	ok := value != nil && value.Role == RoleAncestor && value.active() && value.Parent == request.Parent
	if ok {
		// The requester must be the realm's only member, by the roster
		// this node keeps and by its view.
		roster := map[identity.NodeID]bool{}
		for _, m := range value.Members {
			roster[m.Node] = true
		}
		if listed, known := view.Tree.Realm(request.Realm); known {
			for _, node := range listed.Members {
				roster[node] = true
			}
		}
		ok = len(roster) == 1 && roster[request.Node.NodeID]
	}
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotChild
	}
	return s.DropBelow(request.Realm, view)
}

// ResetRemoving resets a realm this node holds and leaves nodes out of the
// next key although they are not on its roster: the hidden holders an
// ancestor found sealed as members of its own realm (11 §10.3).
func (s *Store) ResetRemoving(id realm.RealmID, nodes []identity.NodeID, view View) (RotationRecord, error) {
	if len(nodes) == 0 {
		return RotationRecord{}, ErrInvalidArgument
	}
	for _, node := range nodes {
		if _, err := identity.ParseNodeID(string(node)); err != nil {
			return RotationRecord{}, ErrInvalidArgument
		}
	}
	return s.TreeRotate(id, CauseReset, nodes, nil, view)
}

// OnRoster reports whether node is on the roster this node keeps for id.
func (s *Store) OnRoster(id realm.RealmID, node identity.NodeID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	return value != nil && value.memberIndex(node) >= 0
}

// InstallGrants records forward grants this node unwrapped from its
// ancestors' grant records (11 §7) and persists the keyring if it changed.
// A grant older than the one held is ignored.
func (s *Store) InstallGrants(grants []realmkey.Grant) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return false, err
	}
	changed := false
	for _, grant := range grants {
		value := s.realms[grant.Grantee()]
		if value == nil || value.Role != RoleMember || !value.active() || value.Epoch != grant.GranteeEpoch() {
			continue
		}
		installed, err := s.keys.installGrant(grant)
		if err != nil {
			continue
		}
		changed = changed || installed
	}
	if !changed {
		return false, nil
	}
	return true, s.commitLocked(false, true, false)
}

// RetainGrants drops every grant to a realm of tree unless keep says the
// ancestor still recognises it.
func (s *Store) RetainGrants(tree realm.TreeID, keep func(ancestor, grantee realm.RealmID) bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return false, err
	}
	changed := false
	for _, pair := range s.keys.grantPairs() {
		value := s.realms[pair[1]]
		if value != nil && value.Tree != tree {
			continue
		}
		if !keep(pair[0], pair[1]) && s.keys.forgetGrant(pair[0], pair[1]) {
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, s.commitLocked(false, true, false)
}

// NoteTree records a tree event on realm id (adopted, released).
func (s *Store) NoteTree(id realm.RealmID, kind EventKind, other realm.RealmID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	value := s.realms[id]
	if value == nil {
		return ErrUnknownRealm
	}
	value.event(Event{At: s.now(), Kind: kind, Actor: s.self(), Realm: other})
	return s.commitLocked(true, false, false)
}

// PreviousMembers returns the roster of id at the epoch before its current
// one, the roster the record that moved it there started from.
func (s *Store) PreviousMembers(id realm.RealmID) []identity.NodeID {
	s.mu.Lock()
	defer s.mu.Unlock()
	value := s.realms[id]
	if value == nil {
		return nil
	}
	out := make([]identity.NodeID, 0, len(value.PrevMembers))
	for _, m := range value.PrevMembers {
		out = append(out, m.Node)
	}
	return out
}
