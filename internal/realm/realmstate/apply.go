package realmstate

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Applied reports what a received rotation, or a catch-up, did.
type Applied struct {
	Realm  realm.RealmID
	Epoch  realm.Epoch
	Status Status
	// KeysChanged is set when the realm's key or epoch changed: the caller
	// commits a new revision and reconciles (12 §12.2).
	KeysChanged bool
	// Duplicate is set when the record was already known.
	Duplicate bool
	// Publish lists records this node wrote while settling (a resolve, or a
	// reset after impostor recipients) that must be pushed at once.
	Publish []RotationRecord
	// Suspects lists recipients the record sealed the key to as members of
	// this node's own realm although its roster does not list them: a card
	// forged into the rotated realm's view to plant a hidden key holder
	// (11 §10.3). The caller resets the realm once they stay off the roster.
	Suspects []identity.NodeID
}

// ApplyRotation verifies and applies one rotation record received from the
// realm channel (11 §10.3, §10.5). Records that do not pass the MAC are
// rejected silently; records from key holders that fail a later check are
// rejected with a security event.
func (s *Store) ApplyRotation(record RotationRecord, view View) (Applied, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return Applied{}, err
	}
	if err := record.Validate(); err != nil {
		return Applied{}, err
	}
	value := s.realms[record.Header.Realm]
	if value == nil {
		return Applied{}, ErrUnknownRealm
	}
	if !value.holdsKeys() {
		return Applied{}, ErrNotMember
	}
	from := record.Header.FromEpoch
	if from > value.Epoch {
		// A rotation this node cannot verify yet: it missed one before it.
		result := Applied{Realm: value.ID, Epoch: value.Epoch}
		if value.Status == StatusCurrent {
			value.Status = StatusBehind
			value.event(Event{At: s.now(), Kind: EventBehind, FromEpoch: value.Epoch, ToEpoch: record.Header.ToEpoch})
			if err := s.commitLocked(true, false, false); err != nil {
				return Applied{}, err
			}
		}
		result.Status = value.Status
		return result, nil
	}
	added, err := s.addRecordLocked(value, record, view, false)
	if err != nil || !added {
		if errors.Is(err, errSecurityEvent) {
			if commitErr := s.commitLocked(true, false, false); commitErr != nil {
				return Applied{}, commitErr
			}
			err = ErrRejected
		}
		if errors.Is(err, ErrLateFork) {
			if commitErr := s.commitLocked(true, false, false); commitErr != nil {
				return Applied{}, commitErr
			}
		}
		return Applied{Realm: value.ID, Epoch: value.Epoch, Status: value.Status, Duplicate: err == nil}, err
	}
	suspects := s.suspectsLocked(value, record.Sealed, record.Header.Initiator.NodeID)
	result, err := s.settleLocked(value, from, view, false)
	if err != nil {
		return Applied{}, err
	}
	if result.KeysChanged && s.reachedNoticedEpochLocked(value) {
		value.Status = StatusCurrent
		value.event(Event{At: s.now(), Kind: EventCaughtUp, ToEpoch: value.Epoch})
		result.Status = value.Status
	}
	result.Suspects = suspects
	if err := s.commitLocked(true, true, false); err != nil {
		return Applied{}, err
	}
	return result, nil
}

// reachedNoticedEpochLocked reports whether value is behind only because a
// peer told of an epoch it has now reached: the record that leads there,
// pushed a moment after the peer's epoch (15 web/kicked-and-behind: n2
// noticed epoch 2 from one of n1's sessions, took n1's rotation 5 ms later,
// and stayed behind for good, never republishing, as nothing was left for
// a catch-up to bring). A node behind for another reason (restored from a
// backup, a keyring that does not match its ledger, a record it holds no
// copy of) still proves itself current by a catch-up.
func (s *Store) reachedNoticedEpochLocked(value *entry) bool {
	if value.Status != StatusBehind {
		return false
	}
	for i := len(value.Events) - 1; i >= 0; i-- {
		e := value.Events[i]
		switch {
		case e.Kind == EventBehind:
			return e.ToEpoch != 0 && e.ToEpoch <= value.Epoch
		case e.Kind == EventRestored || e.Kind == EventSecurity && (e.Code == "keyring_mismatch" || e.Code == "missing_copy"):
			return false
		}
	}
	return false
}

// suspectsLocked checks, on a node holding a descendant's key as an
// ancestor, the copies sealed to members of its own realm (11 §10.3): any
// recipient its own roster does not list is recorded and returned.
func (s *Store) suspectsLocked(value *entry, copies []SealedCopy, initiator identity.NodeID) []identity.NodeID {
	if value.Role != RoleAncestor {
		return nil
	}
	own := s.ownRealmLocked(value.Tree)
	if own == nil {
		return nil
	}
	var suspects []identity.NodeID
	for _, c := range copies {
		if c.As == own.ID && c.Recipient != s.self() && own.memberIndex(c.Recipient) < 0 {
			suspects = append(suspects, c.Recipient)
		}
	}
	if len(suspects) > 0 {
		value.event(Event{At: s.now(), Kind: EventSecurity, Code: "impostor_recipients", Actor: initiator, Nodes: slices.Clone(suspects), FromEpoch: value.Epoch})
	}
	return suspects
}

var errSecurityEvent = errors.New("realmstate: security event recorded")

// markSplit records a late fork that is a split rather than an attack (11
// §10.5): its initiator is still a member on this node's chain, so both
// sides rotated the same epoch while they could not reach each other, and
// each sees the other's record only after the window. A late record from
// a node this chain removed is a counter-rotation and stays a security
// event only. The split is shown, never merged (K4); the late fork is
// recorded as a security event either way (rule 1). It reports whether
// the record was taken as a split.
func markSplit(value *entry, existing *level, record RotationRecord, now time.Time) bool {
	initiator := record.Header.Initiator.NodeID
	if value.Role != RoleMember || !value.active() || value.memberIndex(initiator) < 0 {
		return false
	}
	adopted, ok := existing.record(existing.Chosen)
	if !ok {
		return false
	}
	if value.Split == nil {
		value.Split = &SplitInfo{DetectedAt: now, Chains: []SplitChain{splitChainOf(adopted, true)}}
	}
	digest := recordDigest(record)
	if slices.ContainsFunc(value.Split.Chains, func(c SplitChain) bool { return c.Digest == digest }) {
		return true
	}
	value.Split.Chains = append(value.Split.Chains, splitChainOf(record, false))
	value.event(Event{At: now, Kind: EventSplit, Actor: initiator, Nodes: slices.Clone(record.Header.Removed), FromEpoch: record.Header.FromEpoch, ToEpoch: record.Header.ToEpoch})
	return true
}

func (e *entry) holdsKeys() bool {
	return e.active() || ((e.Status == StatusKicked || e.Status == StatusLeft) && !e.KeysDropped)
}

// addRecordLocked verifies record and adds it to its level. It reports false
// with a nil error for a duplicate. catchup skips the fork window, which does
// not apply to a node coming back (11 §10.5).
func (s *Store) addRecordLocked(value *entry, record RotationRecord, view View, catchup bool) (bool, error) {
	header := record.Header
	from := header.FromEpoch
	digest, err := record.Digest()
	if err != nil {
		return false, err
	}
	existing := value.level(from)
	if existing != nil {
		if _, known := existing.record(digest); known {
			return false, nil
		}
	}
	if from+1 < value.Epoch || (from+1 == value.Epoch && existing == nil) {
		return false, ErrStaleRecord
	}
	key, held := s.keys.at(value.ID, from)
	if !held {
		return false, ErrStaleRecord
	}
	input, err := record.macInput()
	if err != nil || !s.keys.verifyMAC(key, value.ID, from, input, record.MAC) {
		return false, ErrRejected
	}
	// The writer held K(R, from); every failure from here on is an insider's
	// and is recorded.
	now := s.now()
	reject := func(code string) (bool, error) {
		value.event(Event{At: now, Kind: EventSecurity, Code: code, Actor: header.Initiator.NodeID, FromEpoch: from, ToEpoch: header.ToEpoch})
		return false, errSecurityEvent
	}
	if !record.verifySignature() {
		return reject("bad_signature")
	}
	holders := holdersAt(value, from, view)
	if !holds(holders, header.Initiator.NodeID) {
		// Under a parent the view may not reach every ancestor yet (an
		// adoption just made): a writer it does not place at all is not
		// judged now. A top-level realm's holders are all known here.
		listed, inView := view.Tree.Realm(value.ID)
		_, placed := view.Tree.RealmOf(header.Initiator.NodeID)
		switch {
		case !placed && catchup:
			// A node catching up reads the chain the realm's members serve
			// it (Catchup counts only members' answers). Its view is stuck
			// at the epoch it left and may never place a writer the tree
			// placed in between: an ancestor that adopted the realm and
			// wrote a cascade before this node read the link, which by now
			// lives only under the new key (15 last/unmark: e2 behind at
			// E's first epoch for good). The writer held K(R, from), and a
			// member, who could write a record itself, vouched for it.
		case !placed && inView && listed.Parent != "":
			return false, ErrWriterNotPlaced
		default:
			return reject("not_a_holder")
		}
	}
	if tip := value.tip(from); header.Prev != "" && tip != "" && header.Prev != tip {
		return reject("prev_mismatch")
	}
	if _, mine := record.copyFor(s.self()); mine {
		if _, err := s.openCopyLocked(record); err != nil {
			return reject("bad_copy")
		}
	} else if holds(holders, s.self()) && !(outcome{removed: header.Removed, cut: header.Cut}).excludes(s.self(), s.realmMembersLocked(value, from, []RotationRecord{record}, view)) {
		// Recipients are every holder not removed or cut (11 §10.3). A
		// record that keeps this node yet seals nothing to it would lock it
		// out if adopted, e.g. a kicked node's key sealed only to itself.
		return reject("missing_copy")
	}
	if existing != nil && len(existing.Records) > 0 && !catchup && header.Cause != CauseResolve &&
		now.After(existing.AcceptedAt.Add(ForkWindow)) {
		markSplit(value, existing, record, now)
		value.event(Event{At: now, Kind: EventSecurity, Code: "late_fork", Actor: header.Initiator.NodeID, FromEpoch: from, ToEpoch: header.ToEpoch})
		return false, ErrLateFork
	}
	if existing == nil {
		existing = value.addLevel(from, now)
	}
	existing.Records = append(existing.Records, record)
	slices.SortFunc(existing.Records, func(a, b RotationRecord) int { return cmp.Compare(recordDigest(a), recordDigest(b)) })
	return true, nil
}

// settleLocked recomputes the outcome of level from and applies it: adopt
// or replace the key, drop this node when it is removed, or write a resolve.
func (s *Store) settleLocked(value *entry, from realm.Epoch, view View, catchup bool) (Applied, error) {
	result := Applied{Realm: value.ID}
	for range 2 { // a resolve written here settles on the second pass
		current := value.level(from)
		candidates := make([]candidate, 0, len(current.Records))
		for _, record := range current.Records {
			candidates = append(candidates, candidate{record: record, digest: recordDigest(record)})
		}
		cutMembers := s.realmMembersLocked(value, from, current.Records, view)
		decided := converge(candidates, cutMembers)
		now := s.now()
		if decided.excludes(s.self(), cutMembers) {
			s.removeSelfLocked(value, current, decided, catchup, now)
			result.KeysChanged = true
			break
		}
		if value.Status == StatusKicked || value.Status == StatusLeft {
			value.Status, value.RemovedBy, value.RemovedAt = StatusCurrent, nil, time.Time{}
			value.event(Event{At: now, Kind: EventRemovalUndone, FromEpoch: from, ToEpoch: from + 1})
		}
		if decided.chosen != "" {
			changed, err := s.adoptLocked(value, current, decided, view, now)
			if err != nil {
				return Applied{}, err
			}
			if changed {
				if record, ok := current.record(decided.chosen); ok {
					s.addDebtsLocked(value, record.Header, view, now)
				}
			}
			result.KeysChanged = result.KeysChanged || changed
			break
		}
		if !decided.needResolve {
			break
		}
		if catchup {
			// Members online during the fork resolve it inside the window,
			// and their resolve is in the chain. A fork no member resolved
			// may have been injected after the window by a removed node, which
			// members rejected; resolving it here would split this node off.
			// Stay behind and try other sources instead.
			value.event(Event{At: now, Kind: EventSecurity, Code: "catchup_unresolved", FromEpoch: from, ToEpoch: from + 1})
			break
		}
		resolve, err := s.writeRecordLocked(value, from, CauseResolve, decided.removed, decided.cut, nil, current.Records[0].Header.Prev, view)
		if err != nil {
			// Not eligible to resolve (or no key): wait for another holder.
			break
		}
		current.Records = append(current.Records, resolve)
		slices.SortFunc(current.Records, func(a, b RotationRecord) int { return cmp.Compare(recordDigest(a), recordDigest(b)) })
		result.Publish = append(result.Publish, resolve)
	}
	result.Epoch, result.Status = value.Epoch, value.Status
	return result, nil
}

func without(members []member, removed []identity.NodeID) []member {
	kept := []member{}
	for _, m := range members {
		if _, gone := slices.BinarySearch(removed, m.Node); !gone {
			kept = append(kept, m)
		}
	}
	return kept
}

// adoptLocked moves value to the key of the decided record: into the next
// epoch, or, when this node already followed another record of the same
// epoch there, in place of that key (11 §10.5 rule 6). Moving on, it keeps
// the holders of the epoch it leaves (PrevHolders), against which records
// of that epoch arriving later are judged.
func (s *Store) adoptLocked(value *entry, current *level, decided outcome, view View, now time.Time) (bool, error) {
	if current.Chosen == decided.chosen && value.Epoch == current.From+1 {
		return false, nil
	}
	record, _ := current.record(decided.chosen)
	key, err := s.openCopyLocked(record)
	if err != nil {
		// The adopted record has no copy for this node although the rule
		// keeps it: it cannot follow, and must catch up or rejoin.
		value.Status = StatusBehind
		value.event(Event{At: now, Kind: EventSecurity, Code: "missing_copy", Actor: record.Header.Initiator.NodeID, FromEpoch: current.From})
		return false, nil
	}
	switch value.Epoch {
	case current.From:
		previous := ancestorsAt(value, current.From, view)
		if err := s.keys.install(value.ID, current.From+1, key, now); err != nil {
			return false, err
		}
		value.PrevHolders = previous
		value.PrevMembers = value.Members
		value.Members = without(value.Members, decided.removed)
		value.Epoch = current.From + 1
	case current.From + 1:
		if err := s.keys.replaceCurrent(value.ID, current.From+1, key); err != nil {
			return false, err
		}
		value.Members = without(value.PrevMembers, decided.removed)
	default:
		return false, ErrStaleRecord
	}
	value.Fingerprint = record.Header.Fingerprint
	current.Chosen = decided.chosen
	value.Leaving = false
	value.Delivered = deliveredBy(record, value.ID)
	// None of them told this node it took the new key yet: the copy opens
	// only for a holder of the epoch before that receives the record.
	value.Unconfirmed = nil
	for _, d := range value.Delivered {
		value.Unconfirmed = append(value.Unconfirmed, delivery{Node: d.Node, As: d.As, Since: now})
	}
	value.Debts = slices.DeleteFunc(value.Debts, func(d debt) bool { return settles(record.Header, d) })
	value.event(rotationEvent(record, decided, now, value.Parent))
	return true, nil
}

// rotationEvent is the event of an adopted rotation. parent is the realm's
// parent before it: a release or a detach names the parent it left
// (15 tree/release-detach: both sides record it).
func rotationEvent(record RotationRecord, decided outcome, now time.Time, parent realm.RealmID) Event {
	header := record.Header
	event := Event{At: now, Actor: header.Initiator.NodeID, Nodes: decided.removed, Cause: header.Cause, FromEpoch: header.FromEpoch, ToEpoch: header.ToEpoch}
	switch header.Cause {
	case CauseKick:
		event.Kind = EventKicked
	case CauseLeave:
		event.Kind, event.Actor = EventLeft, header.LeaveRequest.Node.NodeID
	case CauseReset:
		event.Kind = EventReset
	case CauseResolve:
		event.Kind = EventResolved
	case CauseRelease:
		event.Kind, event.Realm = EventReleasedFrom, parent
	case CauseDetach:
		event.Kind, event.Realm = EventDetached, parent
	default:
		event.Kind = EventRotated
	}
	return event
}

// removeSelfLocked marks this node removed by the outcome of level current.
// Keys stay until the fork window closes, because a concurrent record may
// still undo the removal (11 §10.5); a node catching up decides at once.
func (s *Store) removeSelfLocked(value *entry, current *level, decided outcome, catchup bool, now time.Time) {
	var by []identity.NodeID
	left := false
	for _, record := range current.Records {
		header := record.Header
		if _, listed := slices.BinarySearch(header.Removed, s.self()); listed || header.Cause == CauseResolve && slices.Contains(decided.removed, s.self()) {
			by = append(by, header.Initiator.NodeID)
			if header.Cause == CauseLeave {
				left = true
			}
		}
	}
	if len(by) == 0 {
		by = slices.Clone(decided.removed) // disputed initiator: removed by the rule itself
	}
	if len(by) == 0 || !slices.Contains(decided.removed, s.self()) && len(decided.cut) > 0 {
		// Cut with this node's realm (a release, a detach, a last layer):
		// the writers of the records whose cut the outcome keeps, not this
		// node's own record that lost to them.
		var cutters, writers []identity.NodeID
		for _, record := range current.Records {
			header := record.Header
			if len(header.Cut) == 0 {
				continue
			}
			writers = append(writers, header.Initiator.NodeID)
			if header.Initiator.NodeID != s.self() && slices.ContainsFunc(header.Cut, func(id realm.RealmID) bool { return slices.Contains(decided.cut, id) }) {
				cutters = append(cutters, header.Initiator.NodeID)
			}
		}
		by = cutters
		if len(by) == 0 {
			by = writers
		}
	}
	if len(by) == 0 {
		by = []identity.NodeID{s.self()}
	}
	slices.Sort(by)
	by = slices.Compact(by)
	status := StatusKicked
	if left && value.Leaving {
		status = StatusLeft
	}
	if value.Status != status || !slices.Equal(value.RemovedBy, by) {
		// The event names this node as its subject, as the other members'
		// kicked and left events name the removed nodes; the actor is who
		// removed it, or this node itself when it left (as rotationEvent).
		kind, actor := EventRemovedSelf, by[0]
		if status == StatusLeft {
			kind, actor = EventLeft, s.self()
		}
		value.event(Event{At: now, Kind: kind, Actor: actor, Nodes: []identity.NodeID{s.self()}, FromEpoch: current.From, ToEpoch: current.From + 1})
		s.noteCutLocked(value, current, decided, by, now)
	}
	value.Status, value.RemovedBy, value.Leaving = status, by, false
	value.RemovedAt = current.AcceptedAt
	if catchup {
		value.RemovedAt = now.Add(-ForkWindow)
	}
	current.Chosen = decided.chosen
	if !now.Before(value.RemovedAt.Add(ForkWindow)) {
		s.keys.forget(value.ID)
		value.KeysDropped = true
	}
}

// noteCutLocked records, on this node's own realm, that value, held as an
// ancestor, left below it by a release or a detach (11 §11.3, 15
// tree/release-detach: both sides record it; the member that released it
// records it itself). A cut by a last-layer mark is the mark's event.
func (s *Store) noteCutLocked(value *entry, current *level, decided outcome, by []identity.NodeID, now time.Time) {
	if value.Role != RoleAncestor || len(decided.cut) == 0 {
		return
	}
	record, ok := current.record(decided.chosen)
	if !ok {
		return
	}
	kind := EventKind("")
	switch record.Header.Cause {
	case CauseRelease:
		kind = EventReleased
	case CauseDetach:
		kind = EventDetached
	default:
		return
	}
	own := s.ownRealmLocked(value.Tree)
	if own == nil || !slices.Contains(decided.cut, own.ID) {
		return
	}
	for _, e := range own.Events {
		if e.Kind == kind && e.Realm == value.ID && e.ToEpoch == current.From+1 {
			return
		}
	}
	own.event(Event{At: now, Kind: kind, Actor: by[0], Realm: value.ID, FromEpoch: current.From, ToEpoch: current.From + 1})
}

// Catchup applies the rotation chain fetched from other members after this
// node missed rotations (11 §10.6). sources maps each former member the
// chain came from to the records it returned (possibly none). The chain must
// come from at least two distinct members of this node's last roster (one
// when only one other member existed): a kicked node alone could hide the
// record that kicked it. Fewer sources leave the realm behind.
func (s *Store) Catchup(id realm.RealmID, sources map[identity.NodeID][]RotationRecord, view View) (Applied, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return Applied{}, err
	}
	value := s.realms[id]
	if value == nil {
		return Applied{}, ErrUnknownRealm
	}
	if !value.holdsKeys() {
		return Applied{}, ErrNotMember
	}
	others := 0
	for _, m := range value.Members {
		if m.Node != s.self() {
			others++
		}
	}
	answered := 0
	pool := map[string]RotationRecord{}
	for node, records := range sources {
		if node == s.self() || value.memberIndex(node) < 0 {
			continue
		}
		answered++
		for _, record := range records {
			if record.Header.Realm != id || record.Validate() != nil {
				continue
			}
			if digest, err := record.Digest(); err == nil {
				pool[digest] = record
			}
		}
	}
	if answered < min(2, others) {
		return Applied{Realm: id, Epoch: value.Epoch, Status: value.Status}, ErrCatchupSources
	}
	result := Applied{Realm: id}
	saved := cloneEntry(value)
	for value.holdsKeys() {
		from := value.Epoch
		var batch []RotationRecord
		for _, record := range pool {
			if record.Header.FromEpoch == from {
				batch = append(batch, record)
			}
		}
		if len(batch) == 0 {
			break
		}
		slices.SortFunc(batch, func(a, b RotationRecord) int { return cmp.Compare(recordDigest(a), recordDigest(b)) })
		added := false
		for _, record := range batch {
			ok, err := s.addRecordLocked(value, record, view, true)
			added = added || ok
			if err != nil && !errors.Is(err, errSecurityEvent) && !errors.Is(err, ErrRejected) && !errors.Is(err, ErrWriterNotPlaced) {
				return Applied{}, err
			}
		}
		if !added && value.level(from) == nil {
			break
		}
		settled, err := s.settleLocked(value, from, view, true)
		if err != nil {
			return Applied{}, err
		}
		result.KeysChanged = result.KeysChanged || settled.KeysChanged
		result.Publish = append(result.Publish, settled.Publish...)
		if value.Epoch == from {
			break
		}
	}
	if stalled := value.level(value.Epoch); value.active() && stalled != nil && stalled.Chosen == "" {
		// Nothing here settled: forget what this attempt added, so records
		// from one bad source do not stick to the next attempt.
		value.Levels = slices.DeleteFunc(value.Levels, func(l level) bool { return l.From == value.Epoch })
		if before := saved.level(value.Epoch); before != nil {
			value.Levels = append(value.Levels, *before)
			slices.SortFunc(value.Levels, func(a, b level) int { return cmp.Compare(a.From, b.From) })
		}
	}
	if value.active() {
		gap := false
		for _, record := range pool {
			if record.Header.FromEpoch >= value.Epoch {
				gap = true
			}
		}
		switch {
		case !gap && value.Status == StatusBehind:
			value.Status = StatusCurrent
			value.event(Event{At: s.now(), Kind: EventCaughtUp, ToEpoch: value.Epoch})
		case gap && value.Status == StatusCurrent:
			// The chain goes further than this node could follow.
			value.Status = StatusBehind
			value.event(Event{At: s.now(), Kind: EventBehind, FromEpoch: value.Epoch})
		}
	}
	if err := s.commitLocked(true, true, false); err != nil {
		return Applied{}, err
	}
	result.Epoch, result.Status = value.Epoch, value.Status
	return result, nil
}

// Tick drops the keys of realms this node was removed from once the fork
// window has closed, prunes superseded keys and old chain levels outside the
// catch-up window (11 §10.6), and persists what changed.
func (s *Store) Tick() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	now := s.now()
	changed := false
	for _, value := range s.realms {
		if !value.active() && !value.KeysDropped && !now.Before(value.RemovedAt.Add(ForkWindow)) {
			s.keys.forget(value.ID)
			value.KeysDropped = true
			changed = true
		}
		if value.Role == RoleAncestor && (value.KeysDropped || s.ownRealmLocked(value.Tree) == nil) {
			// A realm this node held as an ancestor and was cut from, or
			// one whose tree this node is no longer a member of: nothing of
			// it stays once the keys are gone.
			s.keys.forget(value.ID)
			// A realm this node held as an ancestor and was cut from:
			// nothing of it stays once the keys are gone.
			delete(s.realms, value.ID)
			changed = true
			continue
		}
		kept := value.Levels[:0:0]
		for _, l := range value.Levels {
			old := l.From+1 < value.Epoch && (uint64(value.Epoch-l.From) > realmkey.CatchupEpochs || now.Sub(l.AcceptedAt) > realmkey.CatchupWindow)
			if old {
				changed = true
				continue
			}
			kept = append(kept, l)
		}
		value.Levels = kept
	}
	before, err := s.keys.exportSecret()
	if err != nil {
		return err
	}
	defer clear(before)
	s.keys.prune(now)
	after, err := s.keys.exportSecret()
	if err != nil {
		return err
	}
	defer clear(after)
	keyringChanged := changed || !bytes.Equal(before, after)
	if !changed && !keyringChanged {
		return nil
	}
	return s.commitLocked(changed, keyringChanged, false)
}

// ObserveMember records a member the directory verified: a member_profile of
// node MACed at epoch, with the recipient key it publishes (12 §3.3). A new
// node at the current epoch joins the roster; a known one updates its epoch,
// which the panel shows as current or behind.
func (s *Store) ObserveMember(id realm.RealmID, node identity.NodeID, recipient [32]byte, epoch realm.Epoch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	value := s.realms[id]
	if value == nil {
		return ErrUnknownRealm
	}
	if !value.active() {
		return ErrNotMember
	}
	if _, err := identity.ParseNodeID(string(node)); err != nil || epoch < realm.FirstEpoch {
		return ErrInvalidArgument
	}
	if epoch > value.Epoch {
		return nil // only a node holding K(epoch) verified it; not this one
	}
	if index := value.memberIndex(node); index >= 0 {
		known := value.Members[index]
		if !slices.Equal(known.Recipient, recipient[:]) {
			value.event(Event{At: s.now(), Kind: EventSecurity, Code: "recipient_changed", Actor: node})
			if err := s.commitLocked(true, false, false); err != nil {
				return err
			}
			return ErrRejected
		}
		if epoch <= known.Epoch {
			return nil
		}
		value.Members[index].Epoch = epoch
		return s.commitLocked(true, false, false)
	}
	if epoch != value.Epoch {
		return nil // a stale profile never adds a member
	}
	if len(value.Members) >= realm.MaxRealmMembers {
		return ErrRealmFull
	}
	value.Members = append(value.Members, member{Node: node, Recipient: append([]byte(nil), recipient[:]...), Epoch: epoch})
	slices.SortFunc(value.Members, func(a, b member) int { return cmp.Compare(a.Node, b.Node) })
	value.event(Event{At: s.now(), Kind: EventMemberJoined, Actor: node, ToEpoch: epoch})
	return s.commitLocked(true, false, false)
}

// ObserveEpoch records that a peer reported realm id at epoch. A newer epoch
// than this node's means it missed a rotation: the realm is behind.
func (s *Store) ObserveEpoch(id realm.RealmID, epoch realm.Epoch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	value := s.realms[id]
	if value == nil || value.Status != StatusCurrent || epoch <= value.Epoch {
		return nil
	}
	value.Status = StatusBehind
	value.event(Event{At: s.now(), Kind: EventBehind, FromEpoch: value.Epoch, ToEpoch: epoch})
	return s.commitLocked(true, false, false)
}
