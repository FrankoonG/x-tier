package realmstate

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestCreateAndJoinShareOneKey(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	c.expectAgreement(id, 1, []string{"a", "b", "c"}, "a", "b", "c")
	info := c.info("a", id)
	if info.Tree != realm.TreeOf(id) || info.Role != RoleMember || info.Name != "lab" || info.Members != 3 {
		t.Fatalf("info = %+v", info)
	}
	events, _ := c.node("a").store.Events(id)
	if events[0].Kind != EventCreated || events[len(events)-1].Kind != EventMemberJoined {
		t.Fatalf("events = %+v", events)
	}
	snapshot := c.node("b").store.Snapshot(realm.TreeOf(id))
	if len(snapshot.Realms) != 1 || len(snapshot.Realms[0].Members) != 3 || snapshot.Validate() != nil {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if got := realm.Evaluate(id, id, snapshot); !got.SameRealm {
		t.Fatalf("Evaluate on the store snapshot = %+v", got)
	}
}

func TestKickRotatesOnceAndInformsTheKickedNode(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d", "e")
	id := c.create("a", "b", "c", "d", "e")
	record, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id(), c.node("c").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	if record.Header.Cause != CauseKick || record.Header.FromEpoch != 1 || record.Header.ToEpoch != 2 {
		t.Fatalf("header = %+v", record.Header)
	}
	for _, kicked := range []string{"b", "c"} {
		if _, sealed := record.copyFor(c.node(kicked).id()); sealed {
			t.Fatalf("new key sealed to kicked node %s", kicked)
		}
	}
	c.deliver([]RotationRecord{record}, "b", "c", "d", "e")
	c.expectAgreement(id, 2, []string{"a", "d", "e"}, "a", "d", "e")
	c.expectRemoved(id, []string{"a"}, "b", "c")
	events, _ := c.node("d").store.Events(id)
	last := events[len(events)-1]
	if last.Kind != EventKicked || last.Actor != c.node("a").id() || len(last.Nodes) != 2 || last.FromEpoch != 1 || last.ToEpoch != 2 {
		t.Fatalf("event = %+v", last)
	}
	info := c.info("d", id)
	if info.LastRotation == nil || info.LastRotation.Cause != CauseKick || info.LastRotation.Initiator != c.node("a").id() {
		t.Fatalf("last rotation = %+v", info.LastRotation)
	}
	// The kicked node keeps its old key through the fork window, then
	// drops it; it can never act for the realm again.
	if _, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("a").id()}, View{}); !errors.Is(err, ErrNotMember) {
		t.Fatalf("kicked node kicks: %v", err)
	}
	if _, _, held := c.node("b").keys.current(id); !held {
		t.Fatal("kicked node dropped its key inside the fork window")
	}
	c.clock.advance(ForkWindow)
	if err := c.node("b").store.Tick(); err != nil {
		t.Fatal(err)
	}
	if _, _, held := c.node("b").keys.current(id); held {
		t.Fatal("kicked node keeps its key after the fork window")
	}
	// Members still hold the old key for catch-up.
	if _, held := c.node("a").keys.at(id, 1); !held {
		t.Fatal("old epoch pruned before the catch-up window")
	}
	// Removing the record drops it locally.
	if result, err := c.node("b").store.Leave(id, false); err != nil || !result.Removed {
		t.Fatalf("leave after kick = %+v, %v", result, err)
	}
	if _, ok := c.node("b").store.Realm(id); ok {
		t.Fatal("record kept after leave")
	}
}

func TestKickRefusesUnknownSelfAndDuplicateTargets(t *testing.T) {
	c := newCluster(t, "a", "b", "x")
	id := c.create("a", "b")
	store := c.node("a").store
	for name, nodes := range map[string][]identity.NodeID{
		"none":      nil,
		"self":      {c.node("a").id()},
		"duplicate": {c.node("b").id(), c.node("b").id()},
		"unknown":   {c.node("x").id()},
	} {
		if _, err := store.Kick(id, nodes, View{}); err == nil {
			t.Errorf("%s: kick accepted", name)
		}
	}
	if info := c.info("a", id); info.Epoch != 1 {
		t.Fatalf("refused kick rotated: %+v", info)
	}
}

func TestResetRotatesWithoutRemovingAnyone(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	before := c.info("a", id).Fingerprint
	record, err := c.node("c").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	c.deliver([]RotationRecord{record}, "a", "b")
	c.expectAgreement(id, 2, []string{"a", "b", "c"}, "a", "b", "c")
	if c.info("a", id).Fingerprint == before {
		t.Fatal("reset kept the key")
	}
}

func TestLeaveGoesThroughAnotherMember(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	result, err := c.node("b").store.Leave(id, false)
	if err != nil || result.Removed || result.Request == nil {
		t.Fatalf("leave = %+v, %v", result, err)
	}
	if !c.info("b", id).Leaving {
		t.Fatal("leaving not shown")
	}
	// A request signed by someone else for b is refused.
	forged := *result.Request
	forged.Node = c.node("c").identity.Public()
	if _, err := c.node("a").store.RotateForLeave(forged, View{}); err == nil {
		t.Fatal("forged leave request accepted")
	}
	record, err := c.node("a").store.RotateForLeave(*result.Request, View{})
	if err != nil {
		t.Fatal(err)
	}
	if record.Header.Cause != CauseLeave || record.Header.Initiator.NodeID != c.node("a").id() {
		t.Fatalf("header = %+v", record.Header)
	}
	c.deliver([]RotationRecord{record}, "b", "c")
	c.expectAgreement(id, 2, []string{"a", "c"}, "a", "c")
	if info := c.info("b", id); info.Status != StatusLeft {
		t.Fatalf("leaver status %s", info.Status)
	}
	c.expectRemoved(id, []string{"a"}, "b")
	events, _ := c.node("c").store.Events(id)
	if last := events[len(events)-1]; last.Kind != EventLeft || last.Actor != c.node("b").id() {
		t.Fatalf("event = %+v", last)
	}
}

func TestLeaveLastMemberOrForceDropsLocally(t *testing.T) {
	c := newCluster(t, "a", "b")
	solo := c.create("a")
	if result, err := c.node("a").store.Leave(solo, false); err != nil || !result.Removed {
		t.Fatalf("last member leave = %+v, %v", result, err)
	}
	if _, _, held := c.node("a").keys.current(solo); held {
		t.Fatal("key kept after leaving")
	}
	shared := c.create("a", "b")
	if result, err := c.node("b").store.Leave(shared, true); err != nil || !result.Removed {
		t.Fatalf("forced leave = %+v, %v", result, err)
	}
	if _, ok := c.node("b").store.Realm(shared); ok {
		t.Fatal("forced leave kept the record")
	}
}

func TestMutualKickRemovesBothAndResolves(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	ab, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	ba, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("a").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	// c and d see the two records in opposite orders.
	resolveC := c.deliver([]RotationRecord{ab, ba}, "c")
	resolveD := c.deliver([]RotationRecord{ba, ab}, "d")
	if len(resolveC) != 1 || len(resolveD) != 1 {
		t.Fatalf("resolves written: c %d, d %d", len(resolveC), len(resolveD))
	}
	for _, resolve := range append(resolveC, resolveD...) {
		header := resolve.Header
		if header.Cause != CauseResolve || len(header.Removed) != 2 {
			t.Fatalf("resolve header = %+v", header)
		}
	}
	all := []RotationRecord{ab, ba, resolveC[0], resolveD[0]}
	c.deliver(all, "a", "b", "c", "d")
	c.expectAgreement(id, 2, []string{"c", "d"}, "c", "d")
	c.expectRemoved(id, nil, "a", "b")
	// Late arrivals of the same records change nothing.
	if published := c.deliver(all, "c", "d"); len(published) != 0 {
		t.Fatalf("settled nodes wrote more records: %d", len(published))
	}
	c.expectAgreement(id, 2, []string{"c", "d"}, "c", "d")
}

func TestKickedNodeCounterKickTakesOnlyTheKicker(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	kick, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	// b still holds K(1) and forges "b kicks a, c and d".
	counter, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("a").id(), c.node("c").id(), c.node("d").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	published := c.deliver([]RotationRecord{kick, counter}, "c", "d")
	c.deliver(published, "a", "b", "c", "d")
	c.deliver([]RotationRecord{kick, counter}, "a", "b")
	c.expectAgreement(id, 2, []string{"c", "d"}, "c", "d")
	c.expectRemoved(id, nil, "a", "b")
}

func TestKickedNodeRecordIsNeverAdopted(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	kick, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	kickDigest, _ := kick.Digest()
	// b, about to be kicked, grinds resets until one sorts before the kick.
	grind := func(sealOnlyToSelf bool) RotationRecord {
		b := c.node("b")
		for attempt := 0; attempt < 500; attempt++ {
			b.store.mu.Lock()
			value := b.store.realms[id]
			saved := value.Members
			if sealOnlyToSelf {
				value.Members = []member{saved[value.memberIndex(b.id())]}
			}
			forged, err := b.store.writeRecordLocked(value, 1, CauseReset, []identity.NodeID{}, nil, nil, "", View{})
			value.Members = saved
			b.store.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if digest, _ := forged.Digest(); digest < kickDigest {
				return forged
			}
		}
		t.Fatal("no smaller digest found")
		return RotationRecord{}
	}
	// A key sealed only to b never enters the fork set of a node it skips.
	selfOnly := grind(true)
	if _, err := c.node("c").store.ApplyRotation(selfOnly, View{}); !errors.Is(err, ErrRejected) {
		t.Fatalf("self-only record = %v", err)
	}
	events, _ := c.node("c").store.Events(id)
	if last := events[len(events)-1]; last.Code != "missing_copy" {
		t.Fatalf("event = %+v", last)
	}
	// A fully sealed one may be adopted while it is the only record, but
	// the kick disputes b and replaces its key everywhere.
	sealed := grind(false)
	c.deliver([]RotationRecord{sealed}, "c")
	if info := c.info("c", id); info.Fingerprint != sealed.Header.Fingerprint {
		t.Fatalf("lone record not adopted: %+v", info)
	}
	c.deliver([]RotationRecord{kick}, "c")
	c.deliver([]RotationRecord{sealed, kick}, "a")
	c.expectAgreement(id, 2, []string{"a", "c"}, "a", "c")
	if got := c.info("c", id).Fingerprint; got != kick.Header.Fingerprint {
		t.Fatalf("adopted %s, want the kick's key %s", got, kick.Header.Fingerprint)
	}
}

func TestConcurrentKicksOfDifferentNodesBothApply(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "x", "y")
	id := c.create("a", "b", "c", "x", "y")
	kickX, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("x").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	kickY, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("y").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	published := c.deliver([]RotationRecord{kickX, kickY}, "a", "b", "c")
	c.deliver(published, "a", "b", "c", "x", "y")
	c.deliver([]RotationRecord{kickX, kickY}, "x", "y")
	c.expectAgreement(id, 2, []string{"a", "b", "c"}, "a", "b", "c")
	c.expectRemoved(id, nil, "x", "y")
}

func TestLateForkIsRejected(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	first, err := c.node("a").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	late, err := c.node("b").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	c.deliver([]RotationRecord{first}, "c")
	c.clock.advance(ForkWindow + 1)
	if _, err := c.node("c").store.ApplyRotation(late, View{}); !errors.Is(err, ErrLateFork) {
		t.Fatalf("late fork = %v", err)
	}
	events, _ := c.node("c").store.Events(id)
	if last := events[len(events)-1]; last.Kind != EventSecurity || last.Code != "late_fork" || last.Actor != c.node("b").id() {
		t.Fatalf("event = %+v", last)
	}
	if info := c.info("c", id); info.Epoch != 2 || info.Fingerprint != first.Header.Fingerprint {
		t.Fatalf("late fork changed state: %+v", info)
	}
}

func TestRecordVerificationFailures(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	other := c.create("a")
	record, err := c.node("a").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	apply := func(r RotationRecord) error {
		_, err := c.node("c").store.ApplyRotation(r, View{})
		return err
	}
	lastEvent := func() Event {
		events, _ := c.node("c").store.Events(id)
		return events[len(events)-1]
	}
	// A tampered header no longer matches the MAC: rejected silently.
	tampered := record
	tampered.Header.RosterNext = []identity.NodeID{c.node("a").id()}
	if err := apply(tampered); !errors.Is(err, ErrRejected) {
		t.Fatalf("tampered = %v", err)
	}
	if lastEvent().Kind == EventSecurity {
		t.Fatal("an unauthenticated record left a security event")
	}
	// A record for another realm's key does not verify here.
	wrong := record
	wrong.Header.Realm = other
	if err := apply(wrong); err == nil {
		t.Fatal("record of another realm accepted")
	}
	// A key holder re-signing under another identity fails the signature.
	resigned := record
	resigned.Header.Initiator = c.node("b").identity.Public()
	remac(t, c.node("a"), id, &resigned)
	if err := apply(resigned); !errors.Is(err, ErrRejected) || lastEvent().Code != "bad_signature" {
		t.Fatalf("re-signed = %v, %+v", err, lastEvent())
	}
	// A copy cut from one record and pasted into another does not open.
	pasted, err := c.node("b").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(pasted.Sealed, func(s SealedCopy) bool { return s.Recipient == c.node("c").id() })
	source, _ := record.copyFor(c.node("c").id())
	pasted.Sealed[index].Sealed = source.Sealed
	remac(t, c.node("b"), id, &pasted)
	resign(t, c.node("b"), &pasted)
	if err := apply(pasted); !errors.Is(err, ErrRejected) || lastEvent().Code != "bad_copy" {
		t.Fatalf("pasted copy = %v, %+v", err, lastEvent())
	}
	if err := apply(record); err != nil {
		t.Fatalf("genuine record: %v", err)
	}
	if info := c.info("c", id); info.Epoch != 2 || info.Fingerprint != record.Header.Fingerprint {
		t.Fatalf("after genuine record: %+v", info)
	}
}

// remac recomputes a record's MAC with holder's key, as a key holder could.
func remac(t *testing.T, holder *testNode, id realm.RealmID, record *RotationRecord) {
	t.Helper()
	key, ok := holder.keys.at(id, record.Header.FromEpoch)
	if !ok {
		t.Fatal("holder lacks the key")
	}
	input, _ := record.macInput()
	record.MAC, _ = holder.keys.mac(key, id, record.Header.FromEpoch, input)
}

func resign(t *testing.T, signer *testNode, record *RotationRecord) {
	t.Helper()
	message, _ := record.signedMessage()
	signature, err := signer.identity.Sign(rotationPurpose, message)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature = signature
}

func TestNonHolderInitiatorIsRejected(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "outsider")
	id := c.create("a", "b", "c")
	record, err := c.node("a").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	// The outsider got K(1) (a leaked key) but never published a profile.
	outsider := record
	outsider.Header.Initiator = c.node("outsider").identity.Public()
	remac(t, c.node("a"), id, &outsider)
	resign(t, c.node("outsider"), &outsider)
	if _, err := c.node("c").store.ApplyRotation(outsider, View{}); !errors.Is(err, ErrRejected) {
		t.Fatalf("outsider = %v", err)
	}
	events, _ := c.node("c").store.Events(id)
	if last := events[len(events)-1]; last.Code != "not_a_holder" {
		t.Fatalf("event = %+v", last)
	}
}

func TestRotationAheadMarksBehind(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	first, _ := c.node("a").store.Rotate(id, View{})
	c.deliver([]RotationRecord{first}, "b")
	second, err := c.node("b").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := c.node("c").store.ApplyRotation(second, View{})
	if err != nil || applied.Status != StatusBehind {
		t.Fatalf("applied = %+v, %v", applied, err)
	}
	if _, err := c.node("c").store.Kick(id, []identity.NodeID{c.node("a").id()}, View{}); !errors.Is(err, ErrBehind) {
		t.Fatalf("behind node kicks: %v", err)
	}
	if err := c.node("a").store.ObserveEpoch(id, 9); err != nil || c.info("a", id).Status != StatusBehind {
		t.Fatalf("ObserveEpoch: %v %+v", err, c.info("a", id))
	}
}

func TestCatchupFollowsTheChainFromTwoMembers(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	// d is offline for two rotations: a kicks b, then c resets.
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	c.deliver([]RotationRecord{kick}, "b", "c")
	reset, err := c.node("c").store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	c.deliver([]RotationRecord{reset}, "a")
	d := c.node("d").store
	if err := d.ObserveEpoch(id, 3); err != nil {
		t.Fatal(err)
	}
	// Only the kicked node answers, and it hides the record that kicked it.
	if _, err := d.Catchup(id, map[identity.NodeID][]RotationRecord{c.node("b").id(): nil}, View{}); !errors.Is(err, ErrCatchupSources) {
		t.Fatalf("one source = %v", err)
	}
	if info := c.info("d", id); info.Status != StatusBehind || info.Epoch != 1 {
		t.Fatalf("after one source: %+v", info)
	}
	// Nodes outside the last roster do not count as sources.
	stranger := newCluster(t, "z").node("z").id()
	if _, err := d.Catchup(id, map[identity.NodeID][]RotationRecord{c.node("b").id(): nil, stranger: c.node("a").store.Chain(id, 1)}, View{}); !errors.Is(err, ErrCatchupSources) {
		t.Fatalf("stranger source = %v", err)
	}
	applied, err := d.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("b").id(): nil,
		c.node("a").id(): c.node("a").store.Chain(id, 1),
	}, View{})
	if err != nil || !applied.KeysChanged {
		t.Fatalf("catchup = %+v, %v", applied, err)
	}
	c.expectAgreement(id, 3, []string{"a", "c", "d"}, "a", "c", "d")
	events, _ := d.Events(id)
	if last := events[len(events)-1]; last.Kind != EventCaughtUp {
		t.Fatalf("event = %+v", last)
	}
}

func TestCatchupShowsAKickedNodeItsRemoval(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	c.deliver([]RotationRecord{kick}, "c")
	b := c.node("b").store
	applied, err := b.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("a").id(): c.node("a").store.Chain(id, 1),
		c.node("c").id(): c.node("c").store.Chain(id, 1),
	}, View{})
	if err != nil || applied.Status != StatusKicked {
		t.Fatalf("catchup = %+v, %v", applied, err)
	}
	c.expectRemoved(id, []string{"a"}, "b")
	if _, _, held := c.node("b").keys.current(id); held {
		t.Fatal("a node learning of its removal by catch-up keeps the key")
	}
}

func TestMemberLimit(t *testing.T) {
	c := newCluster(t, "a", "b")
	id := c.create("a")
	store := c.node("a").store
	for index := 1; index < realm.MaxRealmMembers; index++ {
		node := testMemberID(index)
		if err := store.ObserveMember(id, node, [32]byte{byte(index)}, 1); err != nil {
			t.Fatalf("member %d: %v", index, err)
		}
	}
	if err := store.ObserveMember(id, testMemberID(999), [32]byte{9}, 1); !errors.Is(err, ErrRealmFull) {
		t.Fatalf("65th member = %v", err)
	}
	view := c.viewFrom(c.node("a"), id)
	epoch, key, _ := c.node("a").keys.current(id)
	b := c.node("b").store
	b.mu.Lock()
	_, err := b.joinLocked(id, "lab", epoch, key, view)
	b.mu.Unlock()
	if !errors.Is(err, ErrRealmFull) {
		t.Fatalf("join into a full realm = %v", err)
	}
}

func testMemberID(index int) identity.NodeID {
	public := make([]byte, 32)
	public[0], public[1], public[2] = 'M', byte(index), byte(index>>8)
	id, err := identity.NewNodeID(public)
	if err != nil {
		panic(err)
	}
	return id
}

func TestJoinChecks(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a")
	epoch, key, _ := c.node("a").keys.current(id)
	view := c.viewFrom(c.node("a"), id)
	b := c.node("b").store
	join := func(epoch realm.Epoch, view View) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		_, err := b.joinLocked(id, "lab", epoch, key, view)
		return err
	}
	if err := join(epoch+1, view); !errors.Is(err, ErrTokenSuperseded) {
		t.Fatalf("superseded token = %v", err)
	}
	if err := join(epoch, View{}); err == nil {
		t.Fatal("join without a view accepted")
	}
	// b already belongs to another realm that the view shows in this tree.
	mine := c.create("b")
	tree := view
	tree.Tree.Realms = append(tree.Tree.Realms, realm.TreeRealm{ID: mine, Parent: id, Epoch: 1, Members: []identity.NodeID{c.node("b").id()}})
	if err := join(epoch, tree); !errors.Is(err, ErrTreeConflict) {
		t.Fatalf("second realm in one tree = %v", err)
	}
	if err := join(epoch, view); err != nil {
		t.Fatal(err)
	}
	if err := join(epoch, view); !errors.Is(err, ErrAlreadyMember) {
		t.Fatalf("second join = %v", err)
	}
	preview, err := c.node("c").store.PrepareJoin(tokenFor(id, epoch), view)
	if err != nil || preview.Realm != id || preview.Members != 2 {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	if _, ok := c.node("c").store.Realm(id); ok {
		t.Fatal("preview joined")
	}
}

func TestPublicOutputCarriesNoKeyMaterial(t *testing.T) {
	c := newCluster(t, "a", "b")
	id := c.create("a", "b")
	record, _ := c.node("a").store.Rotate(id, View{})
	c.deliver([]RotationRecord{record}, "b")
	_, key, _ := c.node("b").keys.current(id)
	secret := keyName(key)
	info, _ := c.node("b").store.Realm(id)
	members, _ := c.node("b").store.Members(id)
	events, _ := c.node("b").store.Events(id)
	for name, value := range map[string]any{"info": info, "members": members, "events": events, "realms": c.node("b").store.Realms()} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("%s carries key material", name)
		}
	}
}

func tokenFor(id realm.RealmID, epoch realm.Epoch) realmkey.JoinToken {
	return realmkey.JoinToken{RealmID: id, RealmName: "lab", Epoch: epoch}
}

func TestStatePersistsAcrossReopen(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("c").id()}, View{})
	c.deliver([]RotationRecord{kick}, "b", "c")
	for _, name := range []string{"a", "b", "c"} {
		before := c.info(name, id)
		c.node(name).open(t)
		if after := c.info(name, id); after.Epoch != before.Epoch || after.Status != before.Status || after.Fingerprint != before.Fingerprint {
			t.Fatalf("%s: reopened %+v, was %+v", name, after, before)
		}
	}
	c.expectAgreement(id, 2, []string{"a", "b"}, "a", "b")
	if generation := c.node("a").store.KeyGeneration(); generation == 0 {
		t.Fatal("key generation not advanced")
	}
	if c.node("a").state.objects[statestore.RealmDirectory].data == nil {
		t.Fatal("ledger not persisted")
	}
}

// Both sides of a long partition rotate the same epoch and see the other's
// record only after the window (11 §10.5): the record of a member still on
// this node's chain marks the realm split, with both chains, and nothing
// merges. A late counter-rotation by a node this chain removed is a
// security event only.
func TestLateForkFromAMemberMarksASplit(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	sideA, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	sideB, err := c.node("c").store.Kick(id, []identity.NodeID{c.node("d").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	c.deliver([]RotationRecord{sideA}, "d")
	c.clock.advance(ForkWindow + time.Minute)
	if _, err := c.node("a").store.ApplyRotation(sideB, View{}); !errors.Is(err, ErrLateFork) {
		t.Fatalf("late record from the other side = %v", err)
	}
	info := c.info("a", id)
	if info.Split == nil || len(info.Split.Chains) != 2 || !info.Split.Chains[0].Adopted || info.Split.Chains[1].Initiator != c.node("c").id() {
		t.Fatalf("a after the other side's record: %+v", info.Split)
	}
	if info.Epoch != 2 || info.Fingerprint != sideA.Header.Fingerprint || info.Members != 3 {
		t.Fatalf("the split changed a's chain: %+v", info)
	}
	if _, err := c.node("a").store.ApplyRotation(sideB, View{}); !errors.Is(err, ErrLateFork) {
		t.Fatalf("the same record again = %v", err)
	}
	if info := c.info("a", id); len(info.Split.Chains) != 2 {
		t.Fatalf("a repeated record added a chain: %+v", info.Split)
	}
	events, _ := c.node("a").store.Events(id)
	splits := 0
	for _, e := range events {
		if e.Kind == EventSplit {
			splits++
		}
	}
	if splits != 1 {
		t.Fatalf("%d split events, want 1", splits)
	}

	// b was removed on a's chain: its late counter-kick is no split.
	forged, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("a").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.node("d").store.ApplyRotation(forged, View{}); !errors.Is(err, ErrLateFork) {
		t.Fatalf("late counter-kick = %v", err)
	}
	if info := c.info("d", id); info.Split != nil {
		t.Fatalf("a removed node's late record marked a split: %+v", info.Split)
	}
}
