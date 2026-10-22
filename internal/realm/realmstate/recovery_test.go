package realmstate

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// A rotation commits the ledger (with this node's sealed copy) first and the
// keyring second. A crash between them must leave the node on the new epoch
// with the right key after reload and after a fresh start.
func TestCrashBetweenLedgerAndKeyringRecoversTheKey(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	a := c.node("a")
	a.state.failCommit(2)
	if _, err := a.store.Kick(id, []identity.NodeID{c.node("b").id()}, View{}); !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatalf("kick = %v", err)
	}
	chain := a.store.Chain(id, 1)
	if len(chain) != 1 || chain[0].Header.Cause != CauseKick {
		t.Fatalf("the committed record is not in the chain: %d", len(chain))
	}
	c.expectAgreement(id, 2, []string{"a", "c"}, "a")
	a.open(t)
	c.expectAgreement(id, 2, []string{"a", "c"}, "a")
	// The record is still there to publish, and members converge on it.
	c.deliver(a.store.Chain(id, 1), "b", "c")
	c.expectAgreement(id, 2, []string{"a", "c"}, "a", "c")
}

func TestCrashBeforeTheLedgerCommitChangesNothing(t *testing.T) {
	c := newCluster(t, "a", "b")
	id := c.create("a", "b")
	before := c.info("a", id)
	a := c.node("a")
	a.state.failCommit(1)
	if _, err := a.store.Kick(id, []identity.NodeID{c.node("b").id()}, View{}); err == nil {
		t.Fatal("kick succeeded without a commit")
	}
	after := c.info("a", id)
	if after.Epoch != before.Epoch || after.Fingerprint != before.Fingerprint || after.Members != 2 {
		t.Fatalf("state moved: %+v, was %+v", after, before)
	}
	if len(a.store.Chain(id, 1)) != 0 {
		t.Fatal("an uncommitted record is in the chain")
	}
	a.open(t)
	c.expectAgreement(id, 1, []string{"a", "b"}, "a", "b")
}

func TestReceiverCrashMidRotationRecovers(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	record, _ := c.node("a").store.Rotate(id, View{})
	receiver := c.node("c")
	receiver.state.failCommit(2)
	if _, err := receiver.store.ApplyRotation(record, View{}); err == nil {
		t.Fatal("apply succeeded without its keyring commit")
	}
	receiver.open(t)
	c.expectAgreement(id, 2, []string{"a", "b", "c"}, "a", "c")
}

// The key adopted for an epoch can be replaced when the fork settles
// differently (11 §10.5 rule 6). A crash between the ledger naming the new
// choice and the keyring holding it is repaired with ReplaceCurrent.
func TestCrashDuringKeyReplacementRecovers(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	reset, _ := c.node("b").store.Rotate(id, View{})
	c.deliver([]RotationRecord{reset}, "c")
	receiver := c.node("c")
	if c.info("c", id).Fingerprint != reset.Header.Fingerprint {
		t.Fatal("lone reset not adopted")
	}
	receiver.state.failCommit(2)
	if _, err := receiver.store.ApplyRotation(kick, View{}); err == nil {
		t.Fatal("replacement succeeded without its keyring commit")
	}
	receiver.open(t)
	if info := c.info("c", id); info.Fingerprint != kick.Header.Fingerprint || info.Status != StatusCurrent {
		t.Fatalf("after recovery: %+v", info)
	}
	c.deliver([]RotationRecord{reset}, "a")
	c.expectAgreement(id, 2, []string{"a", "c"}, "a", "c")
}

func TestKeyWithoutLedgerEntryIsDropped(t *testing.T) {
	c := newCluster(t, "a")
	a := c.node("a")
	a.state.failCommit(2) // Create commits the keyring first, then the ledger.
	if _, err := a.store.Create("lab"); err == nil {
		t.Fatal("create succeeded without its ledger commit")
	}
	if realms := a.keys.realms(); len(realms) != 0 {
		t.Fatalf("orphan keys kept: %v", realms)
	}
	a.open(t)
	if len(a.store.Realms()) != 0 || len(a.keys.realms()) != 0 {
		t.Fatal("orphan realm after reopen")
	}
}

func restoreFrom(t *testing.T, c *cluster, name string, backup *memoryState) {
	t.Helper()
	n := c.node(name)
	n.state = backup
	n.open(t)
}

func TestRestoredBackupStartsBehindAndCatchesUp(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	backupA, backupB := c.node("a").state.backup(), c.node("b").state.backup()
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	c.deliver([]RotationRecord{kick}, "b", "c", "d")

	// a comes back from its pre-kick backup: behind, refuses to act.
	restoreFrom(t, c, "a", backupA)
	info := c.info("a", id)
	if info.Status != StatusBehind || info.Epoch != 1 {
		t.Fatalf("restored = %+v", info)
	}
	events, _ := c.node("a").store.Events(id)
	if last := events[len(events)-1]; last.Kind != EventRestored {
		t.Fatalf("event = %+v", last)
	}
	for name, err := range map[string]error{
		"kick": func() error {
			_, err := c.node("a").store.Kick(id, []identity.NodeID{c.node("c").id()}, View{})
			return err
		}(),
		"rotate": func() error { _, err := c.node("a").store.Rotate(id, View{}); return err }(),
		"token":  func() error { _, err := c.node("a").store.Token(id, nil); return err }(),
	} {
		if !errors.Is(err, ErrBehind) {
			t.Errorf("%s while restored: %v", name, err)
		}
	}
	// The record a wrote before its backup was taken is gone from its own
	// chain, but members still hold it.
	if _, err := c.node("a").store.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("c").id(): c.node("c").store.Chain(id, 1),
		c.node("d").id(): c.node("d").store.Chain(id, 1),
	}, View{}); err != nil {
		t.Fatal(err)
	}
	c.expectAgreement(id, 2, []string{"a", "c", "d"}, "a", "c", "d")

	// b, kicked, restores its pre-kick backup: it cannot get back in.
	restoreFrom(t, c, "b", backupB)
	if info := c.info("b", id); info.Status != StatusBehind {
		t.Fatalf("restored kicked node = %+v", info)
	}
	applied, err := c.node("b").store.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("c").id(): c.node("c").store.Chain(id, 1),
		c.node("d").id(): c.node("d").store.Chain(id, 1),
	}, View{})
	if err != nil || applied.Status != StatusKicked {
		t.Fatalf("restored kicked node catches up: %+v, %v", applied, err)
	}
	if _, _, held := c.node("b").keys.current(id); held {
		t.Fatal("restored kicked node holds a key")
	}
}

func TestRestoredBackupWithNothingMissedBecomesCurrent(t *testing.T) {
	c := newCluster(t, "a", "b", "c")
	id := c.create("a", "b", "c")
	restoreFrom(t, c, "a", c.node("a").state.backup())
	if c.info("a", id).Status != StatusBehind {
		t.Fatal("restore not behind")
	}
	if _, err := c.node("a").store.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("b").id(): nil, c.node("c").id(): nil,
	}, View{}); err != nil {
		t.Fatal(err)
	}
	c.expectAgreement(id, 1, []string{"a", "b", "c"}, "a", "b", "c")
}

func TestCorruptLedgerRefusesToOpen(t *testing.T) {
	c := newCluster(t, "a")
	c.create("a")
	n := c.node("a")
	stored := n.state.objects[statestore.RealmDirectory]
	stored.data = append(slices.Clone(stored.data[:len(stored.data)-1]), []byte(`,"extra":1}`)...)
	n.state.objects[statestore.RealmDirectory] = stored
	if _, err := open(n.state, n.identity, newFakeBackend(n.public), n.clock.Now); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("open = %v", err)
	}
	// A ledger written for another node identity is refused too.
	other := newCluster(t, "z").node("z")
	c2 := newCluster(t, "a")
	c2.create("a")
	if _, err := open(c2.node("a").state, other.identity, newFakeBackend(other.public), other.clock.Now); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("foreign ledger = %v", err)
	}
}

// A kicked node can inject a fork after the window: members reject it as
// late, but a node catching up ignores the window. It must not resolve such
// a fork itself (that would split it from the members); it stays behind
// until a chain without the injected record arrives.
func TestCatchupNeverResolvesAForkTheMembersRejected(t *testing.T) {
	c := newCluster(t, "a", "b", "c", "d")
	id := c.create("a", "b", "c", "d")
	kick, _ := c.node("a").store.Kick(id, []identity.NodeID{c.node("b").id()}, View{})
	c.deliver([]RotationRecord{kick}, "c")
	c.clock.advance(ForkWindow + time.Minute)
	forged, err := c.node("b").store.Kick(id, []identity.NodeID{c.node("a").id()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.node("c").store.ApplyRotation(forged, View{}); !errors.Is(err, ErrLateFork) {
		t.Fatalf("member accepted a late fork: %v", err)
	}
	d := c.node("d").store
	applied, err := d.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("b").id(): {forged},
		c.node("c").id(): c.node("c").store.Chain(id, 1),
	}, View{})
	if err != nil || len(applied.Publish) != 0 || applied.Status != StatusBehind || applied.Epoch != 1 {
		t.Fatalf("catch-up with an injected fork = %+v, %v", applied, err)
	}
	applied, err = d.Catchup(id, map[identity.NodeID][]RotationRecord{
		c.node("a").id(): c.node("a").store.Chain(id, 1),
		c.node("c").id(): c.node("c").store.Chain(id, 1),
	}, View{})
	if err != nil {
		t.Fatal(err)
	}
	c.expectAgreement(id, 2, []string{"a", "c", "d"}, "a", "c", "d")
}
