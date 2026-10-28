package realmstate

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// chainFixture is A{a1} > B{b1,b2} > C{c1} > D{d1,d2} on the production
// backend, every holder of every realm holding its first key: the adopters
// took it from the token, the others from hand-overs (11 §11.2).
type chainFixture struct {
	t                      *testing.T
	a1, b1, b2, c1, d1, d2 *realNode
	A, B, C, D             realm.RealmID
	tree                   map[*realNode]realm.TreeID
	names                  map[identity.NodeID]string
}

func (f *chainFixture) all() []*realNode { return []*realNode{f.a1, f.b1, f.b2, f.c1, f.d1, f.d2} }

func (f *chainFixture) recipients() map[identity.NodeID]realmkey.RecipientPublicKey {
	out := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, n := range f.all() {
		out[n.identity.NodeID()] = n.recipient.Public()
	}
	return out
}

func nodeIDs(list ...*realNode) []identity.NodeID {
	var out []identity.NodeID
	for _, n := range list {
		out = append(out, n.identity.NodeID())
	}
	slices.Sort(out)
	return out
}

// view is the whole tree; markB and markC put last-layer marks on B and C.
func (f *chainFixture) view(markB, markC bool) View {
	return View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.A), Realms: []realm.TreeRealm{
		{ID: f.A, Epoch: 1, Members: nodeIDs(f.a1)},
		{ID: f.B, Parent: f.A, LastLayer: markB, Epoch: 1, Members: nodeIDs(f.b1, f.b2)},
		{ID: f.C, Parent: f.B, LastLayer: markC, Epoch: 1, Members: nodeIDs(f.c1)},
		{ID: f.D, Parent: f.C, Epoch: 1, Members: nodeIDs(f.d1, f.d2)},
	}}, Recipients: f.recipients()}
}

// blind is what a D member sees once it moved to a key C's members do not
// share: its own realm below a parent whose cards no longer reach it (15
// via/double-handoff: d1 lost C's member cards). Nobody above D is placed.
func (f *chainFixture) blind() View {
	return View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.D), Realms: []realm.TreeRealm{
		{ID: f.C, Epoch: 1},
		{ID: f.D, Parent: f.C, Epoch: 2, Members: nodeIDs(f.d1, f.d2)},
	}}, Recipients: f.recipients()}
}

func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := &chainFixture{t: t, a1: newRealNode(t, "a1"), b1: newRealNode(t, "b1"), b2: newRealNode(t, "b2"), c1: newRealNode(t, "c1"),
		d1: newRealNode(t, "d1"), d2: newRealNode(t, "d2")}
	f.names = map[identity.NodeID]string{}
	for name, n := range map[string]*realNode{"a1": f.a1, "b1": f.b1, "b2": f.b2, "c1": f.c1, "d1": f.d1, "d2": f.d2} {
		f.names[n.identity.NodeID()] = name
	}
	create := func(founder *realNode, name string, joiners ...*realNode) realm.RealmID {
		info, err := founder.store.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, joiner := range joiners {
			if _, err := joiner.store.Join(tokenOf(t, founder, info.ID), founder.view(t, info.ID)); err != nil {
				t.Fatal(err)
			}
			if err := founder.store.ObserveMember(info.ID, joiner.identity.NodeID(), joiner.recipient.Public(), 1); err != nil {
				t.Fatal(err)
			}
		}
		return info.ID
	}
	f.A, f.B, f.C, f.D = create(f.a1, "A"), create(f.b1, "B", f.b2), create(f.c1, "C"), create(f.d1, "D", f.d2)
	f.tree = map[*realNode]realm.TreeID{f.a1: realm.TreeOf(f.A), f.b1: realm.TreeOf(f.B), f.b2: realm.TreeOf(f.B),
		f.c1: realm.TreeOf(f.C), f.d1: realm.TreeOf(f.D), f.d2: realm.TreeOf(f.D)}
	full := f.view(false, false)
	part := func(ids ...realm.RealmID) View {
		out := View{Tree: realm.TreeSnapshot{Tree: full.Tree.Tree}, Recipients: full.Recipients}
		for _, listed := range full.Tree.Realms {
			if slices.Contains(ids, listed.ID) {
				if !slices.Contains(ids, listed.Parent) {
					listed.Parent = ""
				}
				out.Tree.Realms = append(out.Tree.Realms, listed)
			}
		}
		return out
	}
	// Bottom up, each adoption takes a top-level realm.
	adopt := func(adopter *realNode, parent realm.RealmID, founder *realNode, child realm.RealmID, below ...realm.RealmID) {
		if _, err := adopter.store.Adopt(parent, tokenOf(t, founder, child), AdoptView{Child: part(append([]realm.RealmID{child}, below...)...), Own: part(parent)}); err != nil {
			t.Fatalf("adopt: %v", err)
		}
	}
	adopt(f.c1, f.C, f.d1, f.D)
	adopt(f.b1, f.B, f.c1, f.C, f.D)
	adopt(f.a1, f.A, f.b1, f.B, f.C, f.D)
	for _, n := range f.all() {
		if _, err := n.store.SyncTree(f.tree[n], full); err != nil {
			t.Fatal(err)
		}
	}
	// Every holder hands the keys it holds to the recognising members that
	// miss them, as the sync service does, until nobody misses one.
	for range 8 {
		progress := false
		for _, n := range f.all() {
			missing := n.store.Missing(f.tree[n], full)
			ids := make([]realm.RealmID, 0, len(missing))
			for id := range missing {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			for _, id := range ids {
				record, err := n.store.Handover([]realm.RealmID{id}, missing[id], full)
				if errors.Is(err, ErrNothingToHand) {
					continue
				}
				if err != nil {
					t.Fatalf("hand-over of %s: %v", f.realmName(id), err)
				}
				progress = true
				for _, other := range f.all() {
					if other == n {
						continue
					}
					result, err := other.store.ApplyHandover(f.tree[other], record, full)
					if err != nil || len(result.Held) == 0 || len(record.copiesFor(other.identity.NodeID())) == 0 {
						continue
					}
					if err := n.store.RecordDelivered(record, other.identity.NodeID(), result.Held); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		if !progress {
			break
		}
	}
	for _, n := range f.all() {
		if info, ok := n.store.Realm(f.D); !ok || info.Status != StatusCurrent || info.Epoch != 1 {
			t.Fatalf("%s does not hold D at its first epoch: %+v", f.names[n.identity.NodeID()], info)
		}
	}
	return f
}

func (f *chainFixture) realmName(id realm.RealmID) string {
	for name, known := range map[string]realm.RealmID{"A": f.A, "B": f.B, "C": f.C, "D": f.D} {
		if known == id {
			return name
		}
	}
	return string(id)
}

func (f *chainFixture) name(n *realNode) string { return f.names[n.identity.NodeID()] }

// apply offers record to n under view. A refusal is logged, not fatal: what
// counts is where the nodes end up.
func (f *chainFixture) apply(n *realNode, record RotationRecord, view View) {
	f.t.Helper()
	if _, err := n.store.ApplyRotation(record, view); err != nil {
		f.t.Logf("%s refuses %s's D %d→%d: %v", f.name(n), f.names[record.Header.Initiator.NodeID], record.Header.FromEpoch, record.Header.ToEpoch, err)
	}
}

// expectD checks that every named node is a current holder of D at epoch with
// the key whose fingerprint is want, and never recorded a holder of the epoch
// it left as an outsider.
func (f *chainFixture) expectD(epoch realm.Epoch, want string, nodes ...*realNode) {
	f.t.Helper()
	for _, n := range nodes {
		info, ok := n.store.Realm(f.D)
		if !ok || info.Status != StatusCurrent || info.Epoch != epoch || info.Fingerprint != want {
			f.t.Fatalf("%s holds D as %+v; want current at %d with %s", f.name(n), info, epoch, want)
		}
		held, ok := n.store.KeyRing().Current(f.D)
		if !ok || held.Epoch != epoch {
			f.t.Fatalf("%s: keyring holds D at %d", f.name(n), held.Epoch)
		}
		events, _ := n.store.Events(f.D)
		for _, e := range events {
			if e.Kind == EventSecurity && (e.Code == "not_a_holder" || e.Code == "missing_copy") {
				f.t.Fatalf("%s recorded %s against %s", f.name(n), e.Code, f.names[e.Actor])
			}
		}
	}
}

// expectHidden checks that the last-layer cut holds after convergence: no
// member of B or A holds D's adopted key, and no record of the winning chain
// sealed it to them.
func (f *chainFixture) expectHidden(want string, records ...RotationRecord) {
	f.t.Helper()
	for _, n := range []*realNode{f.a1, f.b1, f.b2} {
		if info, ok := n.store.Realm(f.D); ok && info.Status == StatusCurrent && info.Fingerprint == want {
			f.t.Fatalf("%s, above C's last layer, holds D's adopted key: %+v", f.name(n), info)
		}
		for _, record := range records {
			if _, sealed := record.copyFor(n.identity.NodeID()); sealed {
				f.t.Fatalf("%s's D %d→%d seals a copy to %s", f.names[record.Header.Initiator.NodeID], record.Header.FromEpoch, record.Header.ToEpoch, f.name(n))
			}
		}
	}
}

// race writes the two sides of 15 via/double-handoff: B is marked last
// (A loses C and D) and C is marked last (B loses D) at once. writers, members
// of B that have not seen C's mark yet, cascade D 1→2 cutting A, as a holder
// of D above C; c1, which has, writes D 1→2 cutting B.
func (f *chainFixture) race(writers ...*realNode) ([]RotationRecord, RotationRecord) {
	f.t.Helper()
	var cascades []RotationRecord
	for _, w := range writers {
		record, err := w.store.TreeRotate(f.D, CauseCascade, nil, []realm.RealmID{f.A}, f.view(true, false))
		if err != nil {
			f.t.Fatalf("%s cascades D: %v", f.name(w), err)
		}
		cascades = append(cascades, record)
	}
	mark, err := f.c1.store.TreeRotate(f.D, CauseLastLayer, nil, []realm.RealmID{f.B}, f.view(true, true))
	if err != nil {
		f.t.Fatalf("c1 cuts B from D: %v", err)
	}
	return cascades, mark
}

// finish has c1 write the cascade it owes D for the rotation of C that cut
// A, and checks that C's and D's members follow it from the converged key:
// nobody is left on a branch of its own.
func (f *chainFixture) finish(mark RotationRecord) {
	f.t.Helper()
	next, err := f.c1.store.TreeRotate(f.D, CauseCascade, nil, []realm.RealmID{f.A}, f.view(true, true))
	if err != nil {
		f.t.Fatalf("c1 cascades D 2→3: %v", err)
	}
	f.apply(f.d1, next, f.blind())
	f.apply(f.d2, next, f.view(true, true))
	f.expectD(3, next.Header.Fingerprint, f.c1, f.d1, f.d2)
	f.expectHidden(next.Header.Fingerprint, mark, next)
}

// Concurrent cascades of one epoch converge on every node (11 §10.4, §10.5),
// whatever each node's view is when a record reaches it. A member of B
// cascades D 1→2 cutting A while c1 writes D 1→2 cutting B. The B member's
// record is disputed (its writer is in a realm the other record cuts), c1's
// carries the whole outcome and wins everywhere: c1, which has left epoch 1,
// still recognises the B member as a holder of that epoch; d1, which took the
// B member's key first and then lost sight of C, still places c1 and re-keys
// to c1's record; d2 takes them the other way round. B stays cut from D.
func TestConcurrentCascadesOfOneEpochConverge(t *testing.T) {
	for _, d1First := range []string{"cascade", "mark"} {
		t.Run("d1 takes the "+d1First+" first", func(t *testing.T) {
			f := newChainFixture(t)
			cascades, mark := f.race(f.b2)
			cascade := cascades[0]
			first, second := cascade, mark
			if d1First == "mark" {
				first, second = mark, cascade
			}
			f.apply(f.d1, first, f.view(true, false))
			f.apply(f.d1, second, f.blind())
			f.apply(f.d2, second, f.view(true, true))
			f.apply(f.d2, first, f.blind())
			f.apply(f.c1, cascade, f.view(true, true))
			f.apply(f.b1, cascade, f.view(true, false))
			for _, b := range []*realNode{f.b1, f.b2} {
				f.apply(b, mark, f.view(true, false))
			}
			f.expectD(2, mark.Header.Fingerprint, f.c1, f.d1, f.d2)
			f.expectHidden(mark.Header.Fingerprint, mark)
			// B's members see themselves cut by c1, the writer of the
			// cut that holds, not by the cascade one of them wrote.
			for _, b := range []*realNode{f.b1, f.b2} {
				info, _ := b.store.Realm(f.D)
				if info.Status != StatusKicked || !slices.Equal(info.RemovedBy, nodeIDs(f.c1)) {
					t.Fatalf("%s holds D as %+v after c1 cut B", f.name(b), info)
				}
			}
			f.finish(mark)
		})
	}
}

// Both members of B cascade D while c1 cuts B: three records of one epoch,
// taken in every order, still settle on c1's on every node.
func TestThreeWayCascadeRaceConverges(t *testing.T) {
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	for _, order := range orders {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			f := newChainFixture(t)
			cascades, mark := f.race(f.b1, f.b2)
			records := []RotationRecord{cascades[0], cascades[1], mark}
			for position, index := range order {
				view := f.blind()
				if position == 0 {
					view = f.view(true, false)
				}
				f.apply(f.d1, records[index], view)
			}
			for position := range order {
				index := order[len(order)-1-position]
				view := f.view(true, true)
				if position > 0 {
					view = f.blind()
				}
				f.apply(f.d2, records[index], view)
			}
			for _, cascade := range cascades {
				f.apply(f.c1, cascade, f.view(true, true))
			}
			f.expectD(2, mark.Header.Fingerprint, f.c1, f.d1, f.d2)
			f.expectHidden(mark.Header.Fingerprint, mark)
			f.finish(mark)
		})
	}
}
