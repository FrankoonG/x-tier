package realmstate

import (
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// A member that never saw its realm adopted (it joined, or was offline, just
// before) misses the cascade an ancestor writes right after (15 last/unmark:
// e2 stayed at E's first epoch for good). Its view, stuck at that epoch,
// cannot place the writer, so a pushed record is refused; the chain the
// realm's members serve it on catch-up is taken (11 §10.5).
func TestACatchupTakesACascadeFromAnAncestorTheViewDoesNotPlace(t *testing.T) {
	f := newAdoptFixture(t)
	y2 := newRealNode(t, "y2")
	y2ID := y2.identity.NodeID()
	if _, err := y2.store.Join(tokenOf(t, f.y1, f.Y), f.y1.view(t, f.Y)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*realNode{f.y1, f.x1} {
		if err := n.store.ObserveMember(f.Y, y2ID, y2.recipient.Public(), 1); err != nil {
			t.Fatal(err)
		}
	}
	view := f.view(false)
	view.Recipients[y2ID] = y2.recipient.Public()
	for i := range view.Tree.Realms {
		if view.Tree.Realms[i].ID == f.Y {
			view.Tree.Realms[i].Members = append(view.Tree.Realms[i].Members, y2ID)
			slices.Sort(view.Tree.Realms[i].Members)
		}
	}
	record, err := f.x1.store.TreeRotate(f.Y, CauseCascade, nil, nil, view)
	if err != nil {
		t.Fatal(err)
	}
	if _, sealed := record.copyFor(y2ID); !sealed {
		t.Fatal("fixture: the cascade seals nothing to y2")
	}
	if _, err := f.y1.store.ApplyRotation(record, view); err != nil {
		t.Fatal(err)
	}
	if info, _ := f.y1.store.Realm(f.Y); info.Epoch != 2 {
		t.Fatalf("y1 after the cascade: %+v", info)
	}
	// y2 sees Y alone, at the top.
	alone := y2.view(t, f.Y)
	if _, err := y2.store.ApplyRotation(record, alone); err == nil {
		t.Fatal("a pushed record from a writer the view does not place was taken")
	}
	applied, err := y2.store.Catchup(f.Y, map[identity.NodeID][]RotationRecord{
		f.y1.identity.NodeID(): f.y1.store.Chain(f.Y, 1),
	}, alone)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := y2.store.Realm(f.Y)
	if !applied.KeysChanged || info.Epoch != 2 || info.Status != StatusCurrent {
		t.Fatalf("y2 after catching up: %+v", info)
	}
	if mine, _ := f.y1.store.Realm(f.Y); mine.Fingerprint != info.Fingerprint {
		t.Fatal("y2 caught up to another key")
	}
}
