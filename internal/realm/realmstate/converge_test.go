package realmstate

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func syntheticRecord(initiator identity.NodeID, cause Cause, removed ...identity.NodeID) RotationRecord {
	sorted := append([]identity.NodeID{}, removed...)
	slices.Sort(sorted)
	return RotationRecord{Header: RotationHeader{Cause: cause, Initiator: identity.PublicIdentity{NodeID: initiator}, Removed: sorted, Cut: []realm.RealmID{}}}
}

func noCut(realm.RealmID) []identity.NodeID { return nil }

func TestConvergeRules(t *testing.T) {
	a, b, c, d, x, y := testMemberID(1), testMemberID(2), testMemberID(3), testMemberID(4), testMemberID(5), testMemberID(6)
	sorted := func(nodes ...identity.NodeID) []identity.NodeID { slices.Sort(nodes); return nodes }
	for _, test := range []struct {
		name        string
		records     []candidate
		removed     []identity.NodeID
		chosen      string
		needResolve bool
	}{
		{"single kick", []candidate{{syntheticRecord(a, CauseKick, b), "k1"}}, sorted(b), "k1", false},
		{"mutual kick needs a resolve", []candidate{
			{syntheticRecord(a, CauseKick, b), "k1"}, {syntheticRecord(b, CauseKick, a), "k2"},
		}, sorted(a, b), "", true},
		{"mutual kick settles on the smallest valid resolve", []candidate{
			{syntheticRecord(a, CauseKick, b), "k1"}, {syntheticRecord(b, CauseKick, a), "k2"},
			{syntheticRecord(c, CauseResolve, a, b), "r9"}, {syntheticRecord(d, CauseResolve, a, b), "r5"},
		}, sorted(a, b), "r5", false},
		{"resolve from a removed node is ignored", []candidate{
			{syntheticRecord(a, CauseKick, b), "k1"}, {syntheticRecord(b, CauseKick, a), "k2"},
			{syntheticRecord(b, CauseResolve, a), "r0"}, {syntheticRecord(c, CauseResolve, a, b), "r7"},
		}, sorted(a, b), "r7", false},
		{"resolve with the wrong result is ignored", []candidate{
			{syntheticRecord(a, CauseKick, b), "k1"}, {syntheticRecord(b, CauseKick, a), "k2"},
			{syntheticRecord(c, CauseResolve, b), "r0"},
		}, sorted(a, b), "", true},
		{"kicked node's counter-kick takes only the kicker", []candidate{
			{syntheticRecord(a, CauseKick, b), "k9"}, {syntheticRecord(b, CauseKick, a, c, d), "k0"},
		}, sorted(a, b), "", true},
		{"kicked node's reset never wins on digest", []candidate{
			{syntheticRecord(a, CauseKick, b), "k9"}, {syntheticRecord(b, CauseReset), "k0"},
		}, sorted(b), "k9", false},
		{"two kicks of different nodes", []candidate{
			{syntheticRecord(c, CauseKick, x), "k1"}, {syntheticRecord(d, CauseKick, y), "k2"},
		}, sorted(x, y), "", true},
		{"same removal twice: smallest digest", []candidate{
			{syntheticRecord(c, CauseKick, x), "k5"}, {syntheticRecord(d, CauseKick, x), "k2"},
		}, sorted(x), "k2", false},
		{"two resets: smallest digest", []candidate{
			{syntheticRecord(c, CauseReset), "k5"}, {syntheticRecord(d, CauseReset), "k3"},
		}, sorted(), "k3", false},
	} {
		got := converge(test.records, noCut)
		if !slices.Equal(got.removed, test.removed) || got.chosen != test.chosen || got.needResolve != test.needResolve {
			t.Errorf("%s: converge = %+v; want removed %v chosen %q resolve %v", test.name, got, test.removed, test.chosen, test.needResolve)
		}
	}
}

func TestConvergeCutDisputesMembersOfTheCutRealm(t *testing.T) {
	c1, p1, x := testMemberID(1), testMemberID(2), testMemberID(3)
	ancestor := realm.RealmID("realm-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	members := func(id realm.RealmID) []identity.NodeID {
		if id == ancestor {
			return []identity.NodeID{p1}
		}
		return nil
	}
	detach := syntheticRecord(c1, CauseDetach)
	detach.Header.Cut = []realm.RealmID{ancestor}
	// A member of the cut ancestor forges a rotation in the window. It is
	// disputed and out with its realm; the detach carries the whole outcome
	// and is adopted as it stands, without a resolve.
	forged := syntheticRecord(p1, CauseKick, x)
	got := converge([]candidate{{detach, "d1"}, {forged, "f0"}}, members)
	if len(got.removed) != 0 || !slices.Equal(got.cut, []realm.RealmID{ancestor}) || got.chosen != "d1" || got.needResolve {
		t.Fatalf("converge = %+v", got)
	}
	if !got.excludes(p1, members) || got.excludes(c1, members) || got.excludes(x, members) {
		t.Fatal("excludes disagrees with the outcome")
	}
	// Removed by a third record as well, it is still out by the cut, and
	// the third record's own removal decides what is left.
	kick := syntheticRecord(c1, CauseKick, p1)
	got = converge([]candidate{{detach, "d1"}, {forged, "f0"}, {kick, "k5"}}, members)
	if !slices.Equal(got.removed, []identity.NodeID{p1}) || got.chosen != "" || !got.needResolve || !got.excludes(p1, members) {
		t.Fatalf("converge with a kick = %+v", got)
	}
}

// Concurrent cascades of one epoch (11 §10.4): a holder above a new last
// layer cascades cutting the realm above it, while the last layer's member
// cuts the holder's own realm. The holder is disputed and out with its
// realm, and the last layer's record is adopted as it stands.
func TestConvergeCascadeAboveANewLastLayerLosesToTheCut(t *testing.T) {
	b2, c1 := testMemberID(1), testMemberID(2)
	a := realm.RealmID("realm-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	b := realm.RealmID("realm-bbbbbbbbbbbbbbbbbbbbbbbbbb")
	members := func(id realm.RealmID) []identity.NodeID {
		if id == b {
			return []identity.NodeID{b2}
		}
		return nil
	}
	cascade := syntheticRecord(b2, CauseCascade)
	cascade.Header.Cut = []realm.RealmID{a}
	mark := syntheticRecord(c1, CauseLastLayer)
	mark.Header.Cut = []realm.RealmID{b}
	for _, records := range [][]candidate{{{cascade, "c0"}, {mark, "m9"}}, {{mark, "m9"}, {cascade, "c0"}}} {
		got := converge(records, members)
		if len(got.removed) != 0 || !slices.Equal(got.cut, []realm.RealmID{b}) || got.chosen != "m9" || got.needResolve {
			t.Fatalf("converge = %+v", got)
		}
		if !got.excludes(b2, members) || got.excludes(c1, members) {
			t.Fatal("excludes disagrees with the outcome")
		}
	}
}

// The outcome depends only on the set of records: every permutation of a
// random record set yields the same result, the adopted record is never one
// whose initiator is excluded, and a node no undisputed record removes is
// only removed when it initiated a record that others dispute.
func TestConvergeRandomSetsAreOrderIndependent(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 11))
	defer func() {
		if t.Failed() {
			t.Logf("seed %d", seed)
		}
	}()
	nodes := make([]identity.NodeID, 6)
	for index := range nodes {
		nodes[index] = testMemberID(100 + index)
	}
	for round := range 2000 {
		var records []candidate
		count := 1 + random.IntN(4)
		for index := range count {
			initiator := nodes[random.IntN(len(nodes))]
			cause := []Cause{CauseKick, CauseReset, CauseResolve}[random.IntN(3)]
			var removed []identity.NodeID
			for _, node := range nodes {
				if node != initiator && random.IntN(4) == 0 {
					removed = append(removed, node)
				}
			}
			if cause == CauseKick && len(removed) == 0 {
				cause = CauseReset
			}
			records = append(records, candidate{syntheticRecord(initiator, cause, removed...), fmt.Sprintf("%02d-%d", random.IntN(100), index)})
		}
		want := converge(records, noCut)
		for range 6 {
			shuffled := slices.Clone(records)
			random.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
			if got := converge(shuffled, noCut); !reflect.DeepEqual(got, want) {
				t.Fatalf("round %d: order changed the outcome: %+v vs %+v", round, got, want)
			}
		}
		if want.chosen != "" {
			index := slices.IndexFunc(records, func(c candidate) bool { return c.digest == want.chosen })
			chosen := records[index].record.Header
			if want.excludes(chosen.Initiator.NodeID, noCut) {
				t.Fatalf("round %d: adopted a record from an excluded initiator", round)
			}
			if !slices.Equal(chosen.Removed, want.removed) {
				t.Fatalf("round %d: adopted record does not carry the final removal", round)
			}
		}
		for _, node := range want.removed {
			removedByUndisputed, initiated := false, false
			for _, entry := range records {
				header := entry.record.Header
				if header.Cause == CauseResolve {
					continue
				}
				if header.Initiator.NodeID == node {
					initiated = true
				}
				if slices.Contains(header.Removed, node) && !want.excludes(header.Initiator.NodeID, noCut) {
					removedByUndisputed = true
				}
			}
			if !removedByUndisputed && !initiated {
				t.Fatalf("round %d: bystander %s removed", round, node)
			}
		}
	}
}
