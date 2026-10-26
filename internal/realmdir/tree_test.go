package realmdir

import (
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// exampleTree builds the tree of 10 §4.4 (P > C[last layer] > D > E, S a
// child of P) with the keys each realm's members hold (12 §9.2): members
// hold their realm and the descendants it recognises.
type example struct {
	P, S, C, D, E          realm.RealmID
	p1, p2, s1, c1, d1, e1 *node
	all                    []*node
}

func exampleTree(t *testing.T) *example {
	t.Helper()
	x := &example{P: realmID("P"), S: realmID("S"), C: realmID("C"), D: realmID("D"), E: realmID("E")}
	x.p1 = newNode(t, "p1", x.P, x.S, x.C)
	x.p2 = newNode(t, "p2", x.P, x.S, x.C)
	x.s1 = newNode(t, "s1", x.S)
	x.c1 = newNode(t, "c1", x.C, x.D, x.E)
	x.d1 = newNode(t, "d1", x.D, x.E)
	x.e1 = newNode(t, "e1", x.E)
	x.all = []*node{x.p1, x.p2, x.s1, x.c1, x.d1, x.e1}
	for _, n := range x.all {
		n.publish(t, n.realm, n.profile())
		n.publish(t, n.realm, n.locator("node-main", "203.0.113."+string(rune('1'+len(n.name)))+":443"))
		n.publish(t, n.realm, MemberPresence{NodeID: n.id, MappingCapacity: 4})
	}
	x.p1.publish(t, x.P, RealmInfo{RealmID: x.P, DisplayName: "Parent", Version: 1})
	x.p1.publish(t, x.S, ChildLink{ParentRealmID: x.P, ChildRealmID: x.S, ChildDisplayName: "Sibling", Version: 1})
	x.p1.publish(t, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 1})
	x.c1.publish(t, x.D, ChildLink{ParentRealmID: x.C, ChildRealmID: x.D, ChildDisplayName: "Down", Version: 1})
	x.d1.publish(t, x.E, ChildLink{ParentRealmID: x.D, ChildRealmID: x.E, ChildDisplayName: "End", Version: 1})
	x.sync(t)
	return x
}

// sync runs pull rounds over every connection the tree allows (12 §5.3):
// members of one realm with each other, children from recognising ancestors
// with their grant, ancestors from recognised descendants with the
// descendant's key.
func (x *example) sync(t *testing.T) {
	t.Helper()
	for range 3 {
		for _, n := range x.all {
			for _, m := range x.all {
				if n == m {
					continue
				}
				switch decision := refEvaluate(n.realm, m.realm, x.truth()); {
				case n.realm == m.realm:
					pull(t, n, m, realmPrincipal(m.realm))
				case decision.Tier == realm.TierDirectForward:
					pull(t, n, m, grantPrincipal(m.realm, n.realm))
				case decision.Tier == realm.TierFullControl:
					pull(t, n, m, realmPrincipal(m.realm))
				}
			}
		}
	}
}

// truth is the tree as designed, used only to pick which connections exist.
func (x *example) truth() realm.TreeSnapshot {
	return realm.TreeSnapshot{Realms: []realm.TreeRealm{
		{ID: x.P}, {ID: x.S, Parent: x.P}, {ID: x.C, Parent: x.P, LastLayer: true}, {ID: x.D, Parent: x.C}, {ID: x.E, Parent: x.D},
	}}
}

// 12 §4.1 table: P and S see P, S, C; C, D and E see the whole tree.
func TestViewsFollowTheViewFormula(t *testing.T) {
	x := exampleTree(t)
	upper := []realm.RealmID{x.P, x.S, x.C}
	whole := []realm.RealmID{x.P, x.S, x.C, x.D, x.E}
	slices.Sort(upper)
	slices.Sort(whole)
	for _, test := range []struct {
		n    *node
		want []realm.RealmID
	}{{x.p1, upper}, {x.p2, upper}, {x.s1, upper}, {x.c1, whole}, {x.d1, whole}, {x.e1, whole}} {
		v := test.n.view(t)
		if got := viewRealms(v); !slices.Equal(got, test.want) {
			t.Errorf("%s sees %v, want %v", test.n.name, got, test.want)
		}
		if v.Realms[0].ID != test.n.realm {
			t.Errorf("%s view does not list its own realm first", test.n.name)
		}
		c, _ := v.Realm(x.C)
		if c.Parent != x.P || !c.LastLayer || c.DisplayName != "" {
			t.Errorf("%s sees C as parent=%v last=%v", test.n.name, c.Parent, c.LastLayer)
		}
		p, _ := v.Realm(x.P)
		if p.DisplayName != "Parent" || len(p.Members) != 2 {
			t.Errorf("%s sees P as %q with %d members", test.n.name, p.DisplayName, len(p.Members))
		}
	}
}

// 10 §4.4: the tiers each node computes on its own directory's tree match
// the example matrix.
func TestTreeFromDirectoryGivesTheExampleTiers(t *testing.T) {
	x := exampleTree(t)
	name := map[realm.RealmID]string{x.P: "P", x.S: "S", x.C: "C", x.D: "D", x.E: "E"}
	want := map[string]map[string]string{
		"P": {"P": "member", "S": "full_control", "C": "full_control"},
		"S": {"P": "direct_forward", "S": "member", "C": "visible"},
		"C": {"P": "direct_forward", "S": "visible", "C": "member", "D": "full_control", "E": "full_control"},
		"D": {"P": "via_forward", "S": "visible", "C": "direct_forward", "D": "member", "E": "full_control"},
		"E": {"P": "via_forward", "S": "visible", "C": "direct_forward", "D": "direct_forward", "E": "member"},
	}
	for _, n := range []*node{x.p1, x.s1, x.c1, x.d1, x.e1} {
		v := n.view(t)
		for _, target := range v.Realms {
			decision := refEvaluate(n.realm, target.ID, v.Tree)
			if got := decision.DisplayTier(); got != want[name[n.realm]][name[target.ID]] {
				t.Errorf("%s -> %s = %s, want %s", name[n.realm], name[target.ID], got, want[name[n.realm]][name[target.ID]])
			}
			if decision.Tier == realm.TierViaForward && decision.FirstHopRealm != x.C {
				t.Errorf("%s -> P first hop %v", name[n.realm], decision.FirstHopRealm)
			}
		}
	}
}

// 12 §4.3, §16: P's storage holds no D or E record and no child_link(C→D),
// even when C pushes them or a vouching peer hands them over.
func TestLastLayerKeepsDescendantRecordsOutOfTheParent(t *testing.T) {
	x := exampleTree(t)
	for _, p := range []*node{x.p1, x.p2} {
		for _, id := range []realm.RealmID{x.D, x.E} {
			if _, ok := p.dir.State(id); ok {
				t.Fatalf("%s stores records of a realm below the last layer", p.name)
			}
		}
	}
	var below Bundle
	below.Format = BundleFormat
	for _, id := range []realm.RealmID{x.D, x.E} {
		state, _ := x.c1.dir.State(id)
		for _, record := range state.Records(testNow) {
			wire, _ := state.HeadWire(record.Header.StreamID)
			below.Records = append(below.Records, wire)
		}
	}
	if len(below.Records) == 0 {
		t.Fatal("fixture has no D or E records")
	}
	// C's member pushing up with its grant: P cannot verify D's MAC.
	result := x.p1.ingest(t, FromServedPeer(grantPrincipal(x.P, x.C)), below)
	if result.Applied != 0 || len(result.Skipped) != len(below.Records) {
		t.Fatalf("P accepted records from below the last layer: %+v", result)
	}
	for _, skip := range result.Skipped {
		if skip.Reason != SkipAuthority {
			t.Fatalf("unexpected skip reason %s", skip.Reason)
		}
	}
	// Even a peer holding K(P) cannot make them stick: they are not in view.
	result = x.p1.ingest(t, FromServedPeer(realmPrincipal(x.P)), below)
	if _, ok := x.p1.dir.State(x.D); ok || len(result.Pruned) == 0 {
		t.Fatal("records outside the view survived the prune")
	}
}

// 12 §3.2 rule 3: a descendant cannot plant a fake ancestor member card in
// its parent's view, because a grant account vouches for nothing.
func TestDescendantCannotPlantAncestorRecords(t *testing.T) {
	x := exampleTree(t)
	mallory := newNode(t, "mallory", x.P)
	fake, err := mallory.dir.Sign(mallory.env(), mallory.signer, x.P, mallory.profile())
	if err != nil {
		t.Fatal(err)
	}
	result := x.c1.ingest(t, FromServedPeer(grantPrincipal(x.C, x.D)), bundleOf(fake))
	if result.Applied != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != SkipAuthority {
		t.Fatalf("descendant planted an ancestor record: %+v", result)
	}
	// Dialling a descendant with the descendant's key vouches for nothing
	// either.
	result = x.c1.ingest(t, FromDialedPeer(realmPrincipal(x.D)), bundleOf(fake))
	if result.Applied != 0 {
		t.Fatal("record from a descendant dialled with its key was vouched for")
	}
	p, _ := x.c1.view(t).Realm(x.P)
	for _, m := range p.Members {
		if m.Node == mallory.id {
			t.Fatal("fake ancestor member is in the view")
		}
	}
}

// 10 §6, 12 §4.2: a member of C holds K(C) and can bind a link record in C,
// but it is not a member of P, so it cannot clear P's last-layer mark.
func TestChildCannotChangeItsOwnLastLayerMark(t *testing.T) {
	x := exampleTree(t)
	forged, err := x.c1.dir.Sign(x.c1.env(), x.c1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C,
		ChildDisplayName: "Cut", LastLayer: false, Version: 99})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*node{x.c1, x.d1, x.p1} {
		source := FromServedPeer(realmPrincipal(n.realm))
		n.ingest(t, source, bundleOf(forged))
		c, _ := n.view(t).Realm(x.C)
		if !c.LastLayer {
			t.Fatalf("%s accepted a child's own last-layer change", n.name)
		}
	}
	// Naming another realm as parent does not help: the author must be a
	// member of the parent it names.
	moved, err := x.c1.dir.Sign(x.c1.env(), x.c1.signer, x.C, ChildLink{ParentRealmID: x.S, ChildRealmID: x.C, ChildDisplayName: "Moved", Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	x.c1.ingest(t, Local(), bundleOf(moved))
	if c, _ := x.c1.view(t).Realm(x.C); c.Parent != x.P {
		t.Fatal("a child re-parented itself")
	}
}

// 12 §3.4: concurrent last-layer writes from two parent members converge on
// every node regardless of arrival order.
func TestMultiWriterChildLinkConverges(t *testing.T) {
	x := exampleTree(t)
	a, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: false, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	want := x.p1.id > x.p2.id // equal versions: the greater signer wins
	results := map[bool]int{}
	for index, n := range []*node{x.c1, x.d1, x.e1, x.p1, x.p2} {
		order := bundleOf(a, b)
		if index%2 == 1 {
			order = bundleOf(b, a)
		}
		n.ingest(t, FromServedPeer(realmPrincipal(n.realm)), order)
		c, _ := n.view(t).Realm(x.C)
		results[c.LastLayer]++
		if c.LastLayer == want {
			t.Errorf("%s resolved the tie the wrong way", n.name)
		}
	}
	if len(results) != 1 {
		t.Fatalf("nodes diverged: %v", results)
	}
}

// 12 §3.4: kicking the member who wrote the newest last-layer mark, or any
// rotation, keeps the mark; a remaining parent member rewrites it under the
// new epoch.
func TestRotationCarriesTheLastLayerMarkOfARemovedWriter(t *testing.T) {
	x := exampleTree(t)
	unmark, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: false, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	mark, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*node{x.p1, x.c1} {
		n.ingest(t, FromServedPeer(realmPrincipal(n.realm)), bundleOf(unmark, mark))
		if v, _ := n.view(t).Realm(x.C); !v.LastLayer {
			t.Fatal("fixture: newest mark not in force")
		}
	}
	// P kicks p2 and the rotation cascades to C (11 §10.4). Each node applies
	// the rotations of the realms it holds, then moves its keyring.
	kick := func(n *node, realms ...realm.RealmID) {
		var rotations []Rotation
		for _, id := range realms {
			rotations = append(rotations, Rotation{Realm: id, From: 1, To: 2, Removed: []identity.NodeID{x.p2.id}})
		}
		next, err := n.dir.ApplyRotations(n.env(), rotations, testNow)
		if err != nil {
			t.Fatal(err)
		}
		n.dir = next
		for _, id := range realms {
			n.keys.held[id] = 2
		}
		n.keys.rosters[x.P] = []identity.NodeID{x.p1.id}
		n.keys.rosters[x.C] = []identity.NodeID{x.c1.id}
	}
	kick(x.p1, x.P, x.C)
	kick(x.c1, x.C)
	for _, n := range []*node{x.p1, x.c1} {
		cv, _ := n.view(t).Realm(x.C)
		if !cv.LastLayer || cv.Parent != x.P {
			t.Fatalf("%s: kicking the writer of the newest mark changed the tree", n.name)
		}
		for _, id := range n.dir.Realms() {
			state, _ := n.dir.State(id)
			for _, record := range state.Records(testNow) {
				if record.Header.SignerNodeID == string(x.p2.id) {
					t.Fatalf("%s kept the removed member's records", n.name)
				}
			}
		}
	}
	events := x.p1.dir.Events(x.P)
	if len(events) == 0 || events[len(events)-1].Kind != EventMemberRemoved || events[len(events)-1].Node != x.p2.id {
		t.Fatal("removal event missing")
	}
	todo, err := x.p1.dir.Republish(x.p1.env(), x.C, x.p1.id)
	if err != nil {
		t.Fatal(err)
	}
	var rewrite Payload
	for _, payload := range todo {
		if link, ok := payload.(ChildLink); ok {
			// The rewrite keeps the carried version (Republish).
			if link.Version != 3 || !link.LastLayer || link.ParentRealmID != x.P {
				t.Fatalf("carried link rewritten as %+v", link)
			}
			rewrite = link
		}
	}
	if rewrite == nil {
		t.Fatal("carried link not offered for rewriting")
	}
	record := x.p1.publish(t, x.C, rewrite)
	if record.Header().RealmEpoch != 2 {
		t.Fatal("rewrite not under the new epoch")
	}
	x.c1.ingest(t, FromServedPeer(realmPrincipal(x.C)), bundleOf(record))
	if cv, _ := x.c1.view(t).Realm(x.C); !cv.LastLayer {
		t.Fatal("rewritten mark lost")
	}
	// The removed member's old records cannot come back: they are bound to
	// the retired epoch.
	result := x.c1.ingest(t, FromServedPeer(realmPrincipal(x.C)), bundleOf(mark))
	if result.Applied != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != SkipBinding {
		t.Fatalf("retired-epoch record accepted after rotation: %+v", result)
	}
}

// 12 §3.4: two parents adopting the same realm keep the smaller parent ID,
// and the losing parent drops the realm; a cycle voids the link of its
// smallest realm. Every node computes the same tree.
func TestDoubleParentAndCycleAreTrimmedTheSameEverywhere(t *testing.T) {
	A, B, H := realmID("adopter-a"), realmID("adopter-b"), realmID("adoptee")
	a1 := newNode(t, "a1", A, H)
	b1 := newNode(t, "b1", B, H)
	h1 := newNode(t, "h1", H)
	var records []addressbook.SignedRecord
	for _, n := range []*node{a1, b1, h1} {
		records = append(records, n.publish(t, n.realm, n.profile()))
	}
	records = append(records, a1.publish(t, H, ChildLink{ParentRealmID: A, ChildRealmID: H, ChildDisplayName: "H", Version: 1}))
	records = append(records, b1.publish(t, H, ChildLink{ParentRealmID: B, ChildRealmID: H, ChildDisplayName: "H", Version: 5}))
	winner, loser := a1, b1
	if B < A {
		winner, loser = b1, a1
	}
	for _, n := range []*node{a1, b1, h1} {
		// Every node hears both adopters through peers holding its key.
		n.keys.held[A], n.keys.held[B], n.keys.held[H] = 1, 1, 1
		n.ingest(t, Local(), bundleOf(records...))
		if n == loser {
			// The losing parent no longer recognises H and drops it.
			if _, ok := n.dir.State(H); ok {
				t.Fatalf("losing parent %s kept the adoptee", n.name)
			}
			continue
		}
		if parent := n.dir.analyze(n.env(), analyzeOptions{}).parent[H]; parent != winner.realm {
			t.Fatalf("%s picked parent %v, want %v", n.name, parent, winner.realm)
		}
	}

	// A cycle: X under Y and Y under X, both links valid on their own.
	X, Y := realmID("cycle-x"), realmID("cycle-y")
	x1 := newNode(t, "x1", X, Y)
	y1 := newNode(t, "y1", Y, X)
	records = []addressbook.SignedRecord{x1.publish(t, X, x1.profile()), y1.publish(t, Y, y1.profile()),
		y1.publish(t, X, ChildLink{ParentRealmID: Y, ChildRealmID: X, ChildDisplayName: "X", Version: 1}),
		x1.publish(t, Y, ChildLink{ParentRealmID: X, ChildRealmID: Y, ChildDisplayName: "Y", Version: 1})}
	low, high := min(X, Y), max(X, Y)
	for _, n := range []*node{x1, y1} {
		n.ingest(t, Local(), bundleOf(records...))
		a := n.dir.analyze(n.env(), analyzeOptions{})
		if _, ok := a.parent[low]; ok || a.parent[high] != low {
			t.Fatalf("%s did not void the smallest link of the cycle: %v", n.name, a.parent)
		}
		if got := viewRealms(n.view(t)); len(got) != 2 {
			t.Fatalf("%s lost a realm of the trimmed cycle: %v", n.name, got)
		}
	}
}

// 11 §10.5: when the convergence rule replaces the record a node first took
// for an epoch, the directory follows that epoch again for the chosen one.
// The records of the members the first removed are gone by then; what the
// first rotation carried from them stays.
func TestFollowingAnEpochAgainKeepsWhatTheFirstCarried(t *testing.T) {
	x := exampleTree(t)
	unmark, err := x.p1.dir.Sign(x.p1.env(), x.p1.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: false, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	mark, err := x.p2.dir.Sign(x.p2.env(), x.p2.signer, x.C, ChildLink{ParentRealmID: x.P, ChildRealmID: x.C, ChildDisplayName: "Cut", LastLayer: true, Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	x.c1.ingest(t, FromServedPeer(realmPrincipal(x.C)), bundleOf(unmark, mark))
	follow := func(removed ...identity.NodeID) {
		next, err := x.c1.dir.ApplyRotations(x.c1.env(), []Rotation{{Realm: x.C, From: 1, To: 2, Removed: removed}}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		x.c1.dir = next
		x.c1.keys.held[x.C] = 2
	}
	follow(x.p2.id)
	follow(x.p2.id, x.p1.id)
	cv, _ := x.c1.view(t).Realm(x.C)
	if !cv.LastLayer || cv.Parent != x.P {
		t.Fatalf("following the epoch again dropped the carried mark: %+v", cv)
	}
	for _, id := range x.c1.dir.Realms() {
		state, _ := x.c1.dir.State(id)
		for _, record := range state.Records(testNow) {
			if record.Header.SignerNodeID == string(x.p1.id) {
				t.Fatal("the chosen record's removed member kept its records")
			}
		}
	}
}
