package realmstate

import (
	"errors"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// A two-level tree on the production backend: X (x1, x2) adopts the
// top-level Y (y1); S (s1) is another child of X, a sibling of Y.
type adoptFixture struct {
	x1, x2, y1, s1, outsider *realNode
	X, Y, S                  realm.RealmID
}

func (f *adoptFixture) recipients() map[identity.NodeID]realmkey.RecipientPublicKey {
	out := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, n := range []*realNode{f.x1, f.x2, f.y1, f.s1, f.outsider} {
		out[n.identity.NodeID()] = n.recipient.Public()
	}
	return out
}

// view is X's tree with Y and S hanging below X; markY puts a last-layer
// mark on Y.
func (f *adoptFixture) view(markY bool) View {
	nodes := func(list ...*realNode) []identity.NodeID {
		var out []identity.NodeID
		for _, n := range list {
			out = append(out, n.identity.NodeID())
		}
		slices.Sort(out)
		return out
	}
	return View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.X), Realms: []realm.TreeRealm{
		{ID: f.X, Epoch: 1, Members: nodes(f.x1, f.x2)},
		{ID: f.Y, Parent: f.X, LastLayer: markY, Epoch: 1, Members: nodes(f.y1)},
		{ID: f.S, Parent: f.X, Epoch: 1, Members: nodes(f.s1)},
	}}, Recipients: f.recipients()}
}

func tokenOf(t *testing.T, n *realNode, id realm.RealmID) realmkey.JoinToken {
	t.Helper()
	held, ok := n.store.KeyRing().Current(id)
	if !ok {
		t.Fatalf("no key for %s", id)
	}
	return realmkey.JoinToken{RealmID: id, RealmName: "Y", Epoch: held.Epoch, Key: held.Key}
}

func newAdoptFixture(t *testing.T) *adoptFixture {
	t.Helper()
	f := &adoptFixture{x1: newRealNode(t, "x1"), x2: newRealNode(t, "x2"), y1: newRealNode(t, "y1"), s1: newRealNode(t, "s1"),
		outsider: newRealNode(t, "outsider")}
	x, err := f.x1.store.Create("X")
	if err != nil {
		t.Fatal(err)
	}
	f.X = x.ID
	join := tokenOf(t, f.x1, f.X)
	if _, err := f.x2.store.Join(join, f.x1.view(t, f.X)); err != nil {
		t.Fatal(err)
	}
	if err := f.x1.store.ObserveMember(f.X, f.x2.identity.NodeID(), f.x2.recipient.Public(), 1); err != nil {
		t.Fatal(err)
	}
	y, err := f.y1.store.Create("Y")
	if err != nil {
		t.Fatal(err)
	}
	f.Y = y.ID
	s, err := f.s1.store.Create("S")
	if err != nil {
		t.Fatal(err)
	}
	f.S = s.ID
	child := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.Y), Realms: []realm.TreeRealm{
		{ID: f.Y, Epoch: 1, Members: []identity.NodeID{f.y1.identity.NodeID()}}}}, Recipients: f.recipients()}
	own := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.X), Realms: f.view(false).Tree.Realms[:1]}, Recipients: f.recipients()}
	if _, err := f.x1.store.Adopt(f.X, tokenOf(t, f.y1, f.Y), AdoptView{Child: child, Own: own}); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAdoptChecks(t *testing.T) {
	f := newAdoptFixture(t)
	own := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.X), Realms: f.view(false).Tree.Realms[:2]}, Recipients: f.recipients()}
	// A realm with a parent is not adopted.
	withParent := View{Tree: realm.TreeSnapshot{Tree: "t", Realms: []realm.TreeRealm{
		{ID: f.S, Epoch: 1, Members: []identity.NodeID{f.s1.identity.NodeID()}, Parent: f.Y},
		{ID: f.Y, Epoch: 1}}}, Recipients: f.recipients()}
	if _, err := f.x2.store.PrepareAdopt(f.X, f.S, "S", 1, AdoptView{Child: withParent, Own: own}); !errors.Is(err, ErrNotTopLevel) {
		t.Fatalf("non top-level: %v", err)
	}
	// The adopter's realm in the child's tree is a cycle.
	cycle := View{Tree: realm.TreeSnapshot{Tree: "t", Realms: []realm.TreeRealm{
		{ID: f.S, Epoch: 1, Members: []identity.NodeID{f.s1.identity.NodeID()}},
		{ID: f.X, Parent: f.S, Epoch: 1}}}, Recipients: f.recipients()}
	if _, err := f.x2.store.PrepareAdopt(f.X, f.S, "S", 1, AdoptView{Child: cycle, Own: own}); !errors.Is(err, ErrTreeCycle) {
		t.Fatalf("cycle: %v", err)
	}
	// A child's member already in the adopter's tree is listed.
	shared := View{Tree: realm.TreeSnapshot{Tree: "t", Realms: []realm.TreeRealm{
		{ID: f.S, Epoch: 1, Members: []identity.NodeID{f.y1.identity.NodeID()}}}}, Recipients: f.recipients()}
	var conflict *TreeConflictError
	if _, err := f.x2.store.PrepareAdopt(f.X, f.S, "S", 1, AdoptView{Child: shared, Own: own}); !errors.As(err, &conflict) ||
		!slices.Equal(conflict.Nodes, []identity.NodeID{f.y1.identity.NodeID()}) {
		t.Fatalf("shared node: %v", err)
	}
	// A stale token is refused.
	lone := View{Tree: realm.TreeSnapshot{Tree: "t", Realms: []realm.TreeRealm{
		{ID: f.S, Epoch: 2, Members: []identity.NodeID{f.s1.identity.NodeID()}}}}, Recipients: f.recipients()}
	if _, err := f.x2.store.PrepareAdopt(f.X, f.S, "S", 1, AdoptView{Child: lone, Own: own}); !errors.Is(err, ErrTokenSuperseded) {
		t.Fatalf("stale token: %v", err)
	}
	// Adoption does not rotate the child, and the adopter holds it as an
	// ancestor.
	info, ok := f.x1.store.Realm(f.Y)
	if !ok || info.Role != RoleAncestor || info.Epoch != 1 || info.Parent != f.X {
		t.Fatalf("adopted realm: %+v", info)
	}
}

func TestHandoverGivesTheKeyToRecognisingHolders(t *testing.T) {
	f := newAdoptFixture(t)
	view := f.view(false)
	record, err := f.x1.store.Handover([]realm.RealmID{f.Y}, []HandoverRecipient{{Node: f.x2.identity.NodeID(), As: f.X}}, view)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeHandover(record)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := DecodeHandover(encoded)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.x2.store.ApplyHandover(realm.TreeOf(f.X), wire, view)
	if err != nil || !slices.Equal(result.Installed, []realm.RealmID{f.Y}) {
		t.Fatalf("hand-over: %+v, %v", result, err)
	}
	mine, _ := f.x1.store.KeyRing().Current(f.Y)
	theirs, _ := f.x2.store.KeyRing().Current(f.Y)
	if !mine.Key.Equal(theirs.Key) {
		t.Fatal("the handed key differs")
	}
	if info, _ := f.x2.store.Realm(f.Y); info.Role != RoleAncestor || info.Parent != f.X {
		t.Fatalf("held realm: %+v", info)
	}
	// Handing it again only notes delivery.
	again, err := f.x2.store.ApplyHandover(realm.TreeOf(f.X), wire, view)
	if err != nil || len(again.Installed) != 0 || !slices.Equal(again.Held, []realm.RealmID{f.Y}) {
		t.Fatalf("second hand-over: %+v, %v", again, err)
	}
}

func TestHandoverRefusals(t *testing.T) {
	f := newAdoptFixture(t)
	view := f.view(false)
	tree := realm.TreeOf(f.X)
	record, err := f.x1.store.Handover([]realm.RealmID{f.Y}, []HandoverRecipient{{Node: f.x2.identity.NodeID(), As: f.X}}, view)
	if err != nil {
		t.Fatal(err)
	}
	// A changed byte breaks the signature.
	tampered := record
	tampered.Sealed = slices.Clone(record.Sealed)
	tampered.Sealed[0].Sealed = slices.Clone(record.Sealed[0].Sealed)
	tampered.Sealed[0].Sealed[0] ^= 1
	if _, err := f.x2.store.ApplyHandover(tree, tampered, view); !errors.Is(err, ErrRejected) {
		t.Fatalf("tampered copy: %v", err)
	}
	// A record placing the realm under another parent is refused.
	misplaced := record
	misplaced.Header.Keys = slices.Clone(record.Header.Keys)
	misplaced.Header.Keys[0].Parent = f.S
	resignHandover(t, f.x1, &misplaced)
	if _, err := f.x2.store.ApplyHandover(tree, misplaced, view); !errors.Is(err, ErrRejected) {
		t.Fatalf("misplaced realm: %v", err)
	}
	// A writer no realm holding the key lists (the sibling's member) is
	// refused, and so is one outside the tree.
	for _, writer := range []*realNode{f.s1, f.outsider} {
		forged := record
		forged.Header.Initiator = writer.identity.Public()
		resignHandover(t, writer, &forged)
		if result, err := f.x2.store.ApplyHandover(tree, forged, view); err == nil && len(result.Installed) > 0 {
			t.Fatalf("a hand-over by %v was taken", writer.identity.NodeID())
		}
	}
	if _, held := f.x2.store.Realm(f.Y); held {
		t.Fatal("a refused hand-over left a key")
	}
	// Below a last layer the copy is not this node's to take
	// ("多余的封装不收"): with Y marked, X does not recognise Y's child.
	z := newRealNode(t, "z")
	zInfo, err := z.store.Create("Z")
	if err != nil {
		t.Fatal(err)
	}
	marked := f.view(true)
	marked.Tree.Realms = append(marked.Tree.Realms, realm.TreeRealm{ID: zInfo.ID, Parent: f.Y, Epoch: 1, Members: []identity.NodeID{z.identity.NodeID()}})
	marked.Recipients[z.identity.NodeID()] = z.recipient.Public()
	if _, err := z.store.Handover([]realm.RealmID{zInfo.ID}, []HandoverRecipient{{Node: f.x2.identity.NodeID(), As: f.X}}, marked); !errors.Is(err, ErrNothingToHand) {
		t.Fatalf("a writer handed a key past a last layer: %v", err)
	}
}

// resignHandover signs a hand-over record again with n after a test changed it.
func resignHandover(t *testing.T, n *realNode, record *HandoverRecord) {
	t.Helper()
	message, err := record.signedMessage()
	if err != nil {
		t.Fatal(err)
	}
	if record.Signature, err = n.identity.Sign(handoverPurpose, message); err != nil {
		t.Fatal(err)
	}
}

func TestHandoverRecordForm(t *testing.T) {
	f := newAdoptFixture(t)
	record, err := f.x1.store.Handover([]realm.RealmID{f.Y}, []HandoverRecipient{{Node: f.x2.identity.NodeID(), As: f.X}}, f.view(false))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := realm.NewRealmID()
	cases := map[string]func(*HandoverRecord){
		"child before parent": func(r *HandoverRecord) {
			r.Header.Keys = append([]HandoverKey{{Realm: other, Epoch: 1, Parent: f.Y, Fingerprint: r.Header.Keys[0].Fingerprint}}, r.Header.Keys...)
		},
		"copy as the realm itself":  func(r *HandoverRecord) { r.Sealed[0].As = r.Sealed[0].Realm },
		"copy of an unlisted realm": func(r *HandoverRecord) { r.Sealed[0].Realm = other },
		"duplicate copy":            func(r *HandoverRecord) { r.Sealed = append(r.Sealed, r.Sealed[0]) },
		"no parent":                 func(r *HandoverRecord) { r.Header.Keys[0].Parent = "" },
	}
	for name, change := range cases {
		changed := record
		changed.Header.Keys = slices.Clone(record.Header.Keys)
		changed.Sealed = slices.Clone(record.Sealed)
		change(&changed)
		if changed.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTreeRequestChecks(t *testing.T) {
	f := newAdoptFixture(t)
	// Seen from y1, Y hangs below X.
	view := f.view(false)
	release, err := f.x1.store.SignTreeRequest(TreeRelease, f.Y, f.X)
	if err != nil {
		t.Fatal(err)
	}
	// A request signed by a node that is not a member of the parent.
	forged, err := SignTreeRequest(f.s1.identity, TreeRelease, f.Y, 1, f.X)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.y1.store.ExecuteTreeRequest(forged, view); !errors.Is(err, ErrNotChild) {
		t.Fatalf("release by a non-member: %v", err)
	}
	tampered := release
	tampered.Parent = f.S
	if _, err := f.y1.store.ExecuteTreeRequest(tampered, view); err == nil {
		t.Fatal("a tampered request was carried out")
	}
	record, err := f.y1.store.ExecuteTreeRequest(release, view)
	if err != nil {
		t.Fatal(err)
	}
	if record.Header.Cause != CauseRelease || !slices.Equal(record.Header.Cut, []realm.RealmID{f.X}) {
		t.Fatalf("release record: %+v", record.Header)
	}
	for _, c := range record.Sealed {
		if c.As != f.Y {
			t.Fatalf("the released key went to %v as %s", c.Recipient, c.As)
		}
	}
	// A cut ancestor that applies the record drops out.
	if _, err := f.x1.store.ApplyRotation(record, view); err != nil {
		t.Fatal(err)
	}
	if info, _ := f.x1.store.Realm(f.Y); info.Status != StatusKicked {
		t.Fatalf("x1 after the release: %+v", info)
	}
}

func TestDetachCutsEveryAncestorAndCascades(t *testing.T) {
	f := newAdoptFixture(t)
	view := f.view(false)
	record, err := f.y1.store.Detach(f.Y, view)
	if err != nil {
		t.Fatal(err)
	}
	if record.Header.Cause != CauseDetach || !slices.Equal(record.Header.Cut, []realm.RealmID{f.X}) {
		t.Fatalf("detach record: %+v", record.Header)
	}
	if _, err := f.x1.store.Detach(f.X, view); !errors.Is(err, ErrTopLevel) {
		t.Fatalf("detaching a top-level realm: %v", err)
	}
	// The cut ancestor that applies the record drops out of the realm.
	if _, err := f.x1.store.ApplyRotation(record, view); err != nil {
		t.Fatal(err)
	}
	if info, _ := f.x1.store.Realm(f.Y); info.Status != StatusKicked || len(info.RemovedBy) == 0 {
		t.Fatalf("x1 after the detach: %+v", info)
	}
}

func TestAncestorFindsHiddenRecipients(t *testing.T) {
	f := newAdoptFixture(t)
	view := f.view(false)
	// x1 now holds Y and Y's member knows x1 as a holder.
	if err := f.y1.store.ObserveMember(f.Y, f.y1.identity.NodeID(), f.y1.recipient.Public(), 1); err != nil {
		t.Fatal(err)
	}
	// A member of Y forges a card claiming the outsider is a member of X:
	// its next rotation seals the key to the outsider as an X member.
	forged := f.view(false)
	forged.Tree.Realms[0].Members = append(slices.Clone(forged.Tree.Realms[0].Members), f.outsider.identity.NodeID())
	slices.Sort(forged.Tree.Realms[0].Members)
	record, err := f.y1.store.Rotate(f.Y, forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, sealed := record.copyFor(f.outsider.identity.NodeID()); !sealed {
		t.Fatal("the forged holder got no copy")
	}
	// x1 checks the copies sealed as members of its own realm against its
	// own roster (11 §10.3).
	applied, err := f.x1.store.ApplyRotation(record, view)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied.Suspects, []identity.NodeID{f.outsider.identity.NodeID()}) {
		t.Fatalf("suspects: %v", applied.Suspects)
	}
	// The reset that follows leaves the hidden holder out.
	reset, err := f.x1.store.ResetRemoving(f.Y, applied.Suspects, view)
	if err != nil {
		t.Fatal(err)
	}
	if _, sealed := reset.copyFor(f.outsider.identity.NodeID()); sealed || !slices.Contains(reset.Header.Removed, f.outsider.identity.NodeID()) {
		t.Fatal("the reset still reaches the hidden holder")
	}
}

// A holder of one tree cannot touch a realm this node keeps in another tree
// (10 §3.6): a member of x1's second realm A writes a hand-over that
// re-homes Y, which x1 holds below X, under A with a key of its own. x1
// refuses it and keeps Y where it was, with its key.
func TestHandoverCannotReachAnotherTree(t *testing.T) {
	f := newAdoptFixture(t)
	a, err := f.x1.store.Create("A")
	if err != nil {
		t.Fatal(err)
	}
	m := newRealNode(t, "m")
	if _, err := m.store.Join(tokenOf(t, f.x1, a.ID), f.x1.view(t, a.ID)); err != nil {
		t.Fatal(err)
	}
	if err := f.x1.store.ObserveMember(a.ID, m.identity.NodeID(), m.recipient.Public(), 1); err != nil {
		t.Fatal(err)
	}
	before, _ := f.x1.store.KeyRing().Current(f.Y)
	// The attacker's own key, sealed to x1 as Y's next epoch under A.
	q, err := m.store.Create("Q")
	if err != nil {
		t.Fatal(err)
	}
	material, ok := m.store.keys.at(q.ID, 1)
	if !ok {
		t.Fatal("no key")
	}
	fingerprint, err := m.store.keys.fingerprint(material, f.Y, 2)
	if err != nil {
		t.Fatal(err)
	}
	record := HandoverRecord{Header: HandoverHeader{Version: handoverVersion, Initiator: m.identity.Public(),
		Keys: []HandoverKey{{Realm: f.Y, Epoch: 2, Parent: a.ID, Fingerprint: fingerprint}}}}
	digest, err := record.Header.HeaderDigest()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := m.store.keys.seal(f.x1.recipient.Public(), realmkeyContext(f.Y, 2, f.x1.identity.NodeID(), digest), material)
	if err != nil {
		t.Fatal(err)
	}
	record.Sealed = []HandoverCopy{{Recipient: f.x1.identity.NodeID(), Realm: f.Y, As: a.ID, Sealed: sealed}}
	resignHandover(t, m, &record)
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	members := []identity.NodeID{f.x1.identity.NodeID(), m.identity.NodeID()}
	slices.Sort(members)
	viewA := View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(a.ID), Realms: []realm.TreeRealm{{ID: a.ID, Epoch: 1, Members: members}}},
		Recipients: f.recipients()}
	viewA.Recipients[m.identity.NodeID()] = m.recipient.Public()
	if result, err := f.x1.store.ApplyHandover(realm.TreeOf(a.ID), record, viewA); !errors.Is(err, ErrRejected) || len(result.Installed) > 0 {
		t.Fatalf("a hand-over of another tree's realm: %+v, %v", result, err)
	}
	info, ok := f.x1.store.Realm(f.Y)
	if !ok || info.Tree != realm.TreeOf(f.X) || info.Parent != f.X || info.Epoch != 1 {
		t.Fatalf("Y moved: %+v", info)
	}
	after, _ := f.x1.store.KeyRing().Current(f.Y)
	if after.Epoch != before.Epoch || !after.Key.Equal(before.Key) {
		t.Fatal("Y was re-keyed from another tree")
	}
}

// forgeHandover writes a hand-over by writer that gives recipient, as a
// member of as, a key of writer's own choosing for id below parent.
func forgeHandover(t *testing.T, writer, recipient *realNode, own, id, parent, as realm.RealmID, epoch realm.Epoch) HandoverRecord {
	t.Helper()
	material, ok := writer.store.keys.at(own, 1)
	if !ok {
		t.Fatal("no key")
	}
	fingerprint, err := writer.store.keys.fingerprint(material, id, epoch)
	if err != nil {
		t.Fatal(err)
	}
	record := HandoverRecord{Header: HandoverHeader{Version: handoverVersion, Initiator: writer.identity.Public(),
		Keys: []HandoverKey{{Realm: id, Epoch: epoch, Parent: parent, Fingerprint: fingerprint}}}}
	digest, err := record.Header.HeaderDigest()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := writer.store.keys.seal(recipient.recipient.Public(), realmkeyContext(id, epoch, recipient.identity.NodeID(), digest), material)
	if err != nil {
		t.Fatal(err)
	}
	record.Sealed = []HandoverCopy{{Recipient: recipient.identity.NodeID(), Realm: id, As: as, Sealed: sealed}}
	resignHandover(t, writer, &record)
	return record
}

// A holder below cannot make an ancestor's node keep realms without bound:
// made-up realms a descendant's member hands up stop at the tree limit.
func TestHandoverStopsAtTheTreeLimit(t *testing.T) {
	f := newAdoptFixture(t)
	view := f.view(false)
	tree := realm.TreeOf(f.X)
	if _, err := f.x2.store.ApplyHandover(tree, mustHandover(t, f), view); err != nil {
		t.Fatal(err)
	}
	for range realm.MaxTreeRealms + 4 {
		id, err := realm.NewRealmID()
		if err != nil {
			t.Fatal(err)
		}
		record := forgeHandover(t, f.y1, f.x2, f.Y, id, f.Y, f.X, 1)
		if _, err := f.x2.store.ApplyHandover(tree, record, view); err != nil {
			t.Fatal(err)
		}
	}
	held := 0
	for _, info := range f.x2.store.Realms() {
		if info.Tree == tree && (info.Status == StatusCurrent || info.Status == StatusBehind) {
			held++
		}
	}
	if held != realm.MaxTreeRealms {
		t.Fatalf("x2 holds %d realms of the tree, want the limit %d", held, realm.MaxTreeRealms)
	}
}

func mustHandover(t *testing.T, f *adoptFixture) HandoverRecord {
	t.Helper()
	record, err := f.x1.store.Handover([]realm.RealmID{f.Y}, []HandoverRecipient{{Node: f.x2.identity.NodeID(), As: f.X}}, f.view(false))
	if err != nil {
		t.Fatal(err)
	}
	return record
}
