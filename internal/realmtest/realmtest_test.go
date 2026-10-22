package realmtest

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// exampleTree is 10 §4.4: P > C [last layer] > D > E, and S below P.
func exampleTree(t *testing.T) *Tree {
	tree := New(t)
	p := tree.Realm("P", 2)
	tree.Realm("S", 1, Parent(p))
	c := tree.Realm("C", 2, Parent(p))
	tree.MarkLastLayer(c)
	d := tree.Realm("D", 1, Parent(c))
	tree.Realm("E", 1, Parent(d))
	return tree
}

func displayTier(d realm.Decision) string {
	if d.Tier == realm.TierInvisible {
		return string(realm.TierInvisible)
	}
	return d.DisplayTier()
}

func TestTreeFollowsTheExampleMatrix(t *testing.T) {
	tree := exampleTree(t)
	// Rows: initiator realm; columns: target realm P S C D E (10 §4.4).
	want := map[string][]string{
		"p1": {"member", "full_control", "full_control", "invisible", "invisible"},
		"s1": {"direct_forward", "member", "visible", "invisible", "invisible"},
		"c1": {"direct_forward", "visible", "member", "full_control", "full_control"},
		"d1": {"via_forward", "visible", "direct_forward", "member", "full_control"},
		"e1": {"via_forward", "visible", "direct_forward", "direct_forward", "member"},
	}
	targets := []string{"p2", "s1", "c2", "d1", "e1"}
	for from, row := range want {
		for column, to := range targets {
			if got := displayTier(tree.Decision(from, to)); got != row[column] {
				t.Errorf("%s -> %s: %s, want %s", from, to, got, row[column])
			}
		}
	}
	if decision := tree.Decision("d1", "p1"); decision.FirstHopRealm != tree.Node("c1").Realm().ID {
		t.Errorf("d1 -> p1 first hop: %s", decision.FirstHopRealm)
	}
	tree.UnmarkLastLayer(tree.Node("c1").Realm())
	if got := displayTier(tree.Decision("p1", "d1")); got != "full_control" {
		t.Errorf("p1 -> d1 without the mark: %s", got)
	}
}

func realmsOf(tree *Tree, names ...string) []realm.RealmID {
	var ids []realm.RealmID
	for _, name := range names {
		ids = append(ids, tree.Node(name).Realm().ID)
	}
	slices.Sort(ids)
	return ids
}

// The keyrings follow 12 §9.2: who holds which realm key, and which forward
// grants each realm's members hold.
func TestKeyRingsFollowTheKeyHolders(t *testing.T) {
	tree := exampleTree(t)
	keys := map[string][]string{
		"p1": {"p1", "s1", "c1"},
		"s1": {"s1"},
		"c1": {"c1", "d1", "e1"},
		"d1": {"d1", "e1"},
		"e1": {"e1"},
	}
	grants := map[string][]string{
		"p1": {},
		"s1": {"p1"},
		"c1": {"p1"},
		"d1": {"c1"},
		"e1": {"c1", "d1"},
	}
	all := []string{"p1", "s1", "c1", "d1", "e1"}
	for holder, held := range keys {
		ring := tree.KeyRing(holder)
		if got, want := ring.Realms(), realmsOf(tree, held...); !slices.Equal(got, want) {
			t.Errorf("%s holds keys of %v, want %v", holder, got, want)
		}
		own := tree.Node(holder).Realm().ID
		for _, ancestor := range all {
			_, has := ring.Grant(tree.Node(ancestor).Realm().ID, own)
			if want := slices.Contains(grants[holder], ancestor); has != want {
				t.Errorf("%s holds a grant from %s: %t, want %t", holder, ancestor, has, want)
			}
		}
	}
}

func credentialText(t *testing.T, source realmkey.CredentialSource, target realmkey.InboundTarget) string {
	t.Helper()
	credential, err := realmkey.DeriveInboundCredential(source, target)
	if err != nil {
		t.Fatal(err)
	}
	var text string
	if err := credential.WithAccount(func(value string) error { text = value; return nil }); err != nil {
		t.Fatal(err)
	}
	return text
}

// An ancestor member derives the same realm credential for a descendant's
// inbound as the descendant's own members: they hold the same key.
func TestAncestorsDeriveTheDescendantCredential(t *testing.T) {
	tree := exampleTree(t)
	c := tree.Node("c1").Realm()
	target := realmkey.InboundTarget{Node: tree.Node("c2").ID, InboundID: DefaultInboundID, Protocol: realmkey.ProtocolVLESS}
	roots := map[string]realmkey.Root{}
	for _, holder := range []string{"p1", "c1"} {
		held, ok := tree.KeyRing(holder).Current(c.ID)
		if !ok {
			t.Fatalf("%s holds no key for C", holder)
		}
		root, err := realmkey.DeriveRoot(held.Key, c.ID, held.Epoch)
		if err != nil {
			t.Fatal(err)
		}
		roots[holder] = root
	}
	if credentialText(t, roots["p1"], target) != credentialText(t, roots["c1"], target) {
		t.Fatal("P and C members derive different credentials for a C inbound")
	}
	// D's grant from C opens the grant account C's nodes compile for D.
	grant, ok := tree.KeyRing("d1").Grant(c.ID, tree.Node("d1").Realm().ID)
	if !ok {
		t.Fatal("d1 holds no grant from C")
	}
	compiled, err := roots["c1"].ForwardGrant(grant.Grantee(), grant.GranteeEpoch())
	if err != nil {
		t.Fatal(err)
	}
	if credentialText(t, grant, target) != credentialText(t, compiled, target) {
		t.Fatal("the delivered grant does not open C's grant account")
	}
}

func TestKickRotatesAndReachesTheKickedNode(t *testing.T) {
	tree := New(t)
	p := tree.Realm("P", 3)
	before := tree.Node("p1").Info()
	tree.Kick("p1", "p2")
	a, c := tree.Node("p1").Info(), tree.Node("p3").Info()
	if a.Epoch != 2 || c.Epoch != 2 || a.Fingerprint != c.Fingerprint || a.Fingerprint == before.Fingerprint || a.Members != 2 {
		t.Fatalf("after the kick: p1 %+v, p3 %+v", a, c)
	}
	if status := tree.Node("p2").Info().Status; status != realmstate.StatusKicked {
		t.Fatalf("p2 after the kick: %s", status)
	}
	if got := len(tree.KeyRing("p1").Epochs(p.ID)); got != 2 {
		t.Fatalf("p1 keeps %d epochs, want the current and the superseded one", got)
	}
	// Inside the fork window the kicked node still holds the old key only.
	if epochs := tree.KeyRing("p2").Epochs(p.ID); len(epochs) != 1 || epochs[0].Epoch != 1 {
		t.Fatalf("p2 holds %d epochs", len(epochs))
	}
	if !slices.Equal(memberNames(p), []string{"p1", "p3"}) || p.Epoch() != 2 {
		t.Fatalf("realm after the kick: %v at %d", memberNames(p), p.Epoch())
	}
	tree.Advance(realmstate.ForkWindow)
	tree.Tick()
	if _, held := tree.KeyRing("p2").Current(p.ID); held {
		t.Fatal("the kicked node kept the key past the fork window")
	}
}

func memberNames(r *Realm) []string {
	var names []string
	for _, node := range r.Members() {
		names = append(names, node.Name)
	}
	return names
}

func TestOfflineMemberFallsBehindAndCatchesUp(t *testing.T) {
	tree := New(t)
	tree.Realm("P", 3)
	tree.Offline("p3")
	tree.Rotate("p1")
	if epoch := tree.Node("p3").Info().Epoch; epoch != 1 {
		t.Fatalf("offline p3 at epoch %d", epoch)
	}
	tree.Online("p3")
	applied := tree.CatchUp("p3")
	if info := tree.Node("p3").Info(); info.Epoch != 2 || info.Status != realmstate.StatusCurrent || applied.Epoch != 2 {
		t.Fatalf("p3 after catching up: %+v", info)
	}
	if tree.Node("p3").Info().Fingerprint != tree.Node("p1").Info().Fingerprint {
		t.Fatal("p3 caught up to a different key")
	}
}

func TestLeaveAndJoinAfterRotation(t *testing.T) {
	tree := New(t)
	p := tree.Realm("P", 3)
	tree.Leave("p2")
	if status := tree.Node("p2").Info().Status; status != realmstate.StatusLeft {
		t.Fatalf("p2 after leaving: %s", status)
	}
	joined := tree.Join(p, "p4")
	if info := joined.Info(); info.Epoch != 2 || info.Members != 3 || p.Epoch() != 2 {
		t.Fatalf("p4 after joining: %+v", info)
	}
	tree.Reopen("p4")
	if info := tree.Node("p4").Info(); info.Epoch != 2 || info.Status != realmstate.StatusCurrent {
		t.Fatalf("p4 after a restart: %+v", info)
	}
}

func TestNodeConfigIsAValidSavedV3Config(t *testing.T) {
	tree := exampleTree(t)
	cfg := tree.NodeConfig("d1")
	if err := configstore.Validate(cfg.Config); err != nil {
		t.Fatal(err)
	}
	saved, err := configstore.LoadStore(cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Node.NodeID != string(cfg.NodeID) || len(saved.Inbounds) != 1 || saved.Inbounds[0].ID != DefaultInboundID {
		t.Fatalf("saved config: %+v", saved.Node)
	}
	if cfg.Realm != tree.Node("d1").Realm().ID || cfg.Tree.Tree != realm.TreeOf(cfg.Realm) || len(cfg.Tree.Realms) != 5 {
		t.Fatalf("tree of d1: %+v", cfg.Tree)
	}
	if !slices.Equal(cfg.KeyRing.Realms(), tree.KeyRing("d1").Realms()) {
		t.Fatal("NodeConfig keyring differs from KeyRing")
	}
}

func TestExportStateCarriesTheTreeKeyring(t *testing.T) {
	tree := exampleTree(t)
	path := tree.ExportState("c1", t.TempDir())
	state, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	object, err := state.ReadRealmObject(statestore.RealmKeyring)
	if err != nil || object.Restored {
		t.Fatalf("keyring object: restored %t, %v", object.Restored, err)
	}
	ring, err := realmkey.ImportKeyRing(object.Data)
	clear(object.Data)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ring.Realms(), realmsOf(tree, "c1", "d1", "e1")) {
		t.Fatalf("exported ring holds %v", ring.Realms())
	}
	if _, ok := ring.Grant(tree.Node("p1").Realm().ID, tree.Node("c1").Realm().ID); !ok {
		t.Fatal("exported ring lost the grant from P")
	}
	node, err := identity.LoadStore(state)
	if err != nil || node.NodeID() != tree.Node("c1").ID {
		t.Fatalf("exported identity: %v", err)
	}
	if ledger, err := state.ReadRealmObject(statestore.RealmDirectory); err != nil || len(ledger.Data) == 0 {
		t.Fatalf("exported ledger: %v", err)
	}
}

func TestSeedMakesTreesRepeatable(t *testing.T) {
	ids := map[string][]string{}
	for _, run := range []string{"first", "second"} {
		t.Run(run, func(t *testing.T) {
			tree := New(t, Seed(7))
			p := tree.Realm("P", 2)
			ids[run] = []string{string(p.ID), string(tree.Node("p1").ID), string(tree.Node("p2").ID)}
		})
	}
	if !slices.Equal(ids["first"], ids["second"]) || len(ids["first"]) != 3 {
		t.Fatalf("the same seed built different trees: %v", ids)
	}
}

// realmtest and the probe are test tools: no release binary may link them.
func TestNotLinkedIntoReleaseBinaries(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	out, err := exec.Command(goTool, "list", "-deps",
		"github.com/FrankoonG/x-tier/cmd/xtierd", "github.com/FrankoonG/x-tier/cmd/xtierctl").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasSuffix(line, "/internal/realmtest") || strings.Contains(line, "/internal/testtools/") {
			t.Errorf("release binaries link %s", line)
		}
	}
}
