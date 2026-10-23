package configops_test

import (
	"context"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// tokenOf exports the join token of node name's realm and parses it back.
func tokenOf(t *testing.T, tree *realmtest.Tree, name string) (realmkey.JoinToken, *realmfake.Runtime) {
	t.Helper()
	host := realmfake.New(t, tree, name)
	text, _, err := configops.ExportToken(context.Background(), host, tree.Node(name).Realm().ID)
	if err != nil {
		t.Fatal(err)
	}
	token, err := configops.ParseToken(text.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return token, host
}

// withoutTree hides a runtime's tree operations.
type withoutTree struct{ configops.RealmRuntime }

func checkStates(checks []configops.RealmCheck) []string {
	out := make([]string, 0, len(checks))
	for _, c := range checks {
		out = append(out, c.Check+"="+c.State)
	}
	return out
}

func TestAdoptPreviewsChecksAndApplies(t *testing.T) {
	ctx := context.Background()
	treeJ := realmtest.New(t)
	j := treeJ.Realm("J", 2)
	treeY := realmtest.New(t, realmtest.Seed(treeJ.Seed()+1))
	y := treeY.Realm("Y", 2)
	token, host := tokenOf(t, treeY, "y1")
	rt := realmfake.New(t, treeJ, "j1")
	rt.Sponsor(treeY, "y1")

	if _, err := configops.AdoptRealm(ctx, withoutTree{rt}, j.ID, token, true); err == nil {
		t.Fatal("a runtime without tree operations adopted")
	} else {
		expectCode(t, "no tree runtime", err, configops.CodeRealmUnavailable)
	}
	_, err := configops.AdoptRealm(ctx, rt, y.ID, token, true)
	expectCode(t, "parent not held", err, configops.CodeRealmUnknown)

	preview, err := configops.AdoptRealm(ctx, rt, j.ID, token, true)
	if err != nil || preview.Blocked || preview.Adopt == nil || preview.Adopt.Members != 2 || preview.Parent != j.ID || preview.RealmID != y.ID || len(rt.Calls()) != 0 {
		t.Fatalf("preview=%+v err=%v calls=%v", preview, err, rt.Calls())
	}
	want := []string{"not_held=pass", "token_current=pass", "top_level=pass", "no_cycle=pass", "one_realm_per_node=pass", "tree_limit=pass"}
	if got := checkStates(preview.Checks); !slices.Equal(got, want) {
		t.Fatalf("checks=%v", got)
	}
	if !slices.Contains(preview.Effects, configops.EffectParentControlsChild) || !slices.Contains(preview.Effects, configops.EffectChildForwardsUp) {
		t.Fatalf("effects=%v", preview.Effects)
	}
	expectNoSecret(t, "adopt preview", preview, rt, host)

	applied, err := configops.AdoptRealm(ctx, rt, j.ID, token, false)
	if err != nil || applied.Realm == nil || applied.Realm.Role != realmstate.RoleAncestor || applied.Realm.Tier != "full_control" || !slices.Equal(rt.Calls(), []string{"adopt"}) {
		t.Fatalf("adopt=%+v err=%v calls=%v", applied, err, rt.Calls())
	}
	expectNoSecret(t, "adopt", applied, rt, host)
	detail, err := configops.ShowRealm(rt, j.ID)
	if err != nil || len(detail.Children) != 1 || detail.Children[0].RealmID != y.ID || detail.Children[0].Tier != "full_control" {
		t.Fatalf("children of J=%+v err=%v", detail.Children, err)
	}

	// Adopting it again: the preview lists the blocked check and stops;
	// the apply answers the same failure as an error.
	again, err := configops.AdoptRealm(ctx, rt, j.ID, token, true)
	if err != nil || !again.Blocked || again.Checks[0].ErrorCode != configops.CodeRealmAlreadyMember {
		t.Fatalf("preview again=%+v err=%v", again, err)
	}
	if got := checkStates(again.Checks); got[0] != "not_held=blocked" || got[1] != "token_current=unchecked" {
		t.Fatalf("checks again=%v", got)
	}
	_, err = configops.AdoptRealm(ctx, rt, j.ID, token, false)
	expectCode(t, "adopt again", err, configops.CodeRealmAlreadyMember)
	if !slices.Equal(rt.Calls(), []string{"adopt"}) {
		t.Fatalf("calls=%v", rt.Calls())
	}
}

func TestAdoptRefusesARealmWithAParent(t *testing.T) {
	ctx := context.Background()
	treeJ := realmtest.New(t)
	j := treeJ.Realm("J", 1)
	treeX := realmtest.New(t, realmtest.Seed(treeJ.Seed()+2))
	p := treeX.Realm("P", 1)
	treeX.Realm("C", 1, realmtest.Parent(p))
	token, _ := tokenOf(t, treeX, "c1")
	rt := realmfake.New(t, treeJ, "j1")
	rt.Sponsor(treeX, "c1")

	preview, err := configops.AdoptRealm(ctx, rt, j.ID, token, true)
	if err != nil || !preview.Blocked || preview.Adopt != nil {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	want := []string{"not_held=pass", "token_current=pass", "top_level=blocked", "no_cycle=unchecked", "one_realm_per_node=unchecked", "tree_limit=unchecked"}
	if got := checkStates(preview.Checks); !slices.Equal(got, want) || preview.Checks[2].ErrorCode != configops.CodeRealmNotTopLevel {
		t.Fatalf("checks=%v", got)
	}
	_, err = configops.AdoptRealm(ctx, rt, j.ID, token, false)
	expectCode(t, "adopt a child", err, configops.CodeRealmNotTopLevel)

	_, err = configops.AdoptRealm(ctx, rt, j.ID, realmkey.JoinToken{RealmID: j.ID}, true)
	expectCode(t, "adopt itself", err, configops.CodeRealmRequestInvalid)
	rt.Unreachable = true
	_, err = configops.AdoptRealm(ctx, rt, j.ID, token, true)
	expectCode(t, "no seed", err, configops.CodeRealmSeedUnreachable)
}

func TestReleasePreviewsWhatGoesAndApplies(t *testing.T) {
	ctx := context.Background()
	treeJ := realmtest.New(t)
	j := treeJ.Realm("J", 1)
	treeY := realmtest.New(t, realmtest.Seed(treeJ.Seed()+3))
	y := treeY.Realm("Y", 1)
	token, _ := tokenOf(t, treeY, "y1")
	rt := realmfake.New(t, treeJ, "j1")
	rt.Sponsor(treeY, "y1")
	if _, err := configops.AdoptRealm(ctx, rt, j.ID, token, false); err != nil {
		t.Fatal(err)
	}

	_, err := configops.ReleaseRealm(ctx, rt, j.ID, j.ID, true)
	expectCode(t, "release itself", err, configops.CodeRealmRequestInvalid)
	_, err = configops.ReleaseRealm(ctx, rt, y.ID, j.ID, true)
	expectCode(t, "release from a realm held as an ancestor", err, configops.CodeRealmNotMember)
	other := treeJ.Realm("K", 1)
	_, err = configops.ReleaseRealm(ctx, rt, j.ID, other.ID, true)
	expectCode(t, "release a stranger", err, configops.CodeRealmNotChild)

	preview, err := configops.ReleaseRealm(ctx, rt, j.ID, y.ID, true)
	if err != nil || !slices.Equal(preview.Children, []realm.RealmID{y.ID}) || !slices.Equal(preview.Deletes, []realm.RealmID{y.ID}) ||
		!slices.Equal(preview.Rotates, []realm.RealmID{y.ID}) || !slices.Equal(preview.Cut, []realm.RealmID{j.ID}) ||
		!slices.Equal(preview.Effects, []string{configops.EffectKeysDeleted, configops.EffectChildRotates, configops.EffectForwardGrantsEnd}) {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	rt.Unreachable = true
	_, err = configops.ReleaseRealm(ctx, rt, j.ID, y.ID, false)
	expectCode(t, "no member of the child", err, configops.CodeRealmNoMemberReachable)
	if _, ok := rt.Node.Store.Realm(y.ID); !ok {
		t.Fatal("an undelivered release dropped the child")
	}
	rt.Unreachable = false
	applied, err := configops.ReleaseRealm(ctx, rt, j.ID, y.ID, false)
	if err != nil || applied.Realm == nil || applied.Realm.RealmID != j.ID {
		t.Fatalf("release=%+v err=%v", applied, err)
	}
	if _, ok := rt.Node.Store.Realm(y.ID); ok {
		t.Fatal("the released child is still held")
	}
	if calls := rt.Calls(); !slices.Equal(calls, []string{"adopt", "release", "release"}) {
		t.Fatalf("calls=%v", calls)
	}
}

// P > C > D > E: marking C hides D and E from P (10 §6); the preview says
// which keys go and that C's members rotate them.
func TestLastLayerPreviewsTheRealmsBelowTheMark(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 1)
	c := tree.Realm("C", 1, realmtest.Parent(p))
	d := tree.Realm("D", 1, realmtest.Parent(c))
	e := tree.Realm("E", 1, realmtest.Parent(d))
	rt := realmfake.New(t, tree, "p1")

	for label, children := range map[string][]string{"none": nil, "twice": {string(c.ID), string(c.ID)}, "itself": {string(p.ID)}, "malformed": {"realm-x"}} {
		_, err := configops.SetLastLayer(ctx, rt, p.ID, children, true, true)
		expectCode(t, label, err, configops.CodeRealmRequestInvalid)
	}
	_, err := configops.SetLastLayer(ctx, rt, p.ID, []string{string(d.ID)}, true, true)
	expectCode(t, "a grandchild", err, configops.CodeRealmNotChild)
	_, err = configops.SetLastLayer(ctx, rt, c.ID, []string{string(d.ID)}, true, true)
	expectCode(t, "from a realm held as an ancestor", err, configops.CodeRealmUnknown)

	preview, err := configops.SetLastLayer(ctx, rt, p.ID, []string{string(c.ID)}, true, true)
	if err != nil || preview.Action != "realm-mark-last-layer" || !slices.Equal(preview.Children, []realm.RealmID{c.ID}) || preview.LastLayer == nil || !*preview.LastLayer {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	below := []realm.RealmID{d.ID, e.ID}
	slices.Sort(below)
	if !slices.Equal(preview.Deletes, below) || !slices.Equal(preview.Rotates, below) || !slices.Contains(preview.Effects, configops.EffectPolicyLineOnly) ||
		!slices.Contains(preview.Effects, configops.EffectDescendantsViaForward) || len(rt.Calls()) != 0 {
		t.Fatalf("preview=%+v calls=%v", preview, rt.Calls())
	}

	applied, err := configops.SetLastLayer(ctx, rt, p.ID, []string{string(c.ID)}, true, false)
	if err != nil || !slices.Equal(rt.Calls(), []string{"last-layer"}) || applied.Realm == nil {
		t.Fatalf("mark=%+v err=%v calls=%v", applied, err, rt.Calls())
	}
	if !tree.Snapshot("p1").Realms[1].LastLayer {
		t.Fatal("the mark was not written")
	}
	again, err := configops.SetLastLayer(ctx, rt, p.ID, []string{string(c.ID)}, true, false)
	if err != nil || len(again.Children) != 0 || !slices.Equal(again.Unchanged, []realm.RealmID{c.ID}) || len(again.Effects) != 0 || len(rt.Calls()) != 1 {
		t.Fatalf("mark again=%+v err=%v calls=%v", again, err, rt.Calls())
	}
	unmark, err := configops.SetLastLayer(ctx, rt, p.ID, []string{string(c.ID)}, false, true)
	if err != nil || unmark.Action != "realm-unmark-last-layer" || !slices.Equal(unmark.Effects, []string{configops.EffectDescendantsRecognised}) || len(unmark.Deletes) != 0 {
		t.Fatalf("unmark=%+v err=%v", unmark, err)
	}
}

// C detaches from P: C rotates with P cut, and so does every realm below C
// that P recognised, here Y, which c1 adopted. Below a last layer P
// recognised nothing under C.
func TestDetachPreviewsTheCutAndRotates(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 1)
	c := tree.Realm("C", 1, realmtest.Parent(p))
	treeY := realmtest.New(t, realmtest.Seed(tree.Seed()+4))
	y := treeY.Realm("Y", 1)
	token, _ := tokenOf(t, treeY, "y1")
	rt := realmfake.New(t, tree, "c1")
	rt.Sponsor(treeY, "y1")
	if _, err := configops.AdoptRealm(ctx, rt, c.ID, token, false); err != nil {
		t.Fatal(err)
	}

	_, err := configops.DetachRealm(ctx, rt, y.ID, true)
	expectCode(t, "detach a realm held as an ancestor", err, configops.CodeRealmNotMember)
	preview, err := configops.DetachRealm(ctx, rt, c.ID, true)
	if err != nil || preview.Parent != p.ID || !slices.Equal(preview.Cut, []realm.RealmID{p.ID}) || !slices.Equal(preview.Rotates, []realm.RealmID{c.ID, y.ID}) ||
		preview.FromEpoch != 1 || preview.ToEpoch != 2 || !slices.Contains(preview.Effects, configops.EffectAncestorsCut) {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	tree.MarkLastLayer(c)
	marked, err := configops.DetachRealm(ctx, rt, c.ID, true)
	if err != nil || !slices.Equal(marked.Rotates, []realm.RealmID{c.ID}) {
		t.Fatalf("preview under a mark=%+v err=%v", marked, err)
	}
	applied, err := configops.DetachRealm(ctx, rt, c.ID, false)
	if err != nil || applied.Delivered == nil || applied.ToEpoch != 2 || !slices.Equal(rt.Calls(), []string{"adopt", "detach"}) {
		t.Fatalf("detach=%+v err=%v calls=%v", applied, err, rt.Calls())
	}

	top := realmfake.New(t, tree, "p1")
	_, err = configops.DetachRealm(ctx, top, p.ID, true)
	expectCode(t, "detach a top-level realm", err, configops.CodeRealmNoParent)
}
