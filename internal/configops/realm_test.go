package configops_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

func expectCode(t *testing.T, label string, err error, code string) {
	t.Helper()
	if got := publicerr.Code(err, "none.none"); got != code {
		t.Fatalf("%s: code=%s err=%v, want %s", label, got, err, code)
	}
}

// expectNoSecret marshals v and fails if any secret of the runtimes appears
// in it (15 §4.2 "keys never leave").
func expectNoSecret(t *testing.T, label string, v any, runtimes ...*realmfake.Runtime) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	for _, runtime := range runtimes {
		for _, secret := range runtime.Secrets() {
			if len(secret) >= 16 && bytes.Contains(raw, secret) {
				t.Fatalf("%s leaked key material", label)
			}
		}
	}
	return raw
}

func TestRealmReadsOfAMember(t *testing.T) {
	tree := realmtest.New(t)
	p := tree.Realm("P", 3)
	rt := realmfake.New(t, tree, "p1")
	rt.Offline[tree.Node("p3").ID] = true
	rt.Addresses[tree.Node("p2").ID] = "203.0.113.7:443"
	rt.Accounts = []configops.NodeAccount{
		{InboundID: "node-in", Protocol: "vless", Class: realm.ClassRealm, Realm: p.ID, Epoch: 1, State: configops.AccountActive},
		{InboundID: "other-in", Protocol: "trojan", Class: realm.ClassRealm, Realm: p.ID, Epoch: 1, State: configops.AccountPending, RestartsOnRotation: true},
		{InboundID: "node-in", Protocol: "vless", Class: realm.ClassRealm, Realm: "realm-AAAAAAAAAAAAAAAAAAAAAAAAAA", Epoch: 1, State: configops.AccountActive},
	}

	list, err := configops.ListRealms(rt)
	if err != nil {
		t.Fatal(err)
	}
	if list.Trees != 1 || len(list.Realms) != 1 {
		t.Fatalf("list=%+v", list)
	}
	summary := list.Realms[0]
	if summary.RealmID != p.ID || !summary.Held || summary.Status != realmstate.StatusCurrent || summary.TierView == nil || summary.Tier != "member" ||
		summary.Members != 3 || summary.MembersOnline == nil || *summary.MembersOnline != 2 || summary.Fingerprint == "" || summary.Name != "P" || summary.LatestEvent == nil {
		t.Fatalf("summary=%+v", summary)
	}
	raw := expectNoSecret(t, "list", list, rt)
	if !bytes.Contains(raw, []byte(`"tier":"member"`)) || bytes.Contains(raw, []byte("full_control")) {
		t.Fatalf("a same-realm tier must read member: %s", raw)
	}

	detail, err := configops.ShowRealm(rt, p.ID)
	if err != nil || !detail.Directory.Available || detail.Directory.RealmsInView != 1 || len(detail.Children) != 0 {
		t.Fatalf("show=%+v err=%v", detail, err)
	}
	expectNoSecret(t, "show", detail, rt)

	cfg := configstore.DefaultConfig()
	p2 := tree.Node("p2").ID
	cfg.RouteIntents = map[string]configstore.RouteIntent{"via-p2": {ID: "via-p2", TerminalNodeID: p2.String(), Paths: []configstore.RoutePath{{ID: "a", Hops: []configstore.RouteHop{{NodeID: p2.String()}}}}}}
	members, err := configops.RealmMembers(rt, cfg, p.ID)
	if err != nil || len(members.Members) != 3 {
		t.Fatalf("members=%+v err=%v", members, err)
	}
	for _, m := range members.Members {
		switch m.NodeID {
		case tree.Node("p1").ID:
			if !m.Self || m.Online == nil || !*m.Online || m.PublicAddress == nil || *m.PublicAddress {
				t.Fatalf("self=%+v", m)
			}
		case p2:
			if m.RoutesUsing != 1 || m.DisplayName != "p2" || len(m.Addresses) != 1 || !m.Addresses[0].Public || m.PublicAddress == nil || !*m.PublicAddress {
				t.Fatalf("p2=%+v", m)
			}
		case tree.Node("p3").ID:
			if m.Online == nil || *m.Online || m.Link.Shape != configops.LinkUnobserved {
				t.Fatalf("p3=%+v", m)
			}
		}
	}
	expectNoSecret(t, "members", members, rt)

	events, err := configops.RealmEvents(rt, p.ID)
	if err != nil || len(events.Events) < 2 || events.Limit != realmstate.MaxEvents || events.Events[0].At.Before(events.Events[len(events.Events)-1].At) {
		t.Fatalf("events=%+v err=%v", events, err)
	}

	credentials, err := configops.RealmCredentials(rt, p.ID, "")
	if err != nil || len(credentials.Accounts) != 2 || credentials.ForwardGrants == nil {
		t.Fatalf("credentials=%+v err=%v", credentials, err)
	}
	one, err := configops.RealmCredentials(rt, p.ID, "other-in")
	if err != nil || len(one.Accounts) != 1 || !one.Accounts[0].RestartsOnRotation {
		t.Fatalf("filtered credentials=%+v err=%v", one, err)
	}
	expectNoSecret(t, "credentials", credentials, rt)

	trees, err := configops.RealmTrees(rt, "")
	if err != nil || len(trees.Trees) != 1 || len(trees.Trees[0].Nodes) != 3 || trees.Trees[0].SelfRealm != p.ID {
		t.Fatalf("trees=%+v err=%v", trees, err)
	}
	if _, err := configops.RealmTrees(rt, realm.RealmID("realm-AAAAAAAAAAAAAAAAAAAAAAAAAA")); err == nil {
		t.Fatal("an unknown tree was answered")
	}
	expectNoSecret(t, "tree", trees, rt)

	local := configops.LocalRealms(rt)
	if !local.Available || local.Realms != 1 || local.Members != 3 || local.MembersOnline == nil || *local.MembersOnline != 2 {
		t.Fatalf("local=%+v", local)
	}
	_, err = configops.ShowRealm(rt, realm.RealmID("realm-AAAAAAAAAAAAAAAAAAAAAAAAAA"))
	expectCode(t, "show unknown", err, configops.CodeRealmUnknown)
}

func TestRealmReadsWithoutADirectoryReportNothingUnobserved(t *testing.T) {
	tree := realmtest.New(t)
	p := tree.Realm("P", 2)
	rt := realmfake.New(t, tree, "p1")
	rt.Directory = false
	list, err := configops.ListRealms(rt)
	if err != nil || len(list.Realms) != 1 || list.Realms[0].MembersOnline != nil || list.Realms[0].Tier != "member" {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	raw, _ := json.Marshal(list)
	if !bytes.Contains(raw, []byte(`"members_online":null`)) {
		t.Fatalf("an unobserved count was not null: %s", raw)
	}
	members, err := configops.RealmMembers(rt, configstore.DefaultConfig(), p.ID)
	if err != nil || len(members.Members) != 2 || members.Members[0].Online != nil {
		t.Fatalf("members=%+v err=%v", members, err)
	}
}

func TestRealmOperationsFailClosedWithoutARuntime(t *testing.T) {
	ctx := context.Background()
	if _, err := configops.ListRealms(nil); err == nil {
		t.Fatal("list without a runtime")
	} else {
		expectCode(t, "list", err, configops.CodeRealmUnavailable)
	}
	_, err := configops.CreateRealm(ctx, nil, "P", true)
	expectCode(t, "create", err, configops.CodeRealmUnavailable)
	if local := configops.LocalRealms(nil); local.Available || local.Items == nil {
		t.Fatalf("local=%+v", local)
	}
}

func TestKickPreviewsThenRotatesOnce(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 4)
	rt := realmfake.New(t, tree, "p1")
	targets := []string{tree.Node("p3").ID.String(), tree.Node("p2").ID.String()}

	preview, err := configops.KickMembers(ctx, rt, p.ID, targets, true)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.DryRun || preview.FromEpoch != 1 || preview.ToEpoch != 2 || len(preview.Nodes) != 2 || !slices.IsSorted(preview.Nodes) ||
		!slices.Contains(preview.Effects, configops.EffectRemovedConnectionsClose) || !slices.Equal(preview.Rotates, []realm.RealmID{p.ID}) {
		t.Fatalf("preview=%+v", preview)
	}
	if len(rt.Calls()) != 0 || tree.Node("p1").Info().Epoch != 1 {
		t.Fatal("a preview changed the realm")
	}

	for label, tc := range map[string]struct {
		nodes []string
		code  string
	}{
		"none":      {nil, configops.CodeRealmRequestInvalid},
		"malformed": {[]string{"not a node"}, configops.CodeRealmRequestInvalid},
		"duplicate": {[]string{targets[0], targets[0]}, configops.CodeRealmRequestInvalid},
		"self":      {[]string{tree.Node("p1").ID.String()}, configops.CodeRealmRequestInvalid},
		"stranger":  {[]string{identity.NodeID("node-" + strings.Repeat("a", 52)).String()}, configops.CodeRealmRequestInvalid},
		"too many":  {slices.Repeat([]string{targets[0]}, realm.MaxRealmMembers+1), configops.CodeRealmRequestInvalid},
	} {
		_, err := configops.KickMembers(ctx, rt, p.ID, tc.nodes, true)
		expectCode(t, "kick "+label, err, tc.code)
	}
	// A well-formed NodeID that is not on the roster.
	outsider := realmtest.New(t, realmtest.Seed(tree.Seed()+1))
	outsider.Realm("Q", 1)
	_, err = configops.KickMembers(ctx, rt, p.ID, []string{outsider.Node("q1").ID.String()}, true)
	expectCode(t, "kick outsider", err, configops.CodeRealmMemberUnknown)

	applied, err := configops.KickMembers(ctx, rt, p.ID, targets, false)
	if err != nil {
		t.Fatal(err)
	}
	if applied.DryRun || applied.ToEpoch != 2 || applied.Realm == nil || applied.Realm.Epoch != 2 || applied.Realm.Members != 2 || applied.Delivered == nil {
		t.Fatalf("applied=%+v", applied)
	}
	if calls := rt.Calls(); !slices.Equal(calls, []string{"kick"}) {
		t.Fatalf("one kick of two nodes made calls %v", calls)
	}
	expectNoSecret(t, "kick", applied, rt)

	rotate, err := configops.RotateRealm(ctx, rt, p.ID, true)
	if err != nil || rotate.FromEpoch != 2 || rotate.ToEpoch != 3 {
		t.Fatalf("rotate preview=%+v err=%v", rotate, err)
	}
	rotated, err := configops.RotateRealm(ctx, rt, p.ID, false)
	if err != nil || rotated.Realm == nil || rotated.Realm.Epoch != 3 {
		t.Fatalf("rotate=%+v err=%v", rotated, err)
	}
}

func TestAKickedNodeCanOnlyRemoveItsRecord(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 3)
	tree.Kick("p1", "p2")
	rt := realmfake.New(t, tree, "p2")

	list, err := configops.ListRealms(rt)
	if err != nil || len(list.Realms) != 1 || list.Realms[0].Status != realmstate.StatusKicked || list.Realms[0].TierView != nil || len(list.Realms[0].RemovedBy) != 1 {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	_, err = configops.RotateRealm(ctx, rt, p.ID, true)
	expectCode(t, "rotate", err, configops.CodeRealmKicked)
	_, _, err = configops.ExportToken(ctx, rt, p.ID)
	expectCode(t, "token", err, configops.CodeRealmKicked)
	_, err = configops.KickMembers(ctx, rt, p.ID, []string{tree.Node("p3").ID.String()}, true)
	expectCode(t, "kick", err, configops.CodeRealmKicked)

	preview, err := configops.LeaveRealm(ctx, rt, p.ID, false, true)
	if err != nil || preview.Leave != configops.LeaveRemoveRecord {
		t.Fatalf("leave preview=%+v err=%v", preview, err)
	}
	left, err := configops.LeaveRealm(ctx, rt, p.ID, false, false)
	if err != nil || left.Realm != nil {
		t.Fatalf("leave=%+v err=%v", left, err)
	}
	if _, ok := tree.Node("p2").Store.Realm(p.ID); ok {
		t.Fatal("the record of the realm stayed")
	}
}

func TestABehindNodeMustCatchUpFirst(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 3)
	if err := tree.Node("p3").Store.ObserveEpoch(p.ID, 2); err != nil {
		t.Fatal(err)
	}
	rt := realmfake.New(t, tree, "p3")
	if info := tree.Node("p3").Info(); info.Status != realmstate.StatusBehind {
		t.Skipf("ObserveEpoch left the node %s", info.Status)
	}
	_, err := configops.RotateRealm(ctx, rt, p.ID, true)
	expectCode(t, "rotate", err, configops.CodeRealmEpochBehind)
	_, err = configops.LeaveRealm(ctx, rt, p.ID, false, true)
	expectCode(t, "leave", err, configops.CodeRealmEpochBehind)
	if forced, err := configops.LeaveRealm(ctx, rt, p.ID, true, true); err != nil || forced.Leave != configops.LeaveLocalOnly {
		t.Fatalf("forced leave=%+v err=%v", forced, err)
	}
}

func TestTokenJoinAndItsFailures(t *testing.T) {
	ctx := context.Background()
	treeP := realmtest.New(t)
	p := treeP.Realm("P", 2)
	host := realmfake.New(t, treeP, "p1")
	treeJ := realmtest.New(t, realmtest.Seed(7))
	treeJ.Realm("J", 1)
	joiner := realmfake.New(t, treeJ, "j1")

	text, change, err := configops.ExportToken(ctx, host, p.ID)
	if err != nil || change.RealmID != p.ID || !slices.Contains(change.Effects, configops.EffectTokenGrantsMembership) {
		t.Fatalf("token change=%+v err=%v", change, err)
	}
	expectNoSecret(t, "token change", change, host)
	tokenText := slices.Clone(text.Bytes())
	token, err := configops.ParseToken(tokenText)
	if err != nil {
		t.Fatal(err)
	}

	_, err = configops.JoinRealm(ctx, joiner, token, true)
	expectCode(t, "join without a reachable seed", err, configops.CodeRealmSeedUnreachable)
	joiner.Sponsor(treeP, "p1")
	preview, err := configops.JoinRealm(ctx, joiner, token, true)
	if err != nil || preview.Join == nil || preview.Join.Realm != p.ID || preview.Join.Members != 3 || !slices.Contains(preview.Effects, configops.EffectTrustEveryMember) {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	if len(joiner.Calls()) != 0 {
		t.Fatal("a join preview joined")
	}
	if raw := expectNoSecret(t, "join preview", preview, host, joiner); bytes.Contains(raw, tokenText) {
		t.Fatal("the preview echoed the token")
	}
	joined, err := configops.JoinRealm(ctx, joiner, token, false)
	if err != nil || joined.Realm == nil || joined.Realm.Status != realmstate.StatusCurrent || joined.Realm.Tier != "member" {
		t.Fatalf("join=%+v err=%v", joined, err)
	}
	expectNoSecret(t, "join", joined, host, joiner)
	_, err = configops.JoinRealm(ctx, joiner, token, true)
	expectCode(t, "join twice", err, configops.CodeRealmAlreadyMember)

	garbage := []byte("XTJ1-" + strings.Repeat("Q", 120))
	_, err = configops.ParseToken(garbage)
	expectCode(t, "garbage token", err, configops.CodeRealmTokenInvalid)
	if strings.Contains(err.Error(), string(garbage[5:])) {
		t.Fatal("the parse error echoed the token text")
	}
}

func TestCreateRenameAndLeaveTheLastRealm(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	tree.Realm("P", 1)
	rt := realmfake.New(t, tree, "p1")
	for _, name := range []string{"", strings.Repeat("x", realmstate.MaxNameBytes+1), "tab\there", string([]byte{0xff})} {
		_, err := configops.CreateRealm(ctx, rt, name, true)
		expectCode(t, "create "+name, err, configops.CodeRealmNameInvalid)
	}
	preview, err := configops.CreateRealm(ctx, rt, "Office", true)
	if err != nil || preview.Name != "Office" || preview.Realm != nil || len(rt.Calls()) != 0 {
		t.Fatalf("create preview=%+v err=%v", preview, err)
	}
	created, err := configops.CreateRealm(ctx, rt, "Office", false)
	if err != nil || created.Realm == nil || created.Realm.Name != "Office" || created.Realm.Members != 1 {
		t.Fatalf("create=%+v err=%v", created, err)
	}
	renamed, err := configops.RenameRealm(ctx, rt, created.RealmID, "Office 2", false)
	if err != nil || renamed.Realm == nil || renamed.Realm.Name != "Office 2" {
		t.Fatalf("rename=%+v err=%v", renamed, err)
	}
	leave, err := configops.LeaveRealm(ctx, rt, created.RealmID, false, true)
	if err != nil || leave.Leave != configops.LeaveDissolve {
		t.Fatalf("leave preview=%+v err=%v", leave, err)
	}
	if _, err := configops.LeaveRealm(ctx, rt, created.RealmID, false, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := tree.Node("p1").Store.Realm(created.RealmID); ok {
		t.Fatal("the last member left but the realm stayed")
	}
	_, err = configops.LeaveRealm(ctx, rt, created.RealmID, false, true)
	expectCode(t, "leave again", err, configops.CodeRealmUnknown)
}

func TestLeaveWithoutAReachableMember(t *testing.T) {
	ctx := context.Background()
	tree := realmtest.New(t)
	p := tree.Realm("P", 2)
	rt := realmfake.New(t, tree, "p2")
	rt.Unreachable = true
	preview, err := configops.LeaveRealm(ctx, rt, p.ID, false, true)
	if err != nil || preview.Leave != configops.LeaveRequestRotation {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	_, err = configops.LeaveRealm(ctx, rt, p.ID, false, false)
	expectCode(t, "leave", err, configops.CodeRealmNoMemberReachable)
	forced, err := configops.LeaveRealm(ctx, rt, p.ID, true, false)
	if err != nil || forced.Leave != configops.LeaveLocalOnly || !slices.Contains(forced.Effects, configops.EffectOthersMustKick) {
		t.Fatalf("forced=%+v err=%v", forced, err)
	}
}

// A join apply syncs with the seed once: previewing first would take a
// second summary from the seed, which limits them per account and source
// (12 §6.2). The fake seed serves one sync here, so an apply that previews
// first is refused.
func TestJoinApplySyncsWithTheSeedOnce(t *testing.T) {
	ctx := context.Background()
	treeP := realmtest.New(t)
	p := treeP.Realm("P", 2)
	host := realmfake.New(t, treeP, "p1")
	treeJ := realmtest.New(t, realmtest.Seed(7))
	treeJ.Realm("J", 1)
	joiner := realmfake.New(t, treeJ, "j1")
	joiner.Sponsor(treeP, "p1")
	joiner.SyncLimit = 1
	text, _, err := configops.ExportToken(ctx, host, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	token, err := configops.ParseToken(slices.Clone(text.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	joined, err := configops.JoinRealm(ctx, joiner, token, false)
	if err != nil || joined.DryRun || joined.Join != nil || joined.RealmID != p.ID || joined.Realm == nil ||
		joined.Realm.Status != realmstate.StatusCurrent || !slices.Contains(joined.Effects, configops.EffectTrustEveryMember) {
		t.Fatalf("join=%+v err=%v", joined, err)
	}
	if got := joiner.Syncs(); got != 1 {
		t.Fatalf("a join apply took %d seed syncs, want 1", got)
	}
}

// A seed that refuses by its summary rate is reported as realm.sync_busy,
// not realm.failed, with a message that says to wait and names no secret.
func TestJoinRefusedByABusySeedIsSyncBusy(t *testing.T) {
	ctx := context.Background()
	treeP := realmtest.New(t)
	p := treeP.Realm("P", 2)
	host := realmfake.New(t, treeP, "p1")
	treeJ := realmtest.New(t, realmtest.Seed(7))
	treeJ.Realm("J", 1)
	joiner := realmfake.New(t, treeJ, "j1")
	joiner.Sponsor(treeP, "p1")
	joiner.SyncLimit = 1
	text, _, err := configops.ExportToken(ctx, host, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokenText := slices.Clone(text.Bytes())
	token, err := configops.ParseToken(tokenText)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configops.JoinRealm(ctx, joiner, token, true); err != nil {
		t.Fatalf("preview: %v", err)
	}
	for _, dryRun := range []bool{true, false} {
		_, err = configops.JoinRealm(ctx, joiner, token, dryRun)
		expectCode(t, "join past the seed's rate", err, configops.CodeRealmSyncBusy)
		message := publicerr.Message(err, configops.CodeRealmFailed)
		if !strings.Contains(message, "retry in 10 seconds") || bytes.Contains([]byte(err.Error()+message), tokenText) {
			t.Fatalf("busy message %q, error %q", message, err.Error())
		}
	}
	if _, ok := joiner.Node.Store.Realm(p.ID); ok || len(joiner.Calls()) != 1 {
		t.Fatalf("a busy seed left a join behind; calls %v", joiner.Calls())
	}
}
