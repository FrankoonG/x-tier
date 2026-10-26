package realmsync

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

func members(t *testing.T, node *testNode, id realm.RealmID) []identity.NodeID {
	t.Helper()
	list, err := node.store.Members(id)
	if err != nil {
		t.Fatal(err)
	}
	var out []identity.NodeID
	for _, m := range list {
		out = append(out, m.Node)
	}
	slices.Sort(out)
	return out
}

func ids(nodes ...*testNode) []identity.NodeID {
	var out []identity.NodeID
	for _, node := range nodes {
		out = append(out, node.id())
	}
	slices.Sort(out)
	return out
}

// threeMembers builds realm R with members a, b, c that all see each other.
func threeMembers(t *testing.T) (*network, realm.RealmID, *testNode, *testNode, *testNode) {
	t.Helper()
	n := newNetwork(t)
	a, b, c := n.node("a"), n.node("b"), n.node("c")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	join(t, a, b, created.ID)
	join(t, a, c, created.ID)
	n.syncAll(a, b, c)
	for _, node := range []*testNode{a, b, c} {
		if got := members(t, node, created.ID); !slices.Equal(got, ids(a, b, c)) {
			t.Fatalf("%s sees roster %v, want all three", node.name, got)
		}
	}
	return n, created.ID, a, b, c
}

func TestJoinSyncsTheDirectoryBothWays(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	if a.keys != 1 {
		t.Fatalf("create reported %d keyring changes, want 1", a.keys)
	}
	info := join(t, a, b, created.ID)
	if info.Epoch != realm.FirstEpoch || info.Status != realmstate.StatusCurrent || b.keys != 1 {
		t.Fatalf("joined at %+v with %d keyring changes", info, b.keys)
	}
	// The joiner pushed its card on the seed connection: the seed knows it
	// without a pull.
	if got := members(t, a, created.ID); !slices.Equal(got, ids(a, b)) {
		t.Fatalf("seed roster %v, want both", got)
	}
	view, err := b.svc.View(realm.TreeOf(created.ID))
	if err != nil {
		t.Fatal(err)
	}
	rv, ok := view.Realm(created.ID)
	if !ok || rv.DisplayName != "R" || len(rv.Members) != 2 {
		t.Fatalf("joiner view %+v", rv)
	}
	for _, m := range rv.Members {
		if m.Node == a.id() && len(m.Inbounds) != 1 {
			t.Fatalf("joiner does not see the seed's inbound")
		}
	}
}

// A join brings the seed's directory with it: the members in it are route
// inputs at once, so what follows the route generation (the daemon's link
// samples, transit leases) sees them without waiting for the next
// maintenance round, which would leave a freshly joined node reading every
// link unobserved for up to that long.
func TestJoinMovesTheRouteGeneration(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	before, moves := b.svc.RouteGeneration(), b.routeMoves()
	join(t, a, b, created.ID)
	if b.svc.RouteGeneration() == before || b.routeMoves() == moves {
		t.Fatal("the join did not move the joiner's route generation")
	}
	seen := false
	for _, view := range b.svc.RouteRealms().Trees {
		if rv, ok := view.Realm(created.ID); ok {
			seen = slices.ContainsFunc(rv.Members, func(m realmdir.Member) bool { return m.Node == a.id() && len(m.Inbounds) > 0 })
		}
	}
	if !seen {
		t.Fatal("the joiner's route inputs do not hold the seed and its inbound")
	}
}

func TestJoinDryRunChangesNothing(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, _ := a.svc.Create("R")
	text, err := a.svc.Token(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := mustParse(t, text.Bytes())
	result, err := b.svc.Join(context.Background(), token, true)
	if err != nil || result.Info != nil || result.Preview.Realm != created.ID || result.Preview.Members != 2 {
		t.Fatalf("dry run %+v, %v", result, err)
	}
	if _, ok := b.store.Realm(created.ID); ok || len(b.svc.Trees()) != 0 || b.keys != 0 {
		t.Fatal("dry run changed the joiner")
	}
}

func TestJoinWithASupersededTokenIsRefused(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, _ := a.svc.Create("R")
	text, err := a.svc.Token(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := mustParse(t, text.Bytes())
	if _, err := a.svc.Rotate(created.ID); err != nil {
		t.Fatal(err)
	}
	a.wait()
	if _, err := b.svc.Join(context.Background(), token, false); err == nil {
		t.Fatal("a token of a rotated realm still joined")
	}
	if _, ok := b.store.Realm(created.ID); ok {
		t.Fatal("refused join left state behind")
	}
}

func TestKickPushesTheRotationAndTheKickedNodeLearnsIt(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	// c holds a connection to a, opened as a realm account before the kick.
	held := openWith(t, c, a, id, realm.FirstEpoch)
	n.clock.Advance(SummaryInterval * 2)
	var summary SummaryResponse
	if err := held.call(context.Background(), PathSummary, SummaryRequest{View: id}, &summary); err != nil {
		t.Fatalf("summary before the kick: %v", err)
	}
	info, err := a.svc.Kick(id, []identity.NodeID{c.id()})
	if err != nil {
		t.Fatal(err)
	}
	a.wait()
	if info.Epoch != 2 {
		t.Fatalf("kicker at epoch %d", info.Epoch)
	}
	// b was online: the push moved it at once.
	if got := b.info(t, id); got.Epoch != 2 || got.Status != realmstate.StatusCurrent {
		t.Fatalf("b after the push: %+v", got)
	}
	if got := members(t, b, id); !slices.Equal(got, ids(a, b)) {
		t.Fatalf("b roster %v", got)
	}
	// The principal is read again for every request (12 §10.3): on the
	// connection opened before the kick, c is now stale and reaches only
	// catchup, which shows it the record that removed it.
	n.clock.Advance(SummaryInterval * 2)
	if err := held.call(context.Background(), PathSummary, SummaryRequest{View: id}, &summary); !IsForbidden(err) {
		t.Fatalf("summary on a held connection after the kick: %v", err)
	}
	var push PushResponse
	if err := held.call(context.Background(), PathPush, PushRequest{}, &push); !IsForbidden(err) {
		t.Fatalf("push on a held connection after the kick: %v", err)
	}
	var chain CatchupResponse
	if err := held.call(context.Background(), PathCatchup, struct{}{}, &chain); err != nil || len(chain.Records) != 1 || chain.Epoch != 2 {
		t.Fatalf("stale catchup: %d records at %d, %v", len(chain.Records), chain.Epoch, err)
	}
	// c's records were dropped, so the push skipped it; its next pull is
	// refused at the new epoch and it catches up from both remaining
	// members through its stale account, and sees who kicked it.
	c.svc.SyncNow(context.Background())
	c.wait()
	got := c.info(t, id)
	if got.Status != realmstate.StatusKicked || !slices.Equal(got.RemovedBy, []identity.NodeID{a.id()}) {
		t.Fatalf("c after catch-up: %+v", got)
	}
	if c.keys == 0 {
		t.Fatal("the kicked node did not rebuild its inbounds")
	}
	if slices.Contains(c.svc.NodeRealms().Realms, id) {
		t.Fatal("the kicked node still compiles accounts for the realm")
	}
	// Its routes through the tree change authority, so the sessions they
	// carried end with the kick (15 fault/kick-mid-session).
	if removed := c.svc.RouteRealms().Removed; !slices.Equal(removed, []realm.TreeID{realm.TreeOf(id)}) {
		t.Fatalf("the kicked node's routes do not know it was removed: %v", removed)
	}
	if removed := b.svc.RouteRealms().Removed; len(removed) != 0 {
		t.Fatalf("a remaining member's routes count it removed: %v", removed)
	}
}

func TestOfflineMemberCatchesUpAndRepublishes(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	c.offline.Store(true)
	if _, err := a.svc.Rotate(id); err != nil {
		t.Fatal(err)
	}
	// b's announce at the new epoch runs in b's background work; let it
	// find c offline too.
	a.wait()
	b.wait()
	c.offline.Store(false)
	if got := c.info(t, id); got.Epoch != 1 {
		t.Fatalf("offline member moved: %+v", got)
	}
	n.clock.Advance(SummaryInterval * 2)
	c.svc.SyncNow(context.Background()) // refused at epoch 1: behind
	c.wait()
	if got := c.info(t, id); got.Status != realmstate.StatusBehind && got.Epoch != 2 {
		t.Fatalf("c did not notice the rotation: %+v", got)
	}
	c.svc.SyncNow(context.Background()) // catch up if not done yet
	c.wait()
	if got := c.info(t, id); got.Epoch != 2 || got.Status != realmstate.StatusCurrent {
		t.Fatalf("c after catch-up: %+v", got)
	}
	n.syncAll(a, b, c)
	// Everyone sees everyone at the new epoch again.
	for _, node := range []*testNode{a, b, c} {
		list, _ := node.store.Members(id)
		for _, m := range list {
			if m.Behind {
				t.Fatalf("%s still sees %s behind", node.name, m.Node)
			}
		}
	}
}

func TestLeaveIsExecutedByAnotherMember(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	result, err := c.svc.Leave(context.Background(), id, false)
	if err != nil || !result.Requested {
		t.Fatalf("leave: %+v %v", result, err)
	}
	for _, node := range []*testNode{a, b, c} {
		node.wait()
	}
	n.clock.Advance(SummaryInterval * 2)
	c.svc.SyncNow(context.Background())
	c.wait()
	// Once a member rotated it out, the leaver deletes the realm's keys and
	// state (11 §10.2).
	if got, held := c.store.Realm(id); held {
		t.Fatalf("leaver still holds the realm: %+v", got)
	}
	if len(c.svc.Trees()) != 0 || len(c.store.KeyRing().Epochs(id)) != 0 || slices.Contains(c.svc.NodeRealms().Realms, id) {
		t.Fatal("leaver kept the realm's directory, keys or accounts")
	}
	for _, node := range []*testNode{a, b} {
		if got := members(t, node, id); !slices.Equal(got, ids(a, b)) {
			t.Fatalf("%s roster %v", node.name, got)
		}
	}
}

// TestLeaveWhoseReplyIsLostStillSucceeds: the member that executes a leave
// revokes the leaver's account, and the data plane closes the connection
// its reply travels on. The leaver must not report "no member reachable"
// (multi/separate) when the rotation that removes it arrives.
func TestLeaveWhoseReplyIsLostStillSucceeds(t *testing.T) {
	_, id, a, b, c := threeMembers(t)
	a.dropReplies.Store(true)
	b.dropReplies.Store(true)
	result, err := c.svc.Leave(context.Background(), id, false)
	if err != nil || !result.Requested {
		t.Fatalf("leave whose reply was lost: %+v %v", result, err)
	}
	if info, held := c.store.Realm(id); held && (info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind) {
		t.Fatalf("leaver is still a member: %+v", info)
	}
	a.dropReplies.Store(false)
	b.dropReplies.Store(false)
	for _, node := range []*testNode{a, b, c} {
		node.wait()
	}
}

func TestRotationDeliveryIsIdempotentAndOrdered(t *testing.T) {
	_, id, a, b, _ := threeMembers(t)
	first, err := a.store.Rotate(id, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	a.finish(first)
	a.wait()
	before := b.keys
	// Delivered again (the push and a pull can both bring it): nothing.
	applied, err := b.svc.applyRotation(context.Background(), first)
	if err == nil && applied.KeysChanged {
		t.Fatal("a duplicate rotation changed keys")
	}
	if b.keys != before {
		t.Fatal("a duplicate rotation rebuilt the inbounds")
	}
	// A record two epochs ahead before the one between: behind, not
	// applied.
	second, err := a.store.Rotate(id, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	third, err := a.store.Rotate(id, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.svc.applyRotation(context.Background(), third); err != nil {
		t.Fatalf("out-of-order record: %v", err)
	}
	if got := b.info(t, id); got.Epoch != 2 || got.Status != realmstate.StatusBehind {
		t.Fatalf("b after an out-of-order record: %+v", got)
	}
	_ = second
}

func TestRestartKeepsTheDirectory(t *testing.T) {
	n, id, a, _, _ := threeMembers(t)
	before, err := a.svc.View(realm.TreeOf(id))
	if err != nil {
		t.Fatal(err)
	}
	_ = a.svc.Close()
	a.open()
	after, err := a.svc.View(realm.TreeOf(id))
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := before.Realm(id)
	ra, _ := after.Realm(id)
	if len(ra.Members) != len(rb.Members) || ra.DisplayName != rb.DisplayName {
		t.Fatalf("directory changed across a restart: %d vs %d members", len(ra.Members), len(rb.Members))
	}
	_ = n
}

// The route generation moves when what routes compile from moves (13
// §4.1): after a rotation, members republish their cards at the new epoch
// and the routes compiled while they looked behind must be compiled again.
// Heartbeats alone never move it (12 §6.1).
func TestRouteGenerationFollowsRouteInputsOnly(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	a.svc.refreshRoutes()
	before := a.svc.RouteGeneration()
	n.clock.Advance(3 * time.Minute)
	n.syncAll(a, b, c)
	a.svc.refreshRoutes()
	if got := a.svc.RouteGeneration(); got != before {
		t.Fatalf("heartbeats moved the route generation from %d to %d", before, got)
	}
	moves := a.routeMoves()
	if _, err := b.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	a.wait()
	b.wait()
	if a.svc.RouteGeneration() == before {
		t.Fatal("the rotation did not move the route generation")
	}
	// The rotation moved it, and b's card republished at the new epoch,
	// announced right after, moved it again.
	if got := a.routeMoves() - moves; got < 2 {
		t.Fatalf("the route generation moved %d times over the rotation and b's republished card", got)
	}
	if behind(t, a, id, b) {
		t.Fatal("a still sees b behind after the rotation")
	}
}

// behind reports whether node sees other behind in realm id, or without an
// inbound to dial.
func behind(t *testing.T, node *testNode, id realm.RealmID, other *testNode) bool {
	t.Helper()
	view, err := node.svc.View(realm.TreeOf(id))
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := view.Realm(id)
	for _, m := range listed.Members {
		if m.Node == other.id() {
			return m.Behind || len(m.Inbounds) == 0
		}
	}
	return true
}

// eventually polls cond for up to five seconds of real time; background
// retries run on real timers.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The kicker pushes the rotation only once its own listener takes the new
// epoch's accounts (12 §12.2): b, applying it, announces its card at once
// with the new account, and a listener still on the old epoch would refuse
// that and leave a's route towards b down until a periodic exchange
// (fault/kick-mid-session).
func TestKickerInstallsItsAccountsBeforeItPushes(t *testing.T) {
	_, id, a, b, c := threeMembers(t)
	a.gate()
	a.svc.installWait = time.Minute
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	// The push waits for a's listener: nobody has heard of the rotation.
	eventually(t, "a's push waits for its listener", func() bool { return a.waits() > 0 })
	if got := b.info(t, id); got.Epoch != realm.FirstEpoch {
		t.Fatalf("b moved before a's listener took the new epoch: %+v", got)
	}
	if got := c.info(t, id); got.Status != realmstate.StatusCurrent {
		t.Fatalf("c learned of the kick before a's listener took the new epoch: %+v", got)
	}
	a.install()
	a.wait()
	b.wait()
	a.wait()
	if got := b.info(t, id); got.Epoch != 2 || got.Status != realmstate.StatusCurrent {
		t.Fatalf("b after the push: %+v", got)
	}
	if got := c.info(t, id); got.Status != realmstate.StatusKicked {
		t.Fatalf("c after the push: %+v", got)
	}
	if behind(t, a, id, b) {
		t.Fatal("b's card at the new epoch did not reach a with the push")
	}
	if got := a.refusals(); got != 0 {
		t.Fatalf("a's listener refused %d accounts over the kick", got)
	}
}

// The wait for the kicker's own listener is bounded: the kicked node gets
// no grace (11 §10.6-10.7), so the rotation goes out even while the
// kicker's data plane has not applied it.
func TestKickerPushesWhenItsListenerLags(t *testing.T) {
	_, id, a, b, c := threeMembers(t)
	a.gate()
	a.svc.installWait = 10 * time.Millisecond
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "b and c heard of the kick", func() bool {
		bi, _ := b.store.Realm(id)
		ci, _ := c.store.Realm(id)
		return bi.Epoch == 2 && ci.Status == realmstate.StatusKicked
	})
	a.install()
	a.wait()
	b.wait()
}

// A member whose first sync at a new epoch is refused (the other side's
// listener does not run that epoch's accounts yet) announces its card again
// after a short wait instead of at the next periodic exchange.
func TestMemberRetriesItsAnnouncementPromptly(t *testing.T) {
	_, id, a, b, c := threeMembers(t)
	b.svc.announceRetry = 10 * time.Millisecond
	// No debounced push left over from setting up may carry b's card.
	for _, node := range []*testNode{a, b, c} {
		node.dropPendingPushes()
	}
	// a rotates but neither pushes nor announces (as if its own push came
	// late); its listener still runs epoch 1.
	a.gate()
	record, err := a.store.Kick(id, []identity.NodeID{c.id()}, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	a.svc.followRotation(id, realm.FirstEpoch)
	if _, err := b.svc.applyRotation(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a refused b's account of the new epoch", func() bool { return a.refusals() > 0 })
	if !behind(t, a, id, b) {
		t.Fatal("b's card reached a through a listener that refuses it")
	}
	a.install()
	eventually(t, "b's card at the new epoch reached a", func() bool { return !behind(t, a, id, b) })
	b.wait()
	a.wait()
}

// PublishedInbounds reads a state's directories without opening a service
// (xtierprobe), whatever epoch the records were written under.
func TestPublishedInboundsReadsTheRawRecords(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	a.wait()
	got, err := PublishedInbounds(a.store.Directory(), b.id(), n.clock.Now())
	if err != nil || len(got) == 0 {
		t.Fatalf("b's inbounds in a's state: %+v, %v", got, err)
	}
	for _, inbound := range got {
		if inbound.Locator.NodeID != b.id() || inbound.Locator.InboundID != testInbound || inbound.Realm != id {
			t.Fatalf("published inbound %+v", inbound)
		}
	}
	if none, err := PublishedInbounds(a.store.Directory(), identity.NodeID("xtier-v2-ed25519-unknown"), n.clock.Now()); err != nil || len(none) != 0 {
		t.Fatalf("an unknown node has inbounds: %+v, %v", none, err)
	}
}

// A member that applies a rotation pushes its card republished at the new
// epoch at once (12 §3.3): until it arrives the others compile no route
// towards it.
func TestRepublishedCardIsPushedAtOnce(t *testing.T) {
	_, id, a, b, c := threeMembers(t)
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	a.wait()
	b.wait()
	a.wait()
	view, err := a.svc.View(realm.TreeOf(id))
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := view.Realm(id)
	for _, m := range listed.Members {
		if m.Node == b.id() && (m.Behind || len(m.Inbounds) == 0) {
			t.Fatalf("a still sees b behind after the rotation: %+v", m)
		}
	}
}

// A long partition (11 §10.5): {a, b} and {c, d} each rotate the same epoch
// and heal only after the fork window. Each side then finds the other's
// record through the old epoch's catch-up and shows the realm split; the
// chains are not merged.
func TestLongPartitionIsShownAsASplit(t *testing.T) {
	n := newNetwork(t)
	a, b, c, d := n.node("a"), n.node("b"), n.node("c"), n.node("d")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID
	for _, node := range []*testNode{b, c, d} {
		join(t, a, node, id)
	}
	n.syncAll(a, b, c, d)
	c.offline.Store(true)
	d.offline.Store(true)
	if _, err := a.svc.Kick(id, []identity.NodeID{b.id()}); err != nil {
		t.Fatal(err)
	}
	a.wait()
	c.offline.Store(false)
	d.offline.Store(false)
	a.offline.Store(true)
	b.offline.Store(true)
	if _, err := c.svc.Kick(id, []identity.NodeID{d.id()}); err != nil {
		t.Fatal(err)
	}
	c.wait()
	a.offline.Store(false)
	b.offline.Store(false)
	n.clock.Advance(realmstate.ForkWindow + time.Minute)
	for range 2 {
		n.syncAll(a, c)
	}
	for _, node := range []*testNode{a, c} {
		info := node.info(t, id)
		if info.Split == nil || len(info.Split.Chains) != 2 {
			t.Fatalf("%s after the heal: split %+v", node.name, info.Split)
		}
		if info.Epoch != 2 || info.Status != realmstate.StatusCurrent {
			t.Fatalf("%s left its chain: %+v", node.name, info)
		}
	}
	if got := members(t, a, id); !slices.Equal(got, ids(a, c, d)) {
		t.Fatalf("side A merged: roster %v", got)
	}
	if got := members(t, c, id); !slices.Equal(got, ids(a, b, c)) {
		t.Fatalf("side B merged: roster %v", got)
	}
}

// The kicker pushes the rotation to the node it removed too, so the kicked
// node shows "kicked by A" at once instead of at its next pull.
func TestKickedNodeIsToldAtOnce(t *testing.T) {
	_, id, a, _, c := threeMembers(t)
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	a.wait()
	c.wait()
	got := c.info(t, id)
	if got.Status != realmstate.StatusKicked || !slices.Equal(got.RemovedBy, []identity.NodeID{a.id()}) {
		t.Fatalf("c right after the kick: %+v", got)
	}
}
