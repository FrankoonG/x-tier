package realmsync

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// rawSession serves server.ServeConn with a fixed principal function and
// returns the client end.
func rawSession(t *testing.T, server *testNode, service string, principal func() (realm.Principal, bool)) *session {
	t.Helper()
	client, peerEnd := net.Pipe()
	server.net.mu.Lock()
	server.net.next++
	handle := "raw-" + strconv.Itoa(server.net.next)
	server.net.mu.Unlock()
	conn := &fakeConn{Conn: peerEnd, service: service, server: server, override: principal, handle: handle}
	done := make(chan error, 1)
	go func() { done <- server.svc.ServeConn(context.Background(), conn) }()
	t.Cleanup(func() { _ = client.Close(); <-done })
	return &session{conn: client, reader: bufio.NewReader(client), writer: bufio.NewWriter(client)}
}

func fixed(p realm.Principal) func() (realm.Principal, bool) {
	return func() (realm.Principal, bool) { return p, true }
}

func realmPrincipal(id realm.RealmID, epoch realm.Epoch) realm.Principal {
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: epoch, Tier: realm.TierFullControl}
}

func TestServiceRulesByPrincipalClass(t *testing.T) {
	n, id, a, b, _ := threeMembers(t)
	ctx := context.Background()
	current := realmPrincipal(id, 1)
	stale := realm.Principal{Class: realm.ClassStale, Tree: realm.TreeOf(id), Realm: id, Epoch: 1}
	other, _ := realm.NewRealmID()
	grant := realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(id), Realm: id, Epoch: 1, Grantee: other, GranteeEpoch: 1, Tier: realm.TierDirectForward}
	user := realm.Principal{Class: realm.ClassUser}
	rotation, err := b.store.Rotate(id, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	leave, err := realmstate.SignLeaveRequest(b.ident, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		principal realm.Principal
		path      string
		body      any
		status    int
	}{
		{"stale summary", stale, PathSummary, SummaryRequest{View: id}, http.StatusForbidden},
		{"stale fetch", stale, PathFetch, FetchRequest{}, http.StatusForbidden},
		{"stale push", stale, PathPush, PushRequest{}, http.StatusForbidden},
		{"stale leave", stale, PathLeave, LeaveDelivery{Request: leave}, http.StatusForbidden},
		{"user catchup", user, PathCatchup, struct{}{}, http.StatusForbidden},
		{"user summary", user, PathSummary, SummaryRequest{View: id}, http.StatusForbidden},
		{"grant rotation", grant, PathPush, PushRequest{Rotations: []realmstate.RotationRecord{rotation}}, http.StatusForbidden},
		{"grant leave", grant, PathLeave, LeaveDelivery{Request: leave}, http.StatusForbidden},
		{"grant of an unrecognised realm", grant, PathSummary, SummaryRequest{View: id}, http.StatusForbidden},
		{"wrong view", current, PathSummary, SummaryRequest{View: other}, http.StatusNotFound},
		{"unknown call", current, "/v1/sync/other", struct{}{}, http.StatusNotFound},
	}
	for _, tc := range cases {
		n.clock.Advance(SummaryInterval * 2)
		sess := rawSession(t, a, "sync", fixed(tc.principal))
		var out map[string]any
		err := sess.call(ctx, tc.path, tc.body, &out)
		var remote *ErrRemote
		if !errors.As(err, &remote) || remote.Status != tc.status {
			t.Errorf("%s: %v, want status %d", tc.name, err, tc.status)
		}
	}
	if got := a.info(t, id); got.Epoch != 1 {
		t.Fatalf("a refused call changed the realm: %+v", got)
	}
	// Stale catchup gets the chain of its own realm from its epoch.
	var chain CatchupResponse
	if err := rawSession(t, a, "sync", fixed(stale)).call(ctx, PathCatchup, struct{}{}, &chain); err != nil || chain.Realm != id {
		t.Fatalf("stale catchup: %+v, %v", chain, err)
	}
	// A principal that stops resolving ends the connection.
	gone := rawSession(t, a, "sync", func() (realm.Principal, bool) { return realm.Principal{}, false })
	var summary SummaryResponse
	if err := gone.call(ctx, PathSummary, SummaryRequest{View: id}, &summary); !IsForbidden(err) {
		t.Fatalf("unresolved principal: %v", err)
	}
}

// Between a rotation and the data plane applying it, the replaced epoch's
// account still resolves as a realm account; the service itself holds it to
// catchup (11 §10.7), so a kicked node cannot use that window.
func TestAReplacedEpochReachesOnlyCatchupBeforeThePlaneDemotesIt(t *testing.T) {
	n, id, a, _, _ := threeMembers(t)
	ctx := context.Background()
	if _, err := a.store.Rotate(id, realmstate.View{}); err != nil {
		t.Fatal(err)
	}
	if got := a.info(t, id); got.Epoch != 2 {
		t.Fatalf("rotation did not move the epoch: %+v", got)
	}
	old := realmPrincipal(id, 1)
	leave, err := realmstate.SignLeaveRequest(a.ident, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path string
		body any
	}{
		{"summary", PathSummary, SummaryRequest{View: id}},
		{"fetch", PathFetch, FetchRequest{}},
		{"push", PathPush, PushRequest{}},
		{"leave", PathLeave, LeaveDelivery{Request: leave}},
	}
	for _, tc := range cases {
		n.clock.Advance(SummaryInterval * 2)
		var out map[string]any
		if err := rawSession(t, a, "sync", fixed(old)).call(ctx, tc.path, tc.body, &out); !IsForbidden(err) {
			t.Errorf("old epoch %s: %v, want forbidden", tc.name, err)
		}
	}
	var chain CatchupResponse
	if err := rawSession(t, a, "sync", fixed(old)).call(ctx, PathCatchup, struct{}{}, &chain); err != nil || chain.Realm != id || chain.Epoch != 2 {
		t.Fatalf("old epoch catchup: %+v, %v", chain, err)
	}
	n.clock.Advance(SummaryInterval * 2)
	var summary SummaryResponse
	if err := rawSession(t, a, "sync", fixed(realmPrincipal(id, 2))).call(ctx, PathSummary, SummaryRequest{View: id}, &summary); err != nil {
		t.Fatalf("current epoch summary: %v", err)
	}
}

func TestOnlyTheSyncServiceIsServed(t *testing.T) {
	_, id, a, _, _ := threeMembers(t)
	for _, service := range []string{"control", "transit", "carrier", "other"} {
		_, peerEnd := net.Pipe()
		err := a.svc.ServeConn(context.Background(), &fakeConn{Conn: peerEnd, service: service, server: a, override: fixed(realmPrincipal(id, 1))})
		if !errors.Is(err, ErrServiceUnavailable) {
			t.Fatalf("%s: %v", service, err)
		}
	}
}

func TestSummaryIsRateLimitedPerPrincipalAndSource(t *testing.T) {
	_, id, a, _, _ := threeMembers(t)
	sess := rawSession(t, a, "sync", fixed(realmPrincipal(id, 1)))
	ctx := context.Background()
	a.net.clock.Advance(SummaryInterval * 2)
	var summary SummaryResponse
	summarize := func() error { return sess.call(ctx, PathSummary, SummaryRequest{View: id}, &summary) }
	for i := range SummaryBurst {
		if err := summarize(); err != nil {
			t.Fatalf("summary %d of the burst: %v", i+1, err)
		}
	}
	err := summarize()
	var remote *ErrRemote
	if !errors.As(err, &remote) || remote.Status != http.StatusTooManyRequests || remote.Code != CodeRateLimited {
		t.Fatalf("summary past the burst: %v", err)
	}
	if wait, limited := IsRateLimited(err); !limited || wait != SummaryInterval {
		t.Fatalf("refusal names wait %v (limited %v), want %v", wait, limited, SummaryInterval)
	}
	// A refusal does not use up the bucket: the wait it named is enough.
	a.net.clock.Advance(4 * time.Second)
	if wait, _ := IsRateLimited(summarize()); wait != SummaryInterval-4*time.Second {
		t.Fatalf("second refusal names wait %v", wait)
	}
	// Sustained calls get one summary per interval, not a new burst.
	a.net.clock.Advance(SummaryInterval - 4*time.Second)
	if err := summarize(); err != nil {
		t.Fatalf("summary after the interval: %v", err)
	}
	if _, limited := IsRateLimited(summarize()); !limited {
		t.Fatal("a looping caller got a second summary within the interval")
	}
	// The count is per principal, not per connection: a new connection
	// with the same account from the same source shares the bucket.
	again := rawSession(t, a, "sync", fixed(realmPrincipal(id, 1)))
	if _, limited := IsRateLimited(again.call(ctx, PathSummary, SummaryRequest{View: id}, &summary)); !limited {
		t.Fatal("a new connection reset the summary rate")
	}
}

func TestOversizedRequestsAreRefused(t *testing.T) {
	_, id, a, _, _ := threeMembers(t)
	sess := rawSession(t, a, "sync", fixed(realmPrincipal(id, 1)))
	_ = sess.conn.SetDeadline(time.Now().Add(10 * time.Second))
	header := "POST " + PathSummary + " HTTP/1.1\r\nHost: sync.xtier.invalid\r\nX-Pad: " + strings.Repeat("a", 64<<10) + "\r\n\r\n"
	go func() { _, _ = sess.conn.Write([]byte(header)) }()
	if response, err := http.ReadResponse(sess.reader, nil); err == nil && response.StatusCode == http.StatusOK {
		t.Fatal("an oversized header was served")
	}
	sess = rawSession(t, a, "sync", fixed(realmPrincipal(id, 1)))
	_ = sess.conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := "POST " + PathPush + " HTTP/1.1\r\nHost: sync.xtier.invalid\r\nContent-Length: " + strconv.Itoa(MaxBodyBytes+1) + "\r\n\r\n"
	go func() { _, _ = sess.conn.Write([]byte(request)) }()
	response, err := http.ReadResponse(sess.reader, nil)
	if err == nil && response.StatusCode == http.StatusOK {
		t.Fatal("an oversized body was accepted")
	}
}

func TestConcurrentKicksConverge(t *testing.T) {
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
	// a and b both kick d before either hears of the other: two records
	// leave epoch 1 with different keys (11 §10.5).
	ra, err := a.store.Kick(id, []identity.NodeID{d.id()}, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	rb, err := b.store.Kick(id, []identity.NodeID{d.id()}, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	a.finish(ra)
	b.finish(rb)
	a.wait()
	b.wait()
	for range 3 {
		n.syncAll(a, b, c)
	}
	fingerprints := map[string]bool{}
	for _, node := range []*testNode{a, b, c} {
		info := node.info(t, id)
		if info.Epoch != 2 || info.Status != realmstate.StatusCurrent {
			t.Fatalf("%s: %+v", node.name, info)
		}
		fingerprints[info.Fingerprint] = true
		if got := members(t, node, id); !slices.Equal(got, ids(a, b, c)) {
			t.Fatalf("%s roster %v", node.name, got)
		}
	}
	if len(fingerprints) != 1 {
		t.Fatalf("members settled on %d different keys", len(fingerprints))
	}
	// A member that adopted the losing record first republished its records
	// under the key that won: nobody sees it behind (15 tier/matrix).
	for range 2 {
		n.clock.Advance(16 * time.Second)
		for _, node := range []*testNode{a, b, c} {
			node.svc.tick(context.Background(), map[realm.TreeID]time.Time{})
			node.wait()
		}
		n.syncAll(a, b, c)
	}
	for _, node := range []*testNode{a, b, c} {
		list, err := node.store.Members(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range list {
			if m.Behind {
				t.Errorf("%s sees %s behind after the concurrent kicks settled", node.name, m.Node)
			}
		}
	}
}

func TestTokenNamesOnlyDescribableInbounds(t *testing.T) {
	n := newNetwork(t)
	a := n.node("a")
	created, _ := a.svc.Create("R")
	local := a.local()
	local.Inbounds[0].Transport.Type = "ws"
	a.svc.SetLocal(local)
	if _, err := a.svc.Token(created.ID); !errors.Is(err, ErrNoSeedInbound) {
		t.Fatalf("token from a ws inbound: %v", err)
	}
	a.svc.SetLocal(a.local())
	text, err := a.svc.Token(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	token := mustParse(t, text.Bytes())
	if len(token.Seeds) != 1 || token.Seeds[0].NodeID != a.id() || token.Seeds[0].Inbound.Protocol != realmkey.ProtocolVLESS {
		t.Fatalf("seeds %d", len(token.Seeds))
	}
}

// a kicks b while b kicks a (11 §10.5, 15 realm/kick-concurrent). c takes
// whichever record arrives first; the other arrives with the old epoch's
// account, which c already holds as stale. It must still be judged with
// the first: both initiators are disputed, c writes the resolve and stays
// alone, and a and b each learn that they are out.
func TestMutualKicksRemoveBothInitiators(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	ra, err := a.store.Kick(id, []identity.NodeID{b.id()}, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	rb, err := b.store.Kick(id, []identity.NodeID{a.id()}, realmstate.View{})
	if err != nil {
		t.Fatal(err)
	}
	a.finish(ra)
	a.wait()
	if got := c.info(t, id); got.Epoch != 2 || !slices.Equal(members(t, c, id), ids(a, c)) {
		t.Fatalf("c after a's record: %+v", got)
	}
	b.finish(rb)
	b.wait()
	c.wait()
	for range 3 {
		n.syncAll(a, b, c)
	}
	if got := c.info(t, id); got.Epoch != 2 || got.Status != realmstate.StatusCurrent || !slices.Equal(members(t, c, id), ids(c)) {
		t.Fatalf("c after both records: %+v, roster %v", got, members(t, c, id))
	}
	for _, node := range []*testNode{a, b} {
		if got := node.info(t, id); got.Status != realmstate.StatusKicked {
			t.Fatalf("%s after the mutual kick: %+v", node.name, got)
		}
	}
	// A rotation of another epoch, or a directory batch, is still refused
	// from the old epoch's account.
	old := realmPrincipal(id, 1)
	old.Class, old.Tier = realm.ClassStale, ""
	var push PushResponse
	if err := rawSession(t, c, "sync", fixed(old)).call(context.Background(), PathPush, PushRequest{Bundle: &realmdir.Bundle{}}, &push); !IsForbidden(err) {
		t.Fatalf("a directory batch from the old epoch: %v", err)
	}
}
