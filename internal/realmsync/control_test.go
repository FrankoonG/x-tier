package realmsync

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// controlNet extends the harness with the control service: a control dial
// reaches the target's ServeControl with the handler installed for it.
type controlNet struct {
	*network
	mu       sync.Mutex
	handlers map[identity.NodeID]*recordingHandler
}

func withControl(n *network, nodes ...*testNode) *controlNet {
	cn := &controlNet{network: n, handlers: map[identity.NodeID]*recordingHandler{}}
	for _, node := range nodes {
		node.svc.dialer = cn
		cn.handlers[node.id()] = &recordingHandler{}
	}
	return cn
}

func (cn *controlNet) handler(node *testNode) *recordingHandler {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.handlers[node.id()]
}

func (cn *controlNet) DialService(ctx context.Context, target Target, service string) (net.Conn, error) {
	if service != xraybridge.ServiceControl {
		return cn.network.DialService(ctx, target, service)
	}
	cn.network.mu.Lock()
	server := cn.network.nodes[target.Address]
	cn.network.mu.Unlock()
	if server == nil || server.offline.Load() || server.id() != target.Node {
		return nil, errOffline
	}
	if _, ok := server.account(target.Credential); !ok {
		return nil, errOffline
	}
	handler := cn.handler(server)
	client, peer := net.Pipe()
	conn := &fakeConn{Conn: peer, service: service, server: server, credential: target.Credential}
	go func() { _ = server.svc.ServeControl(context.Background(), conn, handler.serve) }()
	return client, nil
}

// recordingHandler stands in for the control server: it records what it was
// asked and by whom, and answers with the request body.
type recordingHandler struct {
	mu      sync.Mutex
	calls   []recordedCall
	answers int
}

type recordedCall struct {
	method, path, target string
	body                 []byte
	caller               ControlCaller
}

func (h *recordingHandler) serve(w http.ResponseWriter, r *http.Request, caller ControlCaller) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.calls = append(h.calls, recordedCall{method: r.Method, path: r.URL.Path, target: r.Header.Get("X-Xtier-Target-Node"), body: body, caller: caller})
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"ok":true,"echo":` + string(body) + `}`))
}

func (h *recordingHandler) recorded() []recordedCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]recordedCall(nil), h.calls...)
}

func TestRemoteControlReachesAFullControlMember(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	cn := withControl(n, a, b, c)
	request := ControlRequest{Method: http.MethodPut, Path: "/v1/domain/rules", Body: []byte(`{"rule":"r1"}`)}
	response, err := a.svc.RemoteControl(context.Background(), b.id(), request)
	if err != nil {
		t.Fatalf("a controls b: %v", err)
	}
	if response.Status != http.StatusAccepted || response.ContentType != "application/json" || string(response.Body) != `{"ok":true,"echo":{"rule":"r1"}}` {
		t.Fatalf("answer %d %q %s", response.Status, response.ContentType, response.Body)
	}
	calls := cn.handler(b).recorded()
	if len(calls) != 1 {
		t.Fatalf("b served %d requests", len(calls))
	}
	call := calls[0]
	if call.method != http.MethodPut || call.path != "/v1/domain/rules" || string(call.body) != `{"rule":"r1"}` || call.target != "" {
		t.Fatalf("b was asked %+v", call)
	}
	// The principal is the realm account Xray authenticated; the origin
	// NodeID is only what a claims.
	p := call.caller.Principal
	if p.Class != realm.ClassRealm || p.Realm != id || p.Epoch != realm.FirstEpoch || p.Tier != realm.TierFullControl || call.caller.ClaimedNode != a.id() {
		t.Fatalf("caller %+v", call.caller)
	}
	if len(cn.handler(a).recorded())+len(cn.handler(c).recorded()) != 0 {
		t.Fatal("the request reached a node it was not addressed to")
	}
}

func TestRemoteControlRefusesTargetsWithoutFullControl(t *testing.T) {
	n, _, a, b, c := threeMembers(t)
	outsider := n.node("outsider")
	if _, err := outsider.svc.Create("Other"); err != nil {
		t.Fatal(err)
	}
	cn := withControl(n, a, b, c, outsider)
	read := ControlRequest{Method: http.MethodGet, Path: "/v1/domain/local"}
	for _, tc := range []struct {
		name   string
		from   *testNode
		target identity.NodeID
		want   error
	}{
		{"self", a, a.id(), ErrControlSelf},
		{"another realm", a, outsider.id(), ErrNotFullControl},
		{"into a realm from outside", outsider, b.id(), ErrNotFullControl},
		{"unknown node", a, identity.NodeID("node-unknown"), ErrNotFullControl},
	} {
		if _, err := tc.from.svc.RemoteControl(context.Background(), tc.target, read); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	for _, request := range []ControlRequest{
		{Method: http.MethodPost, Path: "/v1/command"},
		{Method: http.MethodGet, Path: "/v1/domain/local?x=1"},
		{Method: "TRACE", Path: "/v1/domain/local"},
		{Method: http.MethodPost, Path: "/v1/domain/rules", Body: bytes.Repeat([]byte("x"), MaxControlBodyBytes+1)},
	} {
		if _, err := a.svc.RemoteControl(context.Background(), b.id(), request); !errors.Is(err, ErrControlRequest) {
			t.Fatalf("%s %s: %v", request.Method, request.Path, err)
		}
	}
	if len(cn.handler(b).recorded())+len(cn.handler(outsider).recorded()) != 0 {
		t.Fatal("a refused request reached a target")
	}
}

func TestKickedMemberLosesRemoteControl(t *testing.T) {
	n, id, a, b, c := threeMembers(t)
	cn := withControl(n, a, b, c)
	read := ControlRequest{Method: http.MethodGet, Path: "/v1/domain/local"}
	// c misses the push that would tell it at once.
	c.offline.Store(true)
	if _, err := a.svc.Kick(id, []identity.NodeID{c.id()}); err != nil {
		t.Fatal(err)
	}
	a.wait()
	c.offline.Store(false)
	// Before c learns of the kick it still dials with the old epoch's
	// account, which b keeps for catch-up: Xray accepts it, control refuses.
	response, err := c.svc.RemoteControl(context.Background(), b.id(), read)
	if err != nil || response.Status != http.StatusForbidden {
		t.Fatalf("old-epoch control: %d %s %v", response.Status, response.Body, err)
	}
	c.svc.SyncNow(context.Background())
	c.wait()
	if _, err := c.svc.RemoteControl(context.Background(), b.id(), read); !errors.Is(err, ErrNotFullControl) {
		t.Fatalf("kicked node: %v", err)
	}
	// The remaining members keep control of each other at the new epoch.
	if response, err := a.svc.RemoteControl(context.Background(), b.id(), read); err != nil || response.Status != http.StatusAccepted {
		t.Fatalf("a controls b after the kick: %+v %v", response, err)
	}
	if calls := cn.handler(b).recorded(); len(calls) != 1 || calls[0].caller.Principal.Epoch != 2 {
		t.Fatalf("b served %+v", calls)
	}
}

// rawControl serves one control connection over a pipe whose principal the
// test decides per request.
type rawControl struct {
	conn   net.Conn
	reader *bufio.Reader
	done   chan struct{}
}

func serveRaw(t *testing.T, server *testNode, principal func() (realm.Principal, bool), handler ControlHandler) *rawControl {
	t.Helper()
	client, peer := net.Pipe()
	conn := &fakeConn{Conn: peer, service: xraybridge.ServiceControl, server: server, override: principal}
	raw := &rawControl{conn: client, reader: bufio.NewReader(client), done: make(chan struct{})}
	go func() {
		defer close(raw.done)
		_ = server.svc.ServeControl(context.Background(), conn, handler)
	}()
	t.Cleanup(func() { _ = client.Close(); <-raw.done })
	return raw
}

// send writes one request on the kept-alive connection and reads the status.
// A closed connection reads as status 0.
func (r *rawControl) send(t *testing.T, method, target string, body []byte) int {
	t.Helper()
	request, err := http.NewRequest(method, "http://"+ControlHost+target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.URL.Opaque = target
	go func() { _ = request.Write(r.conn) }()
	response, err := http.ReadResponse(r.reader, request)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return response.StatusCode
}

func TestServeControlChecksThePrincipalOfEveryRequest(t *testing.T) {
	_, id, _, b, _ := threeMembers(t)
	current := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	var mu sync.Mutex
	principal := current
	resolve := func() (realm.Principal, bool) { mu.Lock(); defer mu.Unlock(); return principal, true }
	handler := &recordingHandler{}
	raw := serveRaw(t, b, resolve, handler.serve)
	if status := raw.send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusAccepted {
		t.Fatalf("first request: %d", status)
	}
	// The same connection after the account was demoted (a kick applied
	// between two requests): refused and closed.
	mu.Lock()
	principal = realm.Principal{Class: realm.ClassStale, Tree: current.Tree, Realm: id, Epoch: realm.FirstEpoch}
	mu.Unlock()
	if status := raw.send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusForbidden {
		t.Fatalf("request after demotion: %d", status)
	}
	if len(handler.recorded()) != 1 {
		t.Fatalf("handler ran %d times", len(handler.recorded()))
	}
}

func TestServeControlRefusesEveryOtherPrincipal(t *testing.T) {
	_, id, a, b, _ := threeMembers(t)
	tree := realm.TreeOf(id)
	other, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]realm.Principal{
		"stale":           {Class: realm.ClassStale, Tree: tree, Realm: id, Epoch: realm.FirstEpoch},
		"grant":           {Class: realm.ClassGrant, Tree: tree, Realm: id, Epoch: realm.FirstEpoch, Grantee: other, GranteeEpoch: 1, Tier: realm.TierDirectForward},
		"user":            {Class: realm.ClassUser},
		"future epoch":    {Class: realm.ClassRealm, Tree: tree, Realm: id, Epoch: 2, Tier: realm.TierFullControl},
		"another realm":   {Class: realm.ClassRealm, Tree: realm.TreeOf(other), Realm: other, Epoch: 1, Tier: realm.TierFullControl},
		"invalid":         {Class: realm.ClassRealm, Tree: tree, Realm: id, Epoch: realm.FirstEpoch},
		"unknown account": {},
	}
	for name, p := range cases {
		handler := &recordingHandler{}
		resolve := func() (realm.Principal, bool) { return p, name != "unknown account" }
		if status := serveRaw(t, b, resolve, handler.serve).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusForbidden || len(handler.recorded()) != 0 {
			t.Fatalf("%s: %d, handler ran %d times", name, status, len(handler.recorded()))
		}
	}
	// An old epoch's account the plane has not demoted yet is refused once
	// the target holds the next epoch: there is no grace period.
	if _, err := a.svc.Rotate(id); err != nil {
		t.Fatal(err)
	}
	a.wait()
	old := realm.Principal{Class: realm.ClassRealm, Tree: tree, Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	handler := &recordingHandler{}
	if status := serveRaw(t, b, func() (realm.Principal, bool) { return old, true }, handler.serve).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusForbidden {
		t.Fatalf("old epoch before demotion: %d", status)
	}
	// A target that is itself behind cannot tell a kicked caller from a
	// member, so it refuses control until it has caught up.
	current := b.info(t, id)
	if err := b.store.ObserveEpoch(id, current.Epoch+1); err != nil {
		t.Fatal(err)
	}
	now := realm.Principal{Class: realm.ClassRealm, Tree: tree, Realm: id, Epoch: current.Epoch, Tier: realm.TierFullControl}
	if status := serveRaw(t, b, func() (realm.Principal, bool) { return now, true }, handler.serve).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusForbidden {
		t.Fatalf("behind target: %d", status)
	}
	if len(handler.recorded()) != 0 {
		t.Fatal("a refused principal reached the control server")
	}
}

func TestServeControlRefusesTheRealmATargetIsLeaving(t *testing.T) {
	_, id, _, b, _ := threeMembers(t)
	info := b.info(t, id)
	member := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: info.Epoch, Tier: realm.TierFullControl}
	handler := &recordingHandler{}
	if status := serveRaw(t, b, func() (realm.Principal, bool) { return member, true }, handler.serve).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusAccepted {
		t.Fatalf("before leaving: %d", status)
	}
	// The leave is sent but no member has rotated yet: the realm's account
	// still authenticates, and the leaving node no longer obeys it.
	result, err := b.store.Leave(id, false)
	if err != nil || result.Request == nil || !b.info(t, id).Leaving {
		t.Fatalf("leave: %+v %v", result, err)
	}
	if status := serveRaw(t, b, func() (realm.Principal, bool) { return member, true }, handler.serve).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusForbidden {
		t.Fatalf("while leaving: %d", status)
	}
	if len(handler.recorded()) != 1 {
		t.Fatalf("handler ran %d times", len(handler.recorded()))
	}
}

func TestServeControlBoundsRequests(t *testing.T) {
	_, id, _, b, _ := threeMembers(t)
	current := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	resolve := func() (realm.Principal, bool) { return current, true }
	handler := &recordingHandler{}
	for _, tc := range []struct {
		method, target string
		body           []byte
		status         int
	}{
		{http.MethodPost, "/v1/domain/rules", bytes.Repeat([]byte("x"), MaxControlBodyBytes+1), http.StatusRequestEntityTooLarge},
		{http.MethodGet, "/v1/domain/local?debug=1", nil, http.StatusBadRequest},
		{http.MethodPost, "/v1/command", []byte(`{}`), http.StatusBadRequest},
		{http.MethodGet, "/v1/status", nil, http.StatusBadRequest},
		{"CONNECT", "/v1/domain/local", nil, http.StatusBadRequest},
	} {
		if status := serveRaw(t, b, resolve, handler.serve).send(t, tc.method, tc.target, tc.body); status != tc.status {
			t.Fatalf("%s %s: %d, want %d", tc.method, tc.target, status, tc.status)
		}
	}
	if len(handler.recorded()) != 0 {
		t.Fatal("a malformed request reached the control server")
	}
	// A large answer is cut off as a whole, never truncated.
	huge := func(w http.ResponseWriter, _ *http.Request, _ ControlCaller) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), MaxControlResponseBytes+1))
	}
	if status := serveRaw(t, b, resolve, huge).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusInternalServerError {
		t.Fatalf("oversized answer: %d", status)
	}
	panics := func(http.ResponseWriter, *http.Request, ControlCaller) { panic("boom") }
	if status := serveRaw(t, b, resolve, panics).send(t, http.MethodGet, "/v1/domain/local", nil); status != http.StatusInternalServerError {
		t.Fatalf("panicking handler: %d", status)
	}
	// Control connections have their own per-principal count.
	key := streamKey{handle: controlStreamPrefix + "h"}
	for range MaxControlStreams {
		if !b.svc.enterControlStream(key) {
			t.Fatal("control stream refused below the limit")
		}
	}
	if b.svc.enterControlStream(key) {
		t.Fatal("control stream accepted above the limit")
	}
	if !b.svc.enterStream(streamKey{handle: "h"}) {
		t.Fatal("control streams count against sync streams")
	}
	if !strings.HasPrefix(ControlHost, "control.") {
		t.Fatalf("control host %q", ControlHost)
	}
}
