package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

func testNodeID(t *testing.T, fill byte) identity.NodeID {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return node.NodeID()
}

func testRealmCaller(t *testing.T, class realm.PrincipalClass, claimed identity.NodeID) realmsync.ControlCaller {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	p := realm.Principal{Class: class, Tree: realm.TreeOf(id), Realm: id, Epoch: realm.FirstEpoch}
	if class == realm.ClassRealm {
		p.Tier = realm.TierFullControl
	}
	return realmsync.ControlCaller{Principal: p, Handle: "r:test:m:1", Source: netip.MustParseAddr("10.0.0.7"), ClaimedNode: claimed}
}

// channel stands in for the realm channel between two control servers: a
// forwarded request reaches the target's ServeRemoteControl as the
// principal Xray would have authenticated.
type channel struct {
	mu      sync.Mutex
	targets map[identity.NodeID]*Server
	caller  realmsync.ControlCaller
	err     error
	calls   int
	answer  *realmsync.ControlResponse
}

func (c *channel) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}

func (c *channel) RemoteControl(ctx context.Context, target identity.NodeID, request realmsync.ControlRequest) (realmsync.ControlResponse, error) {
	c.mu.Lock()
	c.calls++
	server, err, answer := c.targets[target], c.err, c.answer
	c.mu.Unlock()
	if err != nil {
		return realmsync.ControlResponse{}, err
	}
	if answer != nil {
		return *answer, nil
	}
	if server == nil {
		return realmsync.ControlResponse{}, realmsync.ErrNotFullControl
	}
	inner, err := http.NewRequestWithContext(ctx, request.Method, "http://"+realmsync.ControlHost+request.Path, bytes.NewReader(request.Body))
	if err != nil {
		return realmsync.ControlResponse{}, err
	}
	inner.Header.Set("Content-Type", request.ContentType)
	recorder := httptest.NewRecorder()
	server.ServeRemoteControl(recorder, inner, c.caller)
	return realmsync.ControlResponse{Status: recorder.Code, ContentType: recorder.Header().Get("Content-Type"), Body: recorder.Body.Bytes()}, nil
}

func (c *channel) called() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func remoteRequest(t *testing.T, server *Server, method, path string, target identity.NodeID, payload any) (int, []byte) {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			t.Fatal(err)
		}
	}
	token, err := controlapi.ReadToken(controlapi.TokenPath(server.configPath))
	if err != nil {
		t.Fatal(err)
	}
	status, response, err := controlapi.AuthenticatedTargetRequestTokenContext(context.Background(), server.Addr(), token, method, path, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, response
}

// remotePair serves node A, which forwards over the channel, and node B,
// whose configuration has its own inbound.
func remotePair(t *testing.T) (a, b *Server, aPath, bPath string, bID identity.NodeID, link *channel) {
	t.Helper()
	bCfg := trafficTestConfig(t)
	bCfg.Inbounds[0].ID, bCfg.Inbounds[0].Name, bCfg.Inbounds[0].Listen = "b-entry", "B entry", "127.0.0.1:22446"
	b, bPath = startTrafficTestServer(t, bCfg)
	bID = testNodeID(t, 82)
	link = &channel{targets: map[identity.NodeID]*Server{bID: b}, caller: testRealmCaller(t, realm.ClassRealm, testNodeID(t, 81))}
	a, aPath = startTrafficTestServer(t, trafficTestConfig(t), link)
	return a, b, aPath, bPath, bID, link
}

func TestRemoteFullControlChangesTheTargetNode(t *testing.T) {
	a, b, aPath, bPath, bID, link := remotePair(t)
	aBefore, bBefore := a.domainExecutions.Load(), b.domainExecutions.Load()

	status, body := remoteRequest(t, a, http.MethodGet, controlapi.DomainInboundsPath, bID, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"id":"b-entry"`)) || bytes.Contains(body, []byte(`"id":"user-entry"`)) {
		t.Fatalf("remote inbounds=%d %s", status, body)
	}
	disable := controlapi.InboundStateRequest{DomainMutationRequest: domainMutationRequest(0, "93000000000000000000000000000001"), ID: "b-entry", Enabled: false, Reason: "remote"}
	status, body = remoteRequest(t, a, http.MethodPatch, controlapi.DomainInboundStatePath, bID, disable)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"outcome":"applied"`)) {
		t.Fatalf("remote disable=%d %s", status, body)
	}
	if cfg := loadTestConfig(t, bPath); cfg.Revision != 1 || cfg.Inbounds[0].Enabled {
		t.Fatalf("B after the remote change: revision %d enabled %v", cfg.Revision, cfg.Inbounds[0].Enabled)
	}
	if cfg := loadTestConfig(t, aPath); cfg.Revision != 0 || !cfg.Inbounds[0].Enabled {
		t.Fatal("the remote change touched the calling node")
	}
	if a.domainExecutions.Load() != aBefore || b.domainExecutions.Load() == bBefore || link.called() != 2 {
		t.Fatalf("executions a %d→%d b %d→%d, %d forwards", aBefore, a.domainExecutions.Load(), bBefore, b.domainExecutions.Load(), link.called())
	}
	audit := b.RemoteAudit()
	if len(audit) != 2 || audit[1].Path != controlapi.DomainInboundStatePath || audit[1].Status != http.StatusOK ||
		audit[1].Realm != link.caller.Principal.Realm || audit[1].ClaimedNode != link.caller.ClaimedNode {
		t.Fatalf("B's audit %+v", audit)
	}
	if len(a.RemoteAudit()) != 0 {
		t.Fatal("the calling node recorded a remote request it did not serve")
	}
}

func TestRemoteFullControlRefusesLocalOnlyRoutesOnTheTarget(t *testing.T) {
	a, b, _, bPath, bID, link := remotePair(t)
	original, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for _, route := range controlapi.DomainRoutes() {
		if route.RemoteCallable() {
			continue
		}
		refused++
		before := b.domainExecutions.Load()
		request := httptest.NewRequest(route.Method, route.Path, strings.NewReader(`{"api_version":1,"revision":0,"request_id":"94000000000000000000000000000001"}`))
		recorder := httptest.NewRecorder()
		b.ServeRemoteControl(recorder, request, link.caller)
		expectDomainError(t, "target "+route.Method+" "+route.Path, recorder.Code, recorder.Body.Bytes(), http.StatusForbidden, "domain.remote_forbidden")
		if b.domainExecutions.Load() != before {
			t.Fatalf("%s %s ran for a remote caller", route.Method, route.Path)
		}
		// The calling node refuses it too, before anything is sent.
		calls := link.called()
		status, body := remoteRequest(t, a, route.Method, route.Path, bID, map[string]any{"api_version": 1})
		expectDomainError(t, "caller "+route.Method+" "+route.Path, status, body, http.StatusForbidden, "domain.remote_forbidden")
		if link.called() != calls {
			t.Fatalf("%s %s was forwarded", route.Method, route.Path)
		}
	}
	// 11 §14.2: every realm route, identity, restore, and nothing else is
	// local-only in M2; the table is the source, this pins its size.
	if refused < 14 {
		t.Fatalf("only %d local-only routes", refused)
	}
	for _, path := range []string{controlapi.CommandPath, controlapi.StatusPath, controlapi.HealthPath, "/v1/web/account", "/v1/web/certificates"} {
		recorder := httptest.NewRecorder()
		b.ServeRemoteControl(recorder, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)), link.caller)
		expectDomainError(t, "target "+path, recorder.Code, recorder.Body.Bytes(), http.StatusNotFound, "domain.not_found")
	}
	if after, _ := os.ReadFile(bPath); !bytes.Equal(after, original) {
		t.Fatal("a refused remote request changed the target")
	}
}

func TestRemoteRequestsAreNeitherRelayedNorTakenFromOtherAccounts(t *testing.T) {
	_, b, _, bPath, _, link := remotePair(t)
	relay := httptest.NewRequest(http.MethodGet, controlapi.DomainLocalPath, nil)
	relay.Header.Set(controlapi.TargetNodeHeader, string(testNodeID(t, 83)))
	recorder := httptest.NewRecorder()
	b.ServeRemoteControl(recorder, relay, link.caller)
	expectDomainError(t, "relay", recorder.Code, recorder.Body.Bytes(), http.StatusForbidden, "domain.remote_relay_forbidden")

	for _, class := range []realm.PrincipalClass{realm.ClassGrant, realm.ClassStale, realm.ClassUser} {
		caller := testRealmCaller(t, class, "")
		recorder := httptest.NewRecorder()
		b.ServeRemoteControl(recorder, httptest.NewRequest(http.MethodGet, controlapi.DomainLocalPath, nil), caller)
		expectDomainError(t, string(class), recorder.Code, recorder.Body.Bytes(), http.StatusForbidden, "domain.remote_forbidden")
	}
	query := httptest.NewRequest(http.MethodGet, controlapi.DomainLocalPath+"?x=1", nil)
	recorder = httptest.NewRecorder()
	b.ServeRemoteControl(recorder, query, link.caller)
	expectDomainError(t, "query", recorder.Code, recorder.Body.Bytes(), http.StatusBadRequest, "domain.request_target_invalid")
	if cfg := loadTestConfig(t, bPath); cfg.Revision != 0 {
		t.Fatal("a refused remote request changed the target")
	}
}

// A remote caller's request IDs do not meet local ones: the same ID and body
// sent remotely runs again instead of replaying the local answer.
func TestRemoteRequestIDsAreScopedToTheCaller(t *testing.T) {
	a, b, _, bPath, bID, link := remotePair(t)
	rule := controlapi.RoutingRuleInput{ID: "r1", Name: "R1", Enabled: true, Type: "all", Action: "direct"}
	put := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(0, "95000000000000000000000000000001"), Create: true, Rule: rule}
	if status, body := requestDomain(t, b, http.MethodPut, controlapi.DomainRulesPath, put); status != http.StatusOK {
		t.Fatalf("local create=%d %s", status, body)
	}
	status, body := remoteRequest(t, a, http.MethodPut, controlapi.DomainRulesPath, bID, put)
	expectDomainError(t, "remote replay of a local request ID", status, body, http.StatusConflict, "config.revision_conflict")
	// The remote caller's own retry is answered from its own scope.
	put.Revision, put.RequestID = 1, "95000000000000000000000000000002"
	put.Rule.ID = "r2"
	first, firstBody := remoteRequest(t, a, http.MethodPut, controlapi.DomainRulesPath, bID, put)
	again, againBody := remoteRequest(t, a, http.MethodPut, controlapi.DomainRulesPath, bID, put)
	if first != http.StatusOK || again != first || !bytes.Equal(firstBody, againBody) {
		t.Fatalf("remote retry=%d %s then %d %s", first, firstBody, again, againBody)
	}
	// Another realm's account does not see it.
	link.mu.Lock()
	link.caller = testRealmCaller(t, realm.ClassRealm, "")
	link.mu.Unlock()
	status, body = remoteRequest(t, a, http.MethodPut, controlapi.DomainRulesPath, bID, put)
	expectDomainError(t, "other realm", status, body, http.StatusConflict, "config.revision_conflict")
	if cfg := loadTestConfig(t, bPath); len(cfg.Rules) != 2 || cfg.Revision != 2 {
		t.Fatalf("B has %d rules at revision %d", len(cfg.Rules), cfg.Revision)
	}
}

func TestRemoteForwardFailuresNameTheirOutcome(t *testing.T) {
	a, _, aPath, _, bID, link := remotePair(t)
	disable := controlapi.InboundStateRequest{DomainMutationRequest: domainMutationRequest(0, "96000000000000000000000000000001"), ID: "b-entry", Enabled: false}
	for _, tc := range []struct {
		err             error
		status          int
		code, readCode  string
		mutationOutcome controlapi.MutationOutcome
	}{
		{realmsync.ErrNotFullControl, http.StatusForbidden, "domain.remote_target_forbidden", "", controlapi.MutationOutcomeNotApplied},
		{realmsync.ErrControlSelf, http.StatusBadRequest, "domain.remote_target_self", "", controlapi.MutationOutcomeNotApplied},
		{realmsync.ErrUnreachable, http.StatusBadGateway, "domain.remote_unreachable", "", controlapi.MutationOutcomeNotApplied},
		{realmsync.ErrClosed, http.StatusServiceUnavailable, "domain.remote_unavailable", "", controlapi.MutationOutcomeNotApplied},
		{realmsync.ErrControlOutcomeUnknown, http.StatusBadGateway, "domain.remote_outcome_unknown", "", controlapi.MutationOutcomeIndeterminate},
		{context.DeadlineExceeded, http.StatusBadGateway, "domain.remote_outcome_unknown", "", controlapi.MutationOutcomeIndeterminate},
	} {
		link.mu.Lock()
		link.err = tc.err
		link.mu.Unlock()
		status, body := remoteRequest(t, a, http.MethodGet, controlapi.DomainLocalPath, bID, nil)
		expectDomainError(t, "read "+tc.code, status, body, tc.status, tc.code)
		status, body = remoteRequest(t, a, http.MethodPatch, controlapi.DomainInboundStatePath, bID, disable)
		expectDomainError(t, "mutation "+tc.code, status, body, tc.status, tc.code)
		var failure controlapi.DomainError
		if err := json.Unmarshal(body, &failure); err != nil || failure.Outcome != tc.mutationOutcome || failure.Applied == nil || *failure.Applied {
			t.Fatalf("%s: outcome %+v", tc.code, failure)
		}
	}
	link.mu.Lock()
	link.err, link.answer = nil, &realmsync.ControlResponse{Status: http.StatusOK, Body: []byte("<html>")}
	link.mu.Unlock()
	status, body := remoteRequest(t, a, http.MethodPatch, controlapi.DomainInboundStatePath, bID, disable)
	expectDomainError(t, "malformed answer", status, body, http.StatusBadGateway, "domain.remote_outcome_unknown")
	if cfg := loadTestConfig(t, aPath); cfg.Revision != 0 {
		t.Fatal("a failed forward ran on the calling node")
	}
}

func TestOnlyDomainRoutesAcceptATarget(t *testing.T) {
	a, _, _, _, bID, link := remotePair(t)
	token, err := controlapi.ReadToken(controlapi.TokenPath(a.configPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{controlapi.StatusPath, controlapi.HealthPath} {
		status, body, err := controlapi.AuthenticatedTargetRequestTokenContext(context.Background(), a.Addr(), token, http.MethodGet, path, bID, nil)
		if err != nil || status != http.StatusForbidden || !bytes.Contains(body, []byte("control.remote_forbidden")) {
			t.Fatalf("%s=%d %s %v", path, status, body, err)
		}
	}
	command, _ := json.Marshal(controlapi.Request{Args: []string{"local", "status"}, RequestID: "97000000000000000000000000000001"})
	status, body, err := controlapi.AuthenticatedTargetRequestTokenContext(context.Background(), a.Addr(), token, http.MethodPost, controlapi.CommandPath, bID, command)
	if err != nil || status != http.StatusForbidden || a.commandExecutions.Load() != 0 {
		t.Fatalf("command=%d %s %v", status, body, err)
	}
	if _, _, err := controlapi.AuthenticatedTargetRequestTokenContext(context.Background(), a.Addr(), token, http.MethodGet, controlapi.DomainLocalPath, "node-x", nil); err == nil {
		t.Fatal("a malformed target was sent")
	}
	if link.called() != 0 {
		t.Fatal("a non-domain request was forwarded")
	}
}

func TestRemoteForwardDoesNotRunWithoutARealmService(t *testing.T) {
	server, _ := startTrafficTestServer(t, trafficTestConfig(t), realmServiceOff{})
	status, body := remoteRequest(t, server, http.MethodGet, controlapi.DomainLocalPath, testNodeID(t, 84), nil)
	expectDomainError(t, "no realm service", status, body, http.StatusServiceUnavailable, "domain.remote_unavailable")
	if _, ok := any(realmServiceOff{}).(RemoteControlRuntime); ok {
		t.Fatal("fixture implements the runtime")
	}
}

// realmServiceOff is a daemon whose realm service is not running.
type realmServiceOff struct{}

func (realmServiceOff) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}

func (realmServiceOff) Realms() *realmsync.Service { return nil }

func TestRemoteLimitsMatchTheControlServer(t *testing.T) {
	if realmsync.MaxControlBodyBytes != maxRequestBodyBytes || realmsync.MaxControlResponseBytes != controlapi.MaxResponseBytes {
		t.Fatal("the realm channel's control limits differ from the control server's")
	}
	if remoteForwardBudget >= controlapi.ControlServerWriteBudget || remoteForwardBudget <= controlapi.MutationExecutionBudget {
		t.Fatal("the forward budget does not fit between execution and write budgets")
	}
}

// A remote caller reads the target's state but not its realms: those are
// the local-only realm routes' data, possibly of another tree.
func TestRemoteLocalReadOmitsTheTargetsRealms(t *testing.T) {
	fixture := newRealmFixture(t)
	status, body := requestDomain(t, fixture.server, http.MethodGet, controlapi.DomainLocalPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"realms":`)) || !bytes.Contains(body, []byte(fixture.j.ID)) {
		t.Fatalf("local read=%d %s", status, body)
	}
	recorder := httptest.NewRecorder()
	fixture.server.ServeRemoteControl(recorder, httptest.NewRequest(http.MethodGet, controlapi.DomainLocalPath, nil), testRealmCaller(t, realm.ClassRealm, ""))
	if recorder.Code != http.StatusOK || bytes.Contains(recorder.Body.Bytes(), []byte(`"realms"`)) || bytes.Contains(recorder.Body.Bytes(), []byte(fixture.j.ID)) {
		t.Fatalf("remote read=%d %s", recorder.Code, recorder.Body.Bytes())
	}
}
