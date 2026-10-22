package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// realmProvider is a daemon status provider with a realm runtime.
type realmProvider struct{ *realmfake.Runtime }

func (realmProvider) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}

type realmFixture struct {
	server *Server
	local  *realmfake.Runtime
	host   *realmfake.Runtime
	j      *realmtest.Realm
	p      *realmtest.Realm
	treeJ  *realmtest.Tree
}

// newRealmFixture serves node j1 of realm J (j1, j2, j3); realm P of another
// tree (p1, p2) can be joined through p1.
func newRealmFixture(t *testing.T) realmFixture {
	t.Helper()
	treeJ := realmtest.New(t)
	j := treeJ.Realm("J", 3)
	treeP := realmtest.New(t, realmtest.Seed(treeJ.Seed()+1))
	p := treeP.Realm("P", 2)
	local := realmfake.New(t, treeJ, "j1")
	local.Sponsor(treeP, "p1")
	local.Accounts = []configops.NodeAccount{{InboundID: "node-in", Protocol: "vless", Class: realm.ClassRealm, Realm: j.ID, Epoch: 1, State: configops.AccountActive}}
	server, _ := startTrafficTestServer(t, trafficTestConfig(t), realmProvider{local})
	return realmFixture{server: server, local: local, host: realmfake.New(t, treeP, "p1"), j: j, p: p, treeJ: treeJ}
}

func realmMutationRequest(requestID string, dryRun bool) controlapi.DomainMutationRequest {
	request := domainMutationRequest(0, requestID)
	request.DryRun = dryRun
	return request
}

// expectNoRealmSecret fails when a response carries key material or a token
// of any runtime (15 §4.2 "keys never leave").
func expectNoRealmSecret(t *testing.T, label string, body []byte, runtimes ...*realmfake.Runtime) {
	t.Helper()
	for _, runtime := range runtimes {
		for _, secret := range runtime.Secrets() {
			if len(secret) >= 16 && bytes.Contains(body, secret) {
				t.Fatalf("%s leaked key material: %s", label, body)
			}
		}
	}
}

func TestRealmRoutesReadThroughTheRuntime(t *testing.T) {
	f := newRealmFixture(t)
	status, body := requestDomain(t, f.server, http.MethodGet, controlapi.DomainRealmsPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"tier":"member"`)) || !bytes.Contains(body, []byte(`"realm_id":"`+string(f.j.ID)+`"`)) {
		t.Fatalf("realms=%d %s", status, body)
	}
	assertNoCLIEnvelope(t, body)
	expectNoRealmSecret(t, "realms", body, f.local)

	read := controlapi.RealmRequest{APIVersion: controlapi.DomainAPIVersion, Realm: string(f.j.ID)}
	for _, path := range []string{controlapi.DomainRealmShowPath, controlapi.DomainRealmMembersPath, controlapi.DomainRealmEventsPath, controlapi.DomainRealmCredentialsPath} {
		status, body := requestDomain(t, f.server, http.MethodPost, path, read)
		if status != http.StatusOK || !bytes.Contains(body, []byte(`"ok":true`)) {
			t.Fatalf("%s=%d %s", path, status, body)
		}
		expectNoRealmSecret(t, path, body, f.local)
	}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmTreePath, controlapi.RealmTreeRequest{APIVersion: controlapi.DomainAPIVersion, Tree: string(f.j.ID)})
	if status != http.StatusOK || bytes.Count(body, []byte(`"node_id"`)) != 3 {
		t.Fatalf("tree=%d %s", status, body)
	}
	expectNoRealmSecret(t, "tree", body, f.local)

	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmShowPath, controlapi.RealmRequest{APIVersion: controlapi.DomainAPIVersion, Realm: "realm-nope"})
	expectDomainError(t, "malformed realm", status, body, http.StatusBadRequest, "realm.request_invalid")
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmShowPath, controlapi.RealmRequest{APIVersion: controlapi.DomainAPIVersion, Realm: string(f.p.ID)})
	expectDomainError(t, "unknown realm", status, body, http.StatusNotFound, "realm.unknown")

	status, body = requestDomain(t, f.server, http.MethodGet, controlapi.DomainLocalPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"realms":{"available":true,"trees":1,"realms":1,"members":3`)) {
		t.Fatalf("local=%d %s", status, body)
	}
	expectNoRealmSecret(t, "local", body, f.local)
}

func TestRealmRoutesWithoutARuntimeAreUnavailable(t *testing.T) {
	server, _ := startTrafficTestServer(t, trafficTestConfig(t))
	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainRealmsPath, nil)
	expectDomainError(t, "realms", status, body, http.StatusServiceUnavailable, "realm.unavailable")
	create := controlapi.RealmCreateRequest{DomainMutationRequest: realmMutationRequest("97000000000000000000000000000001", false), Name: "Office"}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRealmCreatePath, create)
	expectDomainError(t, "create", status, body, http.StatusServiceUnavailable, "realm.unavailable")
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainLocalPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"realms":{"available":false`)) {
		t.Fatalf("local=%d %s", status, body)
	}
}

func TestRealmKickPreviewsAppliesAndReplaysOnce(t *testing.T) {
	f := newRealmFixture(t)
	j2 := f.treeJ.Node("j2").ID.String()
	kick := controlapi.RealmKickRequest{DomainMutationRequest: realmMutationRequest("97000000000000000000000000000002", true), Realm: string(f.j.ID), Nodes: []string{j2}}
	status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmKickPath, kick)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"to_epoch":2`)) || !bytes.Contains(body, []byte(`"dry_run":true`)) || len(f.local.Calls()) != 0 {
		t.Fatalf("preview=%d %s calls=%v", status, body, f.local.Calls())
	}
	kick.DryRun = false
	status, first := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmKickPath, kick)
	if status != http.StatusOK || !bytes.Contains(first, []byte(`"outcome":"applied"`)) || !bytes.Contains(first, []byte(`"members":2`)) {
		t.Fatalf("kick=%d %s", status, first)
	}
	status, replay := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmKickPath, kick)
	if status != http.StatusOK || !bytes.Equal(first, replay) || !slices.Equal(f.local.Calls(), []string{"kick"}) {
		t.Fatalf("replay=%d %s calls=%v", status, replay, f.local.Calls())
	}
	expectNoRealmSecret(t, "kick", first, f.local)

	self := controlapi.RealmKickRequest{DomainMutationRequest: realmMutationRequest("97000000000000000000000000000003", true), Realm: string(f.j.ID), Nodes: []string{f.treeJ.Node("j1").ID.String()}}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmKickPath, self)
	expectDomainError(t, "kick self", status, body, http.StatusBadRequest, "realm.request_invalid")
	stale := controlapi.RealmKickRequest{DomainMutationRequest: realmMutationRequest("97000000000000000000000000000004", true), Realm: string(f.j.ID), Nodes: []string{j2}}
	status, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmKickPath, stale)
	expectDomainError(t, "kick a removed node", status, body, http.StatusNotFound, "realm.member_unknown")
}

// The token is the realm key: it comes back once, uncached and unstored, and
// appears in no other response.
func TestRealmTokenAndJoinStayOutOfTheCache(t *testing.T) {
	f := newRealmFixture(t)
	recorder := httptest.NewRecorder()
	body, _ := json.Marshal(controlapi.RealmTokenRequest{APIVersion: controlapi.DomainAPIVersion, Realm: string(f.j.ID)})
	f.server.handleDomain(recorder, httptest.NewRequest(http.MethodPost, controlapi.DomainRealmTokenPath, bytes.NewReader(body)))
	var token controlapi.RealmTokenResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &token); err != nil || recorder.Code != http.StatusOK || !token.OK || len(token.Token) == 0 ||
		token.Realm != string(f.j.ID) || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token=%d %s", recorder.Code, recorder.Body.Bytes())
	}
	if _, err := configops.ParseToken(token.Token); err != nil {
		t.Fatalf("the exported token does not parse: %v", err)
	}
	if status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmTokenPath, controlapi.RealmTokenRequest{APIVersion: controlapi.DomainAPIVersion, Realm: string(f.p.ID)}); status != http.StatusNotFound {
		t.Fatalf("token of a foreign realm=%d %s", status, body)
	}

	text, _, err := configops.ExportToken(context.Background(), f.host, f.p.ID)
	if err != nil {
		t.Fatal(err)
	}
	join := controlapi.RealmJoinRequest{DomainMutationRequest: realmMutationRequest("97000000000000000000000000000010", true), Token: controlapi.SecretText(text.Bytes())}
	status, preview := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmJoinPath, join)
	if status != http.StatusOK || !bytes.Contains(preview, []byte(`"realm_id":"`+string(f.p.ID)+`"`)) || bytes.Contains(preview, text.Bytes()) {
		t.Fatalf("join preview=%d %s", status, preview)
	}
	join.DryRun = false
	status, joined := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmJoinPath, join)
	if status != http.StatusOK || !bytes.Contains(joined, []byte(`"outcome":"applied"`)) || bytes.Contains(joined, text.Bytes()) {
		t.Fatalf("join=%d %s", status, joined)
	}
	f.server.domainRequestsMu.Lock()
	_, cached := f.server.domainRequests[join.RequestID]
	f.server.domainRequestsMu.Unlock()
	if cached {
		t.Fatal("a join request entered the idempotency cache")
	}
	// Not cached, so a replay runs again and finds the node already joined.
	status, again := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmJoinPath, join)
	expectDomainError(t, "join replay", status, again, http.StatusConflict, "realm.already_member")

	join.Token = controlapi.SecretText("XTJ1-NOTATOKENNOTATOKEN")
	join.RequestID, join.DryRun = "97000000000000000000000000000011", true
	status, bad := requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmJoinPath, join)
	expectDomainError(t, "bad token", status, bad, http.StatusBadRequest, "realm.token_invalid")
	if bytes.Contains(bad, []byte("NOTATOKEN")) {
		t.Fatal("the error echoed the token")
	}

	// Every listing after the join is still free of keys and tokens.
	for _, path := range []string{controlapi.DomainRealmsPath, controlapi.DomainLocalPath} {
		_, body := requestDomain(t, f.server, http.MethodGet, path, nil)
		expectNoRealmSecret(t, path, body, f.local, f.host)
		if bytes.Contains(body, token.Token) || bytes.Contains(body, text.Bytes()) {
			t.Fatalf("%s carried a token", path)
		}
	}
	tree := controlapi.RealmTreeRequest{APIVersion: controlapi.DomainAPIVersion}
	_, body = requestDomain(t, f.server, http.MethodPost, controlapi.DomainRealmTreePath, tree)
	expectNoRealmSecret(t, "tree", body, f.local, f.host)
}

func TestRealmRoutesCannotBeBatched(t *testing.T) {
	f := newRealmFixture(t)
	for _, path := range []string{controlapi.DomainRealmJoinPath, controlapi.DomainRealmKickPath, controlapi.DomainRealmTokenPath} {
		batch := controlapi.DomainBatchRequest{DomainMutationRequest: domainMutationRequest(0, "97000000000000000000000000000020"),
			Operations: []controlapi.DomainBatchOperation{{Method: http.MethodPost, Path: path, Body: json.RawMessage(`{}`)}}}
		status, body := requestDomain(t, f.server, http.MethodPost, controlapi.DomainBatchPath, batch)
		expectDomainError(t, "batch "+path, status, body, http.StatusBadRequest, "domain.request_batch_unsupported")
	}
	if len(f.local.Calls()) != 0 {
		t.Fatal("a batch reached the realm runtime")
	}
}
