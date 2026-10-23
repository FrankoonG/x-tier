package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// transitRuntimeProvider answers the transit view with two trees' worth of
// leases, nesting, realisations and mappings.
type transitRuntimeProvider struct {
	calls atomic.Int32
	err   error
	view  controlapi.TransitView
}

func (p *transitRuntimeProvider) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}

func (p *transitRuntimeProvider) TransitView(context.Context) (controlapi.TransitView, error) {
	p.calls.Add(1)
	return p.view, p.err
}

func twoTreeTransitView(local, other realm.TreeID) controlapi.TransitView {
	bytesCarried := uint64(4096)
	requester := func(tree realm.TreeID) controlapi.TransitRequester {
		return controlapi.TransitRequester{Tree: string(tree), Realm: "realm-of-" + string(tree), Class: "grant", Tier: "direct_forward"}
	}
	return controlapi.TransitView{
		ObservedAt: time.Date(2026, 10, 24, 8, 0, 0, 0, time.UTC),
		Provided: controlapi.TransitProvided{Available: true, Serve: true, PortMapping: true, MappingCapacity: 62,
			Leases: []controlapi.TransitLease{
				{ID: "lease-local", Requester: requester(local), TargetNode: "target-local", Listen: "198.51.100.4:41234", Bytes: &bytesCarried},
				{ID: "lease-other", Requester: requester(other), TargetNode: "target-other", Listen: "198.51.100.4:41235"},
			},
			Nesting:       []controlapi.TransitNesting{{Requester: requester(other), Dials: 9}},
			LeaseFailures: []controlapi.TransitLeaseFailure{{ID: "lease-other", Reason: "uncertain"}},
			Revoked:       map[string]uint64{"idle": 3},
		},
		Used: controlapi.TransitUsed{Available: true, Generation: 4,
			Targets:  []controlapi.TransitTarget{{Tree: string(other), Target: controlapi.TransitPeer{Node: "exit-other"}, Method: "nesting"}},
			Mappings: []controlapi.TransitMapping{{Tree: string(other), Relay: controlapi.TransitPeer{Node: "relay-other"}}},
		},
	}
}

func TestDomainTransitRequiresTheDaemon(t *testing.T) {
	server, _ := startTrafficTestServer(t, configstore.DefaultConfig())
	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainTransitPath, nil)
	expectDomainError(t, "transit without daemon", status, body, http.StatusServiceUnavailable, "transit.runtime_required")
	assertDomainNeverEnteredCLI(t, server)
}

// The local caller reads the whole view as the daemon reports it, and the
// answer decodes into the documented type field for field.
func TestDomainTransitReadsTheDaemonsView(t *testing.T) {
	provider := &transitRuntimeProvider{view: twoTreeTransitView("tree-a", "tree-b")}
	server, _ := startTrafficTestServer(t, configstore.DefaultConfig(), provider)
	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainTransitPath, nil)
	if status != http.StatusOK || provider.calls.Load() != 1 {
		t.Fatalf("transit=%d %s", status, body)
	}
	var view controlapi.TransitView
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&view); err != nil {
		t.Fatalf("answer does not decode as TransitView: %v\n%s", err, body)
	}
	if !view.OK || view.APIVersion != controlapi.DomainAPIVersion || len(view.Provided.Leases) != 2 || *view.Provided.Leases[0].Bytes != 4096 ||
		view.Provided.Leases[1].Bytes != nil || view.Provided.Revoked["idle"] != 3 || len(view.Used.Targets) != 1 || !view.ObservedAt.Equal(provider.view.ObservedAt) {
		t.Fatalf("view=%+v", view)
	}
	if !bytes.Contains(body, []byte(`"bytes":null`)) {
		t.Fatalf("uncounted bytes are not null: %s", body)
	}

	// A body on the read is refused before the daemon is asked.
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainTransitPath, map[string]any{"api_version": 1})
	expectDomainError(t, "body", status, body, http.StatusBadRequest, "domain.body_forbidden")
	// There is no way to revoke: transit is automatic (13 §12.3).
	for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPatch} {
		status, body = requestDomain(t, server, method, controlapi.DomainTransitPath, map[string]any{"api_version": 1})
		expectDomainError(t, method, status, body, http.StatusMethodNotAllowed, "domain.method_not_allowed")
	}
	provider.err = errors.New("daemon: lease table at /var/lib/xtier unavailable")
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainTransitPath, nil)
	expectDomainError(t, "runtime failure", status, body, http.StatusServiceUnavailable, "transit.runtime_unavailable")
	if bytes.Contains(body, []byte("/var/lib")) {
		t.Fatalf("runtime detail leaked: %s", body)
	}
	if provider.calls.Load() != 2 {
		t.Fatalf("daemon asked %d times", provider.calls.Load())
	}
	assertDomainNeverEnteredCLI(t, server)
}

// Full control of this node from one tree reads only that tree's transit:
// the leases, nesting, realisations and mappings of another tree, and the
// revocation counts that mix both, stay on the node (11 §14.2).
func TestRemoteTransitReadSeesOnlyTheCallersTree(t *testing.T) {
	caller := testRealmCaller(t, realm.ClassRealm, testNodeID(t, 81))
	provider := &transitRuntimeProvider{view: twoTreeTransitView(caller.Principal.Tree, "tree-other")}
	server, _ := startTrafficTestServer(t, configstore.DefaultConfig(), provider)
	recorder := httptest.NewRecorder()
	server.ServeRemoteControl(recorder, httptest.NewRequest(http.MethodGet, controlapi.DomainTransitPath, nil), caller)
	body := recorder.Body.Bytes()
	if recorder.Code != http.StatusOK {
		t.Fatalf("remote transit=%d %s", recorder.Code, body)
	}
	for _, hidden := range []string{"tree-other", "lease-other", "target-other", "exit-other", "relay-other", "41235", `"revoked"`} {
		if bytes.Contains(body, []byte(hidden)) {
			t.Fatalf("remote read shows %s: %s", hidden, body)
		}
	}
	var view controlapi.TransitView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Provided.Leases) != 1 || view.Provided.Leases[0].ID != "lease-local" || !view.Provided.Serve || view.Provided.MappingCapacity != 62 ||
		view.Provided.Nesting == nil || view.Used.Targets == nil || view.Used.Mappings == nil || view.Provided.LeaseFailures == nil {
		t.Fatalf("remote view=%+v", view)
	}
}

// `xtierctl transit` prints the same answer the panel reads, and the
// daemon's refusal as its code.
func TestTransitCLIAnswersLikeTheAPI(t *testing.T) {
	provider := &transitRuntimeProvider{view: twoTreeTransitView("tree-a", "tree-b")}
	server, path := startTrafficTestServer(t, configstore.DefaultConfig(), provider)
	token, err := controlapi.ReadToken(controlapi.TokenPath(path))
	if err != nil {
		t.Fatal(err)
	}
	_, api := requestDomain(t, server, http.MethodGet, controlapi.DomainTransitPath, nil)
	conn := cli.TransitConnection{Control: server.Addr(), Token: token, JSON: true}
	var stdout, stderr bytes.Buffer
	if code := cli.RunTransit(context.Background(), conn, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("transit = %d %s %s", code, stdout.Bytes(), stderr.Bytes())
	}
	if want, got := decodeJSONObject(t, "api", api), decodeJSONObject(t, "cli", stdout.Bytes()); !reflect.DeepEqual(want, got) {
		t.Fatalf("cli %v\napi %v", got, want)
	}
	// Without --json the same answer, indented.
	stdout.Reset()
	conn.JSON = false
	if code := cli.RunTransit(context.Background(), conn, nil, &stdout, &stderr); code != 0 || !bytes.Contains(stdout.Bytes(), []byte("\n  \"provided\": {")) {
		t.Fatalf("indented transit = %d %s", code, stdout.Bytes())
	}
	provider.err = errors.New("daemon: transit view is unavailable")
	stdout.Reset()
	conn.JSON = true
	if code := cli.RunTransit(context.Background(), conn, nil, &stdout, &stderr); code != 1 || !bytes.Contains(stdout.Bytes(), []byte(`"error_code":"transit.runtime_unavailable"`)) {
		t.Fatalf("failed transit = %d %s", code, stdout.Bytes())
	}
}
