package webbridge

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func bridgeTestNodeID(t *testing.T) identity.NodeID {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return node.NodeID()
}

// The bridge passes the target of a remote-callable route through to this
// node's daemon, which decides and forwards (14 WP2.10, 16 §2.3); it refuses
// a local-only route, a malformed target, and a target on anything that is
// not a domain route, before the daemon sees them.
func TestBridgePassesTheTargetOfRemoteRoutes(t *testing.T) {
	upstream := newTestUpstream(t)
	server := startTestBridge(t, upstream)
	session, _ := bootstrapSession(t, server)
	target := bridgeTestNodeID(t)
	drain := func() {
		for len(upstream.records) > 0 {
			<-upstream.records
		}
	}
	drain()
	before := upstream.requests.Load()
	for _, tc := range []struct {
		method, path, target string
		status               int
		code                 string
	}{
		{http.MethodGet, controlapi.DomainIdentityPath, string(target), http.StatusForbidden, "webbridge.remote_forbidden"},
		{http.MethodGet, controlapi.DomainRealmsPath, string(target), http.StatusForbidden, "webbridge.remote_forbidden"},
		{http.MethodGet, controlapi.DomainLocalPath, "node-elsewhere", http.StatusBadRequest, "webbridge.remote_target_invalid"},
		{http.MethodGet, controlapi.StatusPath, string(target), http.StatusForbidden, "webbridge.remote_forbidden"},
		{http.MethodGet, SessionPath, string(target), http.StatusForbidden, "webbridge.remote_forbidden"},
		{http.MethodGet, "/v1/web/account", string(target), http.StatusForbidden, "webbridge.remote_forbidden"},
	} {
		request := newBridgeRequest(t, server, tc.method, tc.path, nil)
		authenticateBrowserRequest(request, session)
		request.Header.Set(controlapi.TargetNodeHeader, tc.target)
		assertSessionError(t, doBridgeRequest(t, request), tc.status, tc.code)
	}
	twice := newBridgeRequest(t, server, http.MethodGet, controlapi.DomainLocalPath, nil)
	authenticateBrowserRequest(twice, session)
	twice.Header.Add(controlapi.TargetNodeHeader, string(target))
	twice.Header.Add(controlapi.TargetNodeHeader, string(target))
	assertSessionError(t, doBridgeRequest(t, twice), http.StatusBadRequest, "webbridge.remote_target_invalid")
	if upstream.requests.Load() != before {
		t.Fatal("a refused request for another node reached the daemon")
	}

	read := newBridgeRequest(t, server, http.MethodGet, controlapi.DomainLocalPath, nil)
	authenticateBrowserRequest(read, session)
	read.Header.Set(controlapi.TargetNodeHeader, string(target))
	// The test daemon answers what it answers; the point is what it got.
	_ = doBridgeRequest(t, read)
	if record := <-upstream.records; record.path != controlapi.DomainLocalPath || !slices.Equal(record.target, []string{string(target)}) {
		t.Fatalf("daemon got %+v", record)
	}
	body, _ := json.Marshal(map[string]any{"api_version": 1, "revision": 0, "request_id": "0123456789abcdef0123456789abcdef", "settings": map[string]any{"log_level": "debug"}})
	mutation := newBridgeRequest(t, server, http.MethodPatch, controlapi.DomainSettingsPath, body)
	mutation.Header.Set("Content-Type", "application/json")
	authenticateBrowserRequest(mutation, session)
	mutation.Header.Set(controlapi.TargetNodeHeader, string(target))
	_ = doBridgeRequest(t, mutation)
	if record := <-upstream.records; record.path != controlapi.DomainSettingsPath || !slices.Equal(record.target, []string{string(target)}) || !bytes.Equal(record.body, body) {
		t.Fatalf("daemon got %+v", record)
	}
	// Without the header nothing is addressed elsewhere.
	local := newBridgeRequest(t, server, http.MethodGet, controlapi.DomainLocalPath, nil)
	authenticateBrowserRequest(local, session)
	_ = doBridgeRequest(t, local)
	if record := <-upstream.records; len(record.target) != 0 {
		t.Fatalf("a local read carried a target: %+v", record)
	}
}
