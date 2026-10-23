package controlserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestDomainResponsesAreNeverStored(t *testing.T) {
	server, _ := startTrafficTestServer(t, trafficTestConfig(t))
	for _, request := range []struct{ method, path string }{
		{http.MethodGet, controlapi.DomainLocalPath},
		{http.MethodGet, "/v1/domain/absent"},
	} {
		recorder := httptest.NewRecorder()
		server.handleDomain(recorder, httptest.NewRequest(request.method, request.path, nil))
		if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s %s Cache-Control=%q", request.method, request.path, got)
		}
	}
}

// A request for another node never runs here: a local-only route is
// refused, a malformed target is refused, and without a realm service there
// is no channel to forward it on (14 WP2.10).
func TestDomainRefusesRequestsForAnotherNode(t *testing.T) {
	server, _ := startTrafficTestServer(t, trafficTestConfig(t))
	other := testNodeID(t, 90)
	for _, tc := range []struct {
		method, path, target string
		status               int
		code                 string
	}{
		{http.MethodGet, controlapi.DomainIdentityPath, string(other), http.StatusForbidden, "domain.remote_forbidden"},
		{http.MethodPost, controlapi.DomainConfigRestorePath, string(other), http.StatusForbidden, "domain.remote_forbidden"},
		{http.MethodGet, controlapi.DomainLocalPath, "node-elsewhere", http.StatusBadRequest, "domain.remote_target_invalid"},
		{http.MethodGet, controlapi.DomainLocalPath, string(other), http.StatusServiceUnavailable, "domain.remote_unavailable"},
		{http.MethodPatch, controlapi.DomainSettingsPath, string(other), http.StatusServiceUnavailable, "domain.remote_unavailable"},
	} {
		before := server.domainExecutions.Load()
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(tc.method, tc.path, nil)
		request.Header.Set(controlapi.TargetNodeHeader, tc.target)
		server.handleDomain(recorder, request)
		expectDomainError(t, tc.method+" "+tc.path, recorder.Code, recorder.Body.Bytes(), tc.status, tc.code)
		if server.domainExecutions.Load() != before {
			t.Fatalf("%s %s executed locally for another node", tc.method, tc.path)
		}
	}
}

func TestBatchableRoutesStayInsideTheExposureRules(t *testing.T) {
	if err := checkBatchableExposure(); err != nil {
		t.Fatal(err)
	}
	key := domainRouteKey(http.MethodPatch, controlapi.DomainIdentityPath)
	batchableDomainMutations[key] = true
	defer delete(batchableDomainMutations, key)
	if checkBatchableExposure() == nil {
		t.Fatal("a remote batch accepted a local-only operation")
	}
}
