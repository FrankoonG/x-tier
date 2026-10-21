package controlserver

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestDomainFlowsRequireDaemonRuntime(t *testing.T) {
	server, _ := startTrafficTestServer(t, configstore.DefaultConfig())
	request := controlapi.FlowListRequest{APIVersion: controlapi.DomainAPIVersion}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, request)
	expectDomainError(t, "flows without daemon", status, body, http.StatusServiceUnavailable, "flow.runtime_required")
	assertDomainNeverEnteredCLI(t, server)
}

func TestDomainFlowsPageThroughDaemonRuntime(t *testing.T) {
	provider := &trafficRuntimeProvider{}
	server, _ := startTrafficTestServer(t, configstore.DefaultConfig(), provider)

	// Pages outside the CLI's bounds are refused before reaching the daemon.
	for _, page := range []controlapi.FlowListRequest{{Cursor: -1}, {Limit: 65}, {Limit: -1}} {
		page.APIVersion = controlapi.DomainAPIVersion
		status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, page)
		expectDomainError(t, "bad page", status, body, http.StatusBadRequest, "flow.page_invalid")
	}
	if provider.flowCalls.Load() != 0 {
		t.Fatal("invalid page reached the runtime")
	}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, controlapi.FlowListRequest{APIVersion: 2})
	expectDomainError(t, "bad version", status, body, http.StatusBadRequest, "domain.api_version_unsupported")

	// Limit 0 is the CLI default of 32.
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, controlapi.FlowListRequest{APIVersion: controlapi.DomainAPIVersion})
	if status != http.StatusOK || provider.limit.Load() != 32 || provider.cursor.Load() != 0 || !bytes.Contains(body, []byte(`"flows":{"items":[{"direction":"outbound","id":"flow-1","state":"open"}]`)) {
		t.Fatalf("default page=%d %s", status, body)
	}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, controlapi.FlowListRequest{APIVersion: controlapi.DomainAPIVersion, Cursor: 5, Limit: 64})
	if status != http.StatusOK || provider.limit.Load() != 64 || provider.cursor.Load() != 5 || !bytes.Contains(body, []byte(`"cursor":5,"flows"`)) {
		t.Fatalf("explicit page=%d %s", status, body)
	}
	provider.flowErr = errors.New("daemon: flow cursor unavailable")
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainFlowsPath, controlapi.FlowListRequest{APIVersion: controlapi.DomainAPIVersion, Cursor: 99})
	expectDomainError(t, "runtime failure", status, body, http.StatusServiceUnavailable, "flow.runtime_unavailable")
	if bytes.Contains(body, []byte("cursor unavailable")) {
		t.Fatalf("runtime detail leaked: %s", body)
	}
	assertDomainNeverEnteredCLI(t, server)
}
