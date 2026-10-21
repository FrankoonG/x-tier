package controlserver

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// trafficRuntimeProvider stands in for the daemon's route and flow runtime.
type trafficRuntimeProvider struct {
	flowCalls   atomic.Int32
	cursor      atomic.Int32
	limit       atomic.Int32
	flowErr     error
	routeErr    error
	routeCalled atomic.Int32
}

func (p *trafficRuntimeProvider) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}

func (p *trafficRuntimeProvider) DirectRouteStatus(_ context.Context, id string) (any, error) {
	p.routeCalled.Add(1)
	if p.routeErr != nil {
		return nil, p.routeErr
	}
	return map[string]any{"state": "applied", "route_id": id, "active_sessions": 2}, nil
}

func (p *trafficRuntimeProvider) FlowStatus(_ context.Context, cursor, limit int) (any, error) {
	p.flowCalls.Add(1)
	p.cursor.Store(int32(cursor))
	p.limit.Store(int32(limit))
	if p.flowErr != nil {
		return nil, p.flowErr
	}
	return map[string]any{"total": 1, "next_cursor": -1, "items": []map[string]any{{"id": "flow-1", "direction": "outbound", "state": "open"}}}, nil
}

func TestDomainRouteIntentsCRUDBindingAndExplain(t *testing.T) {
	cfg := trafficTestConfig(t)
	server, path := startTrafficTestServer(t, cfg)
	terminal := cfg.Peers[0].NodeID

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainRouteIntentsPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"route_intents":[]`)) || !bytes.Contains(body, []byte(`"can_dial_outbound":true`)) || !bytes.Contains(body, []byte(`"user_inbounds":[{"id":"user-entry"`)) || !bytes.Contains(body, []byte(`"local_node_id":"`+cfg.Node.NodeID+`"`)) {
		t.Fatalf("routes catalog=%d %s", status, body)
	}
	assertNoCLIEnvelope(t, body)

	intent := controlapi.RouteIntentInput{Version: 1, ID: "office", Name: "Office egress", Enabled: true, TerminalNodeID: terminal, Locator: "127.0.0.1:22446", SourceIP: "127.0.0.1", Networks: []string{"tcp", "udp"}, Strategy: "selector"}
	put := controlapi.RouteIntentPutRequest{DomainMutationRequest: domainMutationRequest(0, "95000000000000000000000000000001"), Create: true, RouteIntent: intent}
	put.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"binding_assurance":"xray_bearer"`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); len(read.RouteIntents) != 0 {
		t.Fatal("dry run persisted route intent")
	}
	put.DryRun = false
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, put); status != http.StatusOK {
		t.Fatalf("create=%d %s", status, body)
	}

	// Create and replace are distinct; validation codes are public.
	again := put
	again.Revision, again.RequestID = 1, "95000000000000000000000000000002"
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, again)
	expectDomainError(t, "duplicate create", status, body, http.StatusUnprocessableEntity, "config.route_intent_duplicate")
	missing := controlapi.RouteIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "95000000000000000000000000000003"), RouteIntent: intent}
	missing.RouteIntent.ID = "absent"
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, missing)
	expectDomainError(t, "replace missing", status, body, http.StatusNotFound, "config.route_intent_unknown")
	badLocator := controlapi.RouteIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "95000000000000000000000000000004"), RouteIntent: intent}
	badLocator.RouteIntent.Locator = "office.example:443"
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, badLocator)
	expectDomainError(t, "bad locator", status, body, http.StatusUnprocessableEntity, "config.route_locator_invalid")
	badPaths := controlapi.RouteIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "95000000000000000000000000000005"), Create: true, RouteIntent: controlapi.RouteIntentInput{Version: 2, ID: "laned", Name: "Laned", TerminalNodeID: terminal, Networks: []string{"tcp"}, Strategy: "race", Paths: []controlapi.RoutePathInput{{ID: "lane-a", Hops: []controlapi.RouteHopInput{{NodeID: terminal, InboundID: "node-in", Locator: "127.0.0.1:22447"}}, ExpectedRuntime: "0123456789abcdef0123456789abcdef"}}}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentsPath, badPaths)
	expectDomainError(t, "v2 without node security", status, body, http.StatusUnprocessableEntity, "config.route_paths_invalid")

	// Binding: stale refused, then applied; unbinding needs DELETE.
	bind := controlapi.RouteBindRequest{DomainMutationRequest: domainMutationRequest(0, "95000000000000000000000000000006"), InboundID: "user-entry", RouteIntentID: "office"}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentBindingPath, bind)
	expectDomainError(t, "stale bind", status, body, http.StatusConflict, "config.revision_conflict")
	bind.Revision, bind.RequestID, bind.RouteIntentID = 1, "95000000000000000000000000000007", ""
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentBindingPath, bind)
	expectDomainError(t, "bind without route", status, body, http.StatusUnprocessableEntity, "route.intent_required")
	bind.RequestID, bind.RouteIntentID = "95000000000000000000000000000008", "office"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainRouteIntentBindingPath, bind); status != http.StatusOK || !bytes.Contains(body, []byte(`"bound_inbounds":["user-entry"]`)) {
		t.Fatalf("bind=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.NodeInbound[0].RouteIntentID != "office" || !read.NodeInbound[0].Enabled {
		t.Fatal("binding not persisted")
	}

	// Explain without a daemon is configuration-only and says so.
	explain := controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion, ID: "office"}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRouteIntentExplainPath, explain)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"runtime":null`)) || !bytes.Contains(body, []byte(`"configured_candidate_available":true`)) || !bytes.Contains(body, []byte(`"bound_inbounds":["user-entry"]`)) {
		t.Fatalf("explain=%d %s", status, body)
	}
	explain.ID = "absent"
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRouteIntentExplainPath, explain)
	expectDomainError(t, "explain unknown", status, body, http.StatusNotFound, "route.unknown")

	// A bound intent cannot be removed; disabling it disables its inbounds.
	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(2, "95000000000000000000000000000009"), ID: "office"}
	status, body = requestDomain(t, server, http.MethodDelete, controlapi.DomainRouteIntentsPath, remove)
	expectDomainError(t, "remove in use", status, body, http.StatusUnprocessableEntity, "config.route_intent_in_use")
	disable := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(2, "9500000000000000000000000000000a"), ID: "office"}
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainRouteIntentStatePath, disable); status != http.StatusOK {
		t.Fatalf("disable=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.RouteIntents["office"].Enabled || read.NodeInbound[0].Enabled || read.NodeInbound[0].DisabledCause != configstore.RouteIntentDisabledInboundCause {
		t.Fatal("disable did not disable the bound inbound")
	}

	// Unbinding never falls back to direct egress: the inbound stays disabled.
	unbind := controlapi.RouteUnbindRequest{DomainMutationRequest: domainMutationRequest(3, "9500000000000000000000000000000b"), InboundID: "user-entry"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainRouteIntentBindingPath, unbind); status != http.StatusOK {
		t.Fatalf("unbind=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.NodeInbound[0].RouteIntentID != "" || read.NodeInbound[0].Enabled || read.NodeInbound[0].DisabledCause != configstore.RouteIntentUnboundInboundCause {
		t.Fatal("unbind did not keep the inbound disabled")
	}
	remove.Revision, remove.RequestID = 4, "9500000000000000000000000000000c"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainRouteIntentsPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); len(read.RouteIntents) != 0 {
		t.Fatal("remove not persisted")
	}
	assertDomainNeverEnteredCLI(t, server)
}

func TestDomainRouteExplainIncludesDaemonRuntime(t *testing.T) {
	cfg := trafficTestConfig(t)
	cfg.RouteIntents = map[string]configstore.RouteIntent{"office": {Version: 1, ID: "office", Name: "Office", Enabled: true, TerminalNodeID: cfg.Peers[0].NodeID, Locator: "127.0.0.1:22446", Networks: []string{"tcp"}, Strategy: "selector"}}
	provider := &trafficRuntimeProvider{}
	server, _ := startTrafficTestServer(t, cfg, provider)
	explain := controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion, ID: "office"}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainRouteIntentExplainPath, explain)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"runtime":{"active_sessions":2,"route_id":"office","state":"applied"}`)) {
		t.Fatalf("explain with runtime=%d %s", status, body)
	}
	provider.routeErr = errors.New("plane closed")
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRouteIntentExplainPath, explain)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"runtime":null`)) || !bytes.Contains(body, []byte(`"runtime_error":"route.runtime_unavailable"`)) || bytes.Contains(body, []byte("plane closed")) {
		t.Fatalf("explain with failing runtime=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}
