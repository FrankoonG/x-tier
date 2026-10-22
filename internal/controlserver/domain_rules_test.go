package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// trafficTestConfig has a local identity, one outbound peer with a plaintext
// loopback carrier and one user inbound: enough for rules and route intents
// to validate and compile, mirroring the CLI's route test fixture.
func trafficTestConfig(t *testing.T) configstore.Config {
	t.Helper()
	cfg := configstore.DefaultConfig()
	aSeed, err := identity.NewNodeSeed(bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := identity.FromSeed(aSeed)
	if err != nil {
		t.Fatal(err)
	}
	bSeed, err := identity.NewNodeSeed(bytes.Repeat([]byte{82}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, err := identity.FromSeed(bSeed)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Node.NodeID, cfg.Node.PublicKey = a.NodeID().String(), a.Public().PublicKey
	_ = b
	cfg.Inbounds = []configstore.InboundConfig{{ID: "user-entry", Name: "User entry", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:22445", Enabled: true, Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"noauth","udp":true}`)}}}
	return cfg
}

func startTrafficTestServer(t *testing.T, cfg configstore.Config, providers ...StatusProvider) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := Start(ctx, "127.0.0.1:0", path, providers...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	forbidDomainCLIExecution(server)
	return server, path
}

func expectDomainError(t *testing.T, label string, status int, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	var response controlapi.DomainError
	if err := json.Unmarshal(body, &response); err != nil || status != wantStatus || response.ErrorCode != wantCode || response.OK {
		t.Fatalf("%s=%d %s, want %d %s", label, status, body, wantStatus, wantCode)
	}
}

func loadTestConfig(t *testing.T, path string) configstore.Config {
	t.Helper()
	cfg, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestDomainRulesCRUDPreviewAndCAS(t *testing.T) {
	server, path := startTrafficTestServer(t, trafficTestConfig(t))

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainRulesPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"user_inbounds":[{"id":"user-entry"`)) || !bytes.Contains(body, []byte(`"rules":[]`)) || !bytes.Contains(body, []byte(`"max_rules":256`)) {
		t.Fatalf("rules catalog=%d %s", status, body)
	}
	assertNoCLIEnvelope(t, body)

	block := controlapi.RoutingRuleInput{ID: "block-ads", Name: "Block ads", Enabled: true, Priority: 10, Type: "domain", Targets: []string{"full:ads.example.com", "keyword:tracker"}, Ingress: []string{"user-entry"}, Networks: []string{"tcp"}, Action: "block"}
	put := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(0, "92000000000000000000000000000001"), Create: true, Rule: block}
	put.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"after_revision":1`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); len(read.Rules) != 0 || read.Revision != 0 {
		t.Fatal("dry run persisted rule")
	}
	put.DryRun = false
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"version":1`)) {
		t.Fatalf("create=%d %s", status, body)
	}

	// Create and replace are distinct.
	again := put
	again.Revision, again.RequestID = 1, "92000000000000000000000000000002"
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, again)
	expectDomainError(t, "duplicate create", status, body, http.StatusUnprocessableEntity, "config.rule_duplicate")
	missing := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(1, "92000000000000000000000000000003"), Rule: controlapi.RoutingRuleInput{ID: "absent", Name: "Absent", Type: "all", Action: "direct"}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, missing)
	expectDomainError(t, "replace missing", status, body, http.StatusNotFound, "config.rule_unknown")

	// configstore and compiler validation both surface public codes.
	badType := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(1, "92000000000000000000000000000004"), Create: true, Rule: controlapi.RoutingRuleInput{ID: "bad-type", Name: "Bad", Type: "automatic", Targets: []string{"x.example"}, Action: "block"}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, badType)
	expectDomainError(t, "bad type", status, body, http.StatusUnprocessableEntity, "config.rule_type_invalid")
	badRoute := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(1, "92000000000000000000000000000005"), Create: true, Rule: controlapi.RoutingRuleInput{ID: "bad-route", Name: "Bad", Type: "all", Action: "route", RouteIntentID: "absent"}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, badRoute)
	expectDomainError(t, "unknown route", status, body, http.StatusNotFound, "config.rule_route_unknown")
	badMatch := controlapi.RulePutRequest{DomainMutationRequest: domainMutationRequest(1, "92000000000000000000000000000006"), Create: true, Rule: controlapi.RoutingRuleInput{ID: "bad-match", Name: "Bad", Enabled: true, Type: "domain", Targets: []string{"regexp:("}, Action: "block"}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainRulesPath, badMatch)
	expectDomainError(t, "uncompilable match", status, body, http.StatusUnprocessableEntity, "config.rule_match_invalid")
	unknownField := []byte(`{"api_version":1,"revision":1,"request_id":"92000000000000000000000000000007","create":true,"rule":{"id":"x","version":1}}`)
	status, body, err := requestDomainBytes(server, http.MethodPut, controlapi.DomainRulesPath, unknownField)
	if err != nil {
		t.Fatal(err)
	}
	expectDomainError(t, "unknown field", status, body, http.StatusBadRequest, "domain.request_invalid")

	// Preview evaluates the configured policy without changing anything.
	preview := controlapi.RulePreviewRequest{APIVersion: controlapi.DomainAPIVersion, InboundID: "user-entry", Network: "tcp", Host: "ads.example.com", Port: 443}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRulePreviewPath, preview)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"matched":true`)) || !bytes.Contains(body, []byte(`"rule_id":"block-ads"`)) || !bytes.Contains(body, []byte(`"action":"block"`)) || !bytes.Contains(body, []byte(`"rule":{`)) {
		t.Fatalf("preview match=%d %s", status, body)
	}
	preview.Network = "udp"
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainRulePreviewPath, preview); status != http.StatusOK || !bytes.Contains(body, []byte(`"matched":false`)) {
		t.Fatalf("preview network miss=%d %s", status, body)
	}
	preview.Network = "icmp"
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainRulePreviewPath, preview)
	expectDomainError(t, "preview bad network", status, body, http.StatusBadRequest, "rule.preview_request_invalid")
	if read := loadTestConfig(t, path); read.Revision != 1 {
		t.Fatal("preview changed configuration")
	}

	// Stale revisions are refused; state and removal persist.
	stale := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(0, "92000000000000000000000000000008"), ID: "block-ads", Enabled: false}
	status, body = requestDomain(t, server, http.MethodPatch, controlapi.DomainRuleStatePath, stale)
	expectDomainError(t, "stale state", status, body, http.StatusConflict, "config.revision_conflict")
	stale.Revision, stale.RequestID = 1, "92000000000000000000000000000009"
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainRuleStatePath, stale); status != http.StatusOK {
		t.Fatalf("disable=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.Rules["block-ads"].Enabled || read.Revision != 2 {
		t.Fatal("disable not persisted")
	}
	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(2, "9200000000000000000000000000000a"), ID: "block-ads"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainRulesPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	remove.RequestID = "9200000000000000000000000000000b"
	remove.Revision = 3
	status, body = requestDomain(t, server, http.MethodDelete, controlapi.DomainRulesPath, remove)
	expectDomainError(t, "remove missing", status, body, http.StatusNotFound, "config.rule_unknown")
	if read := loadTestConfig(t, path); len(read.Rules) != 0 {
		t.Fatal("remove not persisted")
	}
	assertDomainNeverEnteredCLI(t, server)
}

// trafficTestTerminal is the remote node routes in the traffic tests end at.
func trafficTestTerminal(t *testing.T) string {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{82}, 32))
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return node.NodeID().String()
}

func trafficTestRoute(id, name, terminal string, networks ...string) configstore.RouteIntent {
	return configstore.RouteIntent{ID: id, Name: name, Enabled: true, TerminalNodeID: terminal, Networks: networks, Strategy: "selector",
		Paths: []configstore.RoutePath{{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}}}}
}
