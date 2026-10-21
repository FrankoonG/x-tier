package controlserver

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/route"
)

func nodeSecurityDomainConfig(t *testing.T) configstore.Config {
	t.Helper()
	nodes := forwardingTestNodes(t)
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = nodes[0].NodeID().String(), nodes[0].Public().PublicKey
	cfg.Peers = []configstore.PeerConfig{{Name: "terminal", NodeID: nodes[1].NodeID().String(), Enabled: true, Direction: route.DirectionOutbound, RendrCapable: true, GatewayAddr: "127.0.0.1:22444", XrayProfileID: "carrier"}}
	cfg.XrayProfiles = map[string]configstore.XrayProfile{"carrier": {ID: "carrier", Kind: "vless", VLESS: &configstore.VLESSProfile{UUID: "11111111-1111-4111-8111-111111111111", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}}
	return cfg
}

func TestDomainNodeSecurityBindingsNeverDefaultRelayConsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, nodeSecurityDomainConfig(t)); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainNodeSecurityPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"bindings":[]`)) || !bytes.Contains(body, []byte(`"book_authorization_checked":false`)) {
		t.Fatalf("empty read=%d %s", status, body)
	}

	binding := controlapi.NodeSecurityBindingInput{Mode: configstore.NodeSecurityDirectV1, BookID: strings.Repeat("a", 64), PeerName: "terminal", RemoteInboundID: "remote-node", ExpectedRuntimeInstanceID: strings.Repeat("b", 32), Enabled: true, AllowRelay: true}
	put := controlapi.NodeSecurityPutRequest{DomainMutationRequest: domainMutationRequest(0, "c1000000000000000000000000000001"), Create: true, ID: "primary", Binding: binding}
	put.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"runtime_checked":false`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.NodeSecurity) != 0 {
		t.Fatal("dry run persisted a binding")
	}
	put.DryRun = false
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, put); status != http.StatusOK {
		t.Fatalf("create=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); !read.NodeSecurity["primary"].AllowRelay || read.NodeSecurity["primary"].Version != configstore.NodeSecurityVersion {
		t.Fatal("explicit relay consent was not stored")
	}

	again := put
	again.Revision, again.RequestID = 1, "c1000000000000000000000000000002"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, again); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.node_security_duplicate")) {
		t.Fatalf("duplicate create=%d %s", status, body)
	}
	missing := controlapi.NodeSecurityPutRequest{DomainMutationRequest: domainMutationRequest(1, "c1000000000000000000000000000003"), ID: "absent", Binding: binding}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, missing); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.node_security_unknown")) {
		t.Fatalf("replace missing=%d %s", status, body)
	}

	// A replace that omits allow_relay withdraws consent instead of inheriting it.
	binding.AllowRelay = false
	replace := controlapi.NodeSecurityPutRequest{DomainMutationRequest: domainMutationRequest(1, "c1000000000000000000000000000004"), ID: "primary", Binding: binding}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, replace)
	if status != http.StatusOK || bytes.Contains(body, []byte(`"allow_relay":true`)) {
		t.Fatalf("replace=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); read.NodeSecurity["primary"].AllowRelay {
		t.Fatal("relay consent survived a replace that omitted it")
	}

	// Validation is the configstore's: an inbound field on an outbound-only peer is refused.
	invalid := binding
	invalid.LocalInboundID = "node-entry"
	bad := controlapi.NodeSecurityPutRequest{DomainMutationRequest: domainMutationRequest(2, "c1000000000000000000000000000005"), ID: "primary", Binding: invalid}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeSecurityPath, bad); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.node_security_unused_direction")) {
		t.Fatalf("invalid binding=%d %s", status, body)
	}

	stale := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(1, "c1000000000000000000000000000006"), ID: "primary"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeSecurityPath, stale); status != http.StatusConflict || !bytes.Contains(body, []byte("config.revision_conflict")) {
		t.Fatalf("stale remove=%d %s", status, body)
	}

	runtime := controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainNodeSecurityStatusPath, runtime); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("node_security.runtime_required")) {
		t.Fatalf("status without daemon=%d %s", status, body)
	}

	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(2, "c1000000000000000000000000000007"), ID: "primary"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeSecurityPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	remove.Revision, remove.RequestID = 3, "c1000000000000000000000000000008"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeSecurityPath, remove); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.node_security_unknown")) {
		t.Fatalf("remove missing=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}
