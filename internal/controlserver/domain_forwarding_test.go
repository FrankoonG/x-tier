package controlserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func forwardingTestNodes(t *testing.T) []*identity.Identity {
	t.Helper()
	nodes := make([]*identity.Identity, 3)
	for i := range nodes {
		seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{byte(0x41 + i)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		nodes[i], err = identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
	}
	return nodes
}

func forwardingTestIntent(t *testing.T, nodes []*identity.Identity, id string) json.RawMessage {
	t.Helper()
	hops := []identity.NodeID{nodes[0].NodeID(), nodes[1].NodeID(), nodes[2].NodeID()}
	spec := forwarding.Spec{ID: id, BookID: strings.Repeat("a", 64), Origin: hops[0], Forward: hops[1], TargetNode: hops[2], OrderedHops: hops, ManifestDigest: strings.Repeat("b", 64), CheckpointDigest: strings.Repeat("c", 64), AuthorizationRevision: 1, TargetInboundID: "node-entry", TargetLocatorID: "direct-one", Protocol: forwarding.TCP, Listen: netip.MustParseAddrPort("127.0.0.1:34101"), Target: netip.MustParseAddrPort("127.0.0.1:34102"), SourceIP: netip.MustParseAddr("127.0.0.1"), Ingress: forwarding.IngressFilter{Prefix: netip.MustParsePrefix("127.0.0.1/32")}, ExpiresAt: time.Now().UTC().Add(time.Minute), Limits: forwarding.Limits{MaxBytes: 1 << 20, ByteRate: 1 << 20, PacketRate: 1000, OpenRate: 10, MaxFlows: 4, IdleTimeout: 5 * time.Second, MaxDatagram: 1200, AmplificationFactor: 1}}
	raw, err := json.Marshal(configstore.ForwardIntent{Enabled: true, Spec: spec, Manifest: json.RawMessage(`{"mode":"origin-signed","hop_index":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDomainForwardingIntentsAreStoredVerbatimWithCASAndCreateReplace(t *testing.T) {
	nodes := forwardingTestNodes(t)
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = nodes[1].NodeID().String(), nodes[1].Public().PublicKey
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainForwardingPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"intents":[]`)) {
		t.Fatalf("empty read=%d %s", status, body)
	}

	intent := forwardingTestIntent(t, nodes, "lease-one")
	put := controlapi.ForwardIntentPutRequest{DomainMutationRequest: domainMutationRequest(0, "b1000000000000000000000000000001"), Create: true, ID: "lease-one", Intent: intent}
	put.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"signature_checked":false`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Forwarding) != 0 {
		t.Fatal("dry run persisted an intent")
	}
	put.DryRun = false
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, put); status != http.StatusOK {
		t.Fatalf("create=%d %s", status, body)
	}
	read, _ := configstore.Load(path)
	if stored, ok := read.Forwarding["lease-one"]; !ok || !stored.Enabled || !bytes.Contains(stored.Manifest, []byte("origin-signed")) {
		t.Fatal("intent not stored verbatim")
	}

	again := put
	again.Revision, again.RequestID = 1, "b1000000000000000000000000000002"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, again); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.forward_duplicate")) {
		t.Fatalf("duplicate create=%d %s", status, body)
	}
	missing := controlapi.ForwardIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "b1000000000000000000000000000003"), ID: "lease-two", Intent: forwardingTestIntent(t, nodes, "lease-two")}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, missing); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.forward_unknown")) {
		t.Fatalf("replace missing=%d %s", status, body)
	}

	// The intent document is decoded as strictly as the CLI's file.
	mismatch := controlapi.ForwardIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "b1000000000000000000000000000004"), Create: true, ID: "other", Intent: intent}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, mismatch); status != http.StatusBadRequest || !bytes.Contains(body, []byte("forwarding.intent_invalid")) {
		t.Fatalf("id mismatch=%d %s", status, body)
	}
	unknown := mismatch
	unknown.ID, unknown.RequestID = "lease-one", "b1000000000000000000000000000005"
	unknown.Intent = json.RawMessage(strings.Replace(string(intent), `"enabled":true`, `"enabled":true,"private-extra":"must-not-echo"`, 1))
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, unknown); status != http.StatusBadRequest || bytes.Contains(body, []byte("must-not-echo")) {
		t.Fatalf("unknown intent field=%d %s", status, body)
	}
	// An intent for another forwarding node fails configuration validation.
	foreign := controlapi.ForwardIntentPutRequest{DomainMutationRequest: domainMutationRequest(1, "b1000000000000000000000000000006"), Create: true, ID: "foreign", Intent: forwardingTestIntent(t, []*identity.Identity{nodes[1], nodes[0], nodes[2]}, "foreign")}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainForwardingPath, foreign); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.forward_invalid")) {
		t.Fatalf("foreign intent=%d %s", status, body)
	}

	state := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(0, "b1000000000000000000000000000007"), ID: "lease-one", Enabled: false}
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainForwardingStatePath, state); status != http.StatusConflict || !bytes.Contains(body, []byte("config.revision_conflict")) {
		t.Fatalf("stale state=%d %s", status, body)
	}
	state.Revision, state.RequestID = 1, "b1000000000000000000000000000008"
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainForwardingStatePath, state); status != http.StatusOK {
		t.Fatalf("disable=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); read.Forwarding["lease-one"].Enabled {
		t.Fatal("disable not persisted")
	}

	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainForwardingStatusPath, controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion})
	if status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("forwarding.runtime_required")) {
		t.Fatalf("status without daemon=%d %s", status, body)
	}

	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(2, "b1000000000000000000000000000009"), ID: "lease-one"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainForwardingPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	remove.Revision, remove.RequestID = 3, "b100000000000000000000000000000a"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainForwardingPath, remove); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.forward_unknown")) {
		t.Fatalf("remove missing=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Forwarding) != 0 || read.Revision != 3 {
		t.Fatal("remove not persisted")
	}
	assertDomainNeverEnteredCLI(t, server)
}
