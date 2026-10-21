package controlserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/route"
)

func TestDomainUDPEgressGrantIsSeparateCASPermission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, nodeEgressGrantDomainConfig(true)); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	udp := nodeEgressGrantPutRequest(0, "79000000000000000000000000000001")
	udp.Network = "udp"
	udp.AllowPorts = []controlapi.EgressPortRange{{From: 53, To: 53}}
	udp.DryRun = true
	status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeEgressGrantsPath, udp)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"network":"udp"`)) {
		t.Fatalf("UDP dry run=%d %s", status, body)
	}
	stored, err := configstore.Load(path)
	if err != nil || len(stored.NodeEgressGrants) != 1 || stored.Revision != 0 {
		t.Fatal("UDP dry run persisted authority")
	}
	udp.DryRun = false
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainNodeEgressGrantsPath, udp)
	if status != http.StatusOK {
		t.Fatalf("UDP put=%d %s", status, body)
	}
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainNodeEgressGrantsPath, nil)
	if status != http.StatusOK {
		t.Fatal("grant read failed")
	}
	var response controlapi.NodeEgressGrantsResponse
	if json.Unmarshal(body, &response) != nil || len(response.NodeEgressGrants) != 2 || response.NodeEgressGrants["node-a"].Network != "tcp" || response.NodeEgressGrants["node-a/udp"].Network != "udp" {
		t.Fatal("grant API did not preserve independent TCP/UDP records")
	}
	revoke := controlapi.NodeEgressGrantRevokeRequest{DomainMutationRequest: domainMutationRequest(0, "79000000000000000000000000000002"), SourceNodeID: "node-a", Network: "udp"}
	status, _ = requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeEgressGrantsPath, revoke)
	if status != http.StatusConflict {
		t.Fatal("stale UDP revoke bypassed CAS")
	}
	revoke.Revision = 1
	revoke.RequestID = "79000000000000000000000000000003"
	status, body = requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeEgressGrantsPath, revoke)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"network":"udp"`)) {
		t.Fatalf("UDP revoke=%d %s", status, body)
	}
	stored, err = configstore.Load(path)
	if err != nil || len(stored.NodeEgressGrants) != 1 || stored.NodeEgressGrants["node-a"].Network != "tcp" {
		t.Fatal("UDP revoke removed TCP")
	}
	udp.Revision = 2
	udp.RequestID = "79000000000000000000000000000004"
	status, _ = requestDomain(t, server, http.MethodPut, controlapi.DomainNodeEgressGrantsPath, udp)
	if status != http.StatusOK {
		t.Fatal("second UDP put failed")
	}
	revoke.Revision = 3
	revoke.RequestID = "79000000000000000000000000000005"
	revoke.Network = ""
	status, _ = requestDomain(t, server, http.MethodDelete, controlapi.DomainNodeEgressGrantsPath, revoke)
	if status != http.StatusOK {
		t.Fatal("all-network revoke failed")
	}
	stored, err = configstore.Load(path)
	if err != nil || len(stored.NodeEgressGrants) != 0 {
		t.Fatal("source revoke retained UDP or TCP")
	}
}

func TestDomainUDPGrantCollisionCannotOverwriteOpaqueSource(t *testing.T) {
	cfg := nodeEgressGrantDomainConfig(true)
	cfg.Peers = append(cfg.Peers, configstore.PeerConfig{Name: "opaque-suffix", NodeID: "node-a/udp", Direction: route.DirectionInbound})
	other := nodeEgressGrantConfigValue()
	other.SourceNodeID = "node-a/udp"
	cfg.NodeEgressGrants["node-a/udp"] = other
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	request := nodeEgressGrantPutRequest(0, "79000000000000000000000000000006")
	request.Network = "udp"
	status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainNodeEgressGrantsPath, request)
	if status != http.StatusConflict || !bytes.Contains(body, []byte(`"error_code":"config.node_egress_grant_key_collision"`)) {
		t.Fatalf("collision=%d %s", status, body)
	}
	stored, err := configstore.Load(path)
	if err != nil || stored.Revision != 0 || stored.NodeEgressGrants["node-a/udp"].SourceNodeID != "node-a/udp" || stored.NodeEgressGrants["node-a/udp"].Network != "tcp" {
		t.Fatal("collision changed another source permission")
	}
}

func TestDomainEgressNetworkCannotBeAmbiguouslyExpandedByJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, nodeEgressGrantDomainConfig(true)); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	for _, network := range []string{`"network":null`, `"network":"udp","network":""`} {
		raw := []byte(`{"api_version":1,"revision":0,"request_id":"79000000000000000000000000000007","source_node_id":"node-a",` + network + `}`)
		status, _, err := requestDomainBytes(server, http.MethodDelete, controlapi.DomainNodeEgressGrantsPath, raw)
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusBadRequest {
			t.Fatal("ambiguous network selection reached grant revocation")
		}
	}
	stored, err := configstore.Load(path)
	if err != nil || stored.Revision != 0 || len(stored.NodeEgressGrants) != 1 {
		t.Fatal("invalid network JSON changed authority")
	}
}

func TestRendrStatusAllowsPacketCapabilityWithoutChangingCarrierClaims(t *testing.T) {
	status := controlapi.RuntimeStatus{State: controlapi.RuntimeStateRunning, StreamFactory: "xray-stream", StreamCarrier: "unknown", MobilityMode: "redial_attach", PacketSupported: true, PacketMaxPayload: 32767}
	if err := validateRuntimeStatus("rendr", status); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*controlapi.RuntimeStatus){func(s *controlapi.RuntimeStatus) { s.EndpointOwned = true }, func(s *controlapi.RuntimeStatus) { s.StreamCarrier = "quic" }, func(s *controlapi.RuntimeStatus) { s.MobilityMode = "tcp_repair" }, func(s *controlapi.RuntimeStatus) { s.StreamFactory = "unvalidated" }} {
		invalid := status
		mutate(&invalid)
		if validateRuntimeStatus("rendr", invalid) == nil {
			t.Fatal("packet support weakened independent carrier invariant")
		}
	}
	for _, limit := range []int{0, -1, 32768, 65507} {
		invalid := status
		invalid.PacketMaxPayload = limit
		if validateRuntimeStatus("rendr", invalid) == nil {
			t.Fatal("unvalidated packet payload limit accepted")
		}
	}
	status.PacketSupported = false
	if validateRuntimeStatus("rendr", status) == nil {
		t.Fatal("unsupported packet mode retained a payload promise")
	}
	status.PacketMaxPayload = 0
	if err := validateRuntimeStatus("rendr", status); err != nil {
		t.Fatal("legacy TCP-only status rejected")
	}
}
