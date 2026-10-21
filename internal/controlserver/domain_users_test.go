package controlserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestDomainUsersCRUDKeepsSecretsWriteOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	inbound := controlapi.InboundCreateRequest{
		DomainMutationRequest: domainMutationRequest(0, "91000000000000000000000000000001"),
		ID:                    "socks-users", Name: "SOCKS users", Protocol: "socks", Purpose: "user",
		Listen: "127.0.0.1:19011", ManagedUsers: true,
		Native: &controlapi.NativeInboundInput{Settings: json.RawMessage(`{"auth":"password","udp":false}`)},
	}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("managed inbound create=%d %s", status, body)
	}

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainUsersPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"credential_protocol":"socks"`)) || !bytes.Contains(body, []byte(`"credential_kind":"password"`)) {
		t.Fatalf("users catalog=%d %s", status, body)
	}

	secret := "first-user-secret-1"
	user := controlapi.UserInput{
		ID: "alice", Username: "alice", Enabled: true, InboundIDs: []string{"socks-users"},
		Credentials: map[string]controlapi.UserCredentialInput{"socks": {Enabled: true, Kind: "password", Secret: secret}},
	}
	put := controlapi.UserPutRequest{DomainMutationRequest: domainMutationRequest(1, "91000000000000000000000000000002"), Create: true, User: user}
	put.DryRun = true
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, put)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Users) != 0 {
		t.Fatal("dry run persisted user")
	}
	put.DryRun = false
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, put)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) {
		t.Fatalf("create=%d %s", status, body)
	}

	// Creating the same ID again is refused; replacing a missing one too.
	again := put
	again.Revision, again.RequestID = 2, "91000000000000000000000000000003"
	if status, _ := requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, again); status == http.StatusOK {
		t.Fatal("duplicate create accepted")
	}
	missing := controlapi.UserPutRequest{DomainMutationRequest: domainMutationRequest(2, "91000000000000000000000000000004"), User: controlapi.UserInput{ID: "bob", Username: "bob", InboundIDs: []string{}}}
	if status, _ := requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, missing); status == http.StatusOK {
		t.Fatal("replace of a missing user accepted")
	}

	// An edit that omits the secret keeps it; reads never show it.
	user.Comment = "edited"
	user.Credentials = map[string]controlapi.UserCredentialInput{"socks": {Enabled: true, Kind: "password"}}
	edit := controlapi.UserPutRequest{DomainMutationRequest: domainMutationRequest(2, "91000000000000000000000000000005"), User: user}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, edit); status != http.StatusOK {
		t.Fatalf("edit=%d %s", status, body)
	}
	read, err := configstore.Load(path)
	if err != nil || read.Users["alice"].Credentials["socks"].Secret != secret || read.Users["alice"].Comment != "edited" {
		t.Fatal("edit without secret lost the saved secret")
	}
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainUsersPath, nil)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) || !bytes.Contains(body, []byte(`"configured":true`)) {
		t.Fatalf("public read=%d %s", status, body)
	}

	// Stale revisions are refused.
	stale := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(1, "91000000000000000000000000000006"), ID: "alice", Enabled: false}
	if status, _ := requestDomain(t, server, http.MethodPatch, controlapi.DomainUserStatePath, stale); status != http.StatusConflict {
		t.Fatal("stale state change accepted")
	}
	stale.Revision, stale.RequestID = 3, "91000000000000000000000000000007"
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainUserStatePath, stale); status != http.StatusOK {
		t.Fatalf("disable=%d %s", status, body)
	}
	reset := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(4, "91000000000000000000000000000008"), ID: "alice"}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainUserResetPath, reset); status != http.StatusOK {
		t.Fatalf("reset=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); read.Users["alice"].TrafficResetGeneration != 5 || read.Users["alice"].Enabled {
		t.Fatal("state/reset not persisted")
	}
	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(5, "91000000000000000000000000000009"), ID: "alice"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainUsersPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Users) != 0 {
		t.Fatal("remove not persisted")
	}

	// The test server has no daemon runtime: runtime operations say so.
	runtime := controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainUserRuntimePath, runtime); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("user.runtime_required")) {
		t.Fatalf("runtime without daemon=%d %s", status, body)
	}
	kick := controlapi.UserKickRequest{DomainMutationRequest: domainMutationRequest(6, "9100000000000000000000000000000a"), ID: "alice"}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainUserKickPath, kick); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("user.runtime_required")) {
		t.Fatalf("kick without daemon=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}

func TestDomainUserShareRevealsOnlyOnExplicitRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	inbound := controlapi.InboundCreateRequest{
		DomainMutationRequest: domainMutationRequest(0, "92000000000000000000000000000001"),
		ID:                    "socks-users", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:19012", ManagedUsers: true,
		Native: &controlapi.NativeInboundInput{Settings: json.RawMessage(`{"auth":"password","udp":false}`)},
	}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("inbound=%d %s", status, body)
	}
	secret := "share-secret-value-1"
	put := controlapi.UserPutRequest{DomainMutationRequest: domainMutationRequest(1, "92000000000000000000000000000002"), Create: true, User: controlapi.UserInput{
		ID: "carol", Username: "carol", Enabled: true, InboundIDs: []string{"socks-users"},
		Credentials: map[string]controlapi.UserCredentialInput{"socks": {Enabled: true, Kind: "password", Secret: secret}},
	}}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, put); status != http.StatusOK {
		t.Fatalf("user=%d %s", status, body)
	}
	share := controlapi.UserShareRequest{APIVersion: controlapi.DomainAPIVersion, ID: "carol", InboundID: "socks-users", Host: "proxy.example", Port: 19012, Format: "url"}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainUserSharePath, share)
	if status != http.StatusOK || !bytes.Contains(body, []byte(secret)) || !bytes.Contains(body, []byte("proxy.example")) {
		t.Fatalf("share=%d %s", status, body)
	}
	share.InboundID = "missing"
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainUserSharePath, share); status != http.StatusConflict || bytes.Contains(body, []byte(secret)) {
		t.Fatalf("share of unassigned inbound=%d %s", status, body)
	}
	share.InboundID, share.Port = "socks-users", 0
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainUserSharePath, share); status != http.StatusBadRequest {
		t.Fatalf("share without port=%d", status)
	}
}
