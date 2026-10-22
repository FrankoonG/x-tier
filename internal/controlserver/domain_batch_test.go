package controlserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func batchOperation(t *testing.T, method, path string, body any) controlapi.DomainBatchOperation {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return controlapi.DomainBatchOperation{Method: method, Path: path, Body: raw}
}

func TestDomainBatchAppliesItemOperationsAsOneChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	inbound := controlapi.InboundCreateRequest{
		DomainMutationRequest: domainMutationRequest(0, "92000000000000000000000000000001"),
		ID:                    "socks-users", Name: "SOCKS users", Protocol: "socks", Purpose: "user",
		Listen: "127.0.0.1:19012", ManagedUsers: true,
		Native: &controlapi.NativeInboundInput{Settings: json.RawMessage(`{"auth":"password","udp":false}`)},
	}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("inbound create=%d %s", status, body)
	}
	for index, name := range []string{"alice", "bob", "carol"} {
		put := controlapi.UserPutRequest{
			DomainMutationRequest: domainMutationRequest(int64(index+1), fmt.Sprintf("9200000000000000000000000000001%d", index)),
			Create:                true,
			User: controlapi.UserInput{
				ID: name, Username: name, Enabled: true, InboundIDs: []string{"socks-users"},
				Credentials: map[string]controlapi.UserCredentialInput{"socks": {Enabled: true, Kind: "password", Secret: name + "-secret-1"}},
			},
		}
		if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainUsersPath, put); status != http.StatusOK {
			t.Fatalf("create %s=%d %s", name, status, body)
		}
	}
	const revision = 4

	disable := func(id string) controlapi.DomainBatchOperation {
		return batchOperation(t, http.MethodPatch, controlapi.DomainUserStatePath, controlapi.DomainStateRequest{ID: id, Enabled: false})
	}
	remove := func(id string) controlapi.DomainBatchOperation {
		return batchOperation(t, http.MethodDelete, controlapi.DomainUsersPath, controlapi.DomainIDMutationRequest{ID: id})
	}
	batch := func(rev int64, request string, operations ...controlapi.DomainBatchOperation) controlapi.DomainBatchRequest {
		return controlapi.DomainBatchRequest{DomainMutationRequest: domainMutationRequest(rev, request), Operations: operations}
	}
	unchanged := func(context string) {
		t.Helper()
		read, err := configstore.Load(path)
		if err != nil || read.Revision != revision || len(read.Users) != 3 || !read.Users["alice"].Enabled || !read.Users["bob"].Enabled {
			t.Fatalf("%s changed the configuration", context)
		}
	}

	// A dry run previews every operation and changes nothing.
	preview := batch(revision, "92000000000000000000000000000020", disable("alice"), remove("bob"))
	preview.DryRun = true
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, preview)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"action":"batch"`)) || !bytes.Contains(body, []byte(`"user-remove"`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	unchanged("dry run")

	// A stale revision is refused like any single change.
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision-1, "92000000000000000000000000000021", disable("alice"))); status != http.StatusConflict {
		t.Fatalf("stale batch=%d", status)
	}
	unchanged("stale batch")

	// Operations outside the allowlist are refused before anything runs.
	create := batchOperation(t, http.MethodPut, controlapi.DomainUsersPath, controlapi.UserPutRequest{Create: true, User: controlapi.UserInput{ID: "dave", Username: "dave", InboundIDs: []string{}}})
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000022", disable("alice"), create))
	if status != http.StatusBadRequest || !bytes.Contains(body, []byte("domain.request_batch_unsupported")) {
		t.Fatalf("unsupported operation=%d %s", status, body)
	}
	nested := batchOperation(t, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "", disable("alice")))
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000023", nested)); status != http.StatusBadRequest {
		t.Fatal("nested batch accepted")
	}
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000024")); status != http.StatusBadRequest {
		t.Fatal("empty batch accepted")
	}
	tooMany := make([]controlapi.DomainBatchOperation, controlapi.MaxDomainBatchOperations+1)
	for index := range tooMany {
		tooMany[index] = disable("alice")
	}
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000025", tooMany...)); status != http.StatusBadRequest {
		t.Fatal("oversized batch accepted")
	}
	unchanged("refused batches")

	// One failing operation fails the batch and names it; nothing is applied.
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000026", disable("alice"), remove("nobody")))
	if status == http.StatusOK || !bytes.Contains(body, []byte(`"operation":2`)) || !bytes.Contains(body, []byte("config.user_unknown")) {
		t.Fatalf("failing operation=%d %s", status, body)
	}
	unchanged("failed batch")

	// The batch applies as one revision.
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainBatchPath, batch(revision, "92000000000000000000000000000027", disable("alice"), remove("bob")))
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"after_revision":5`)) {
		t.Fatalf("batch=%d %s", status, body)
	}
	read, err := configstore.Load(path)
	if err != nil || read.Revision != revision+1 || read.Users["alice"].Enabled {
		t.Fatal("batch not applied as one revision")
	}
	if _, ok := read.Users["bob"]; ok || !read.Users["carol"].Enabled {
		t.Fatal("batch applied the wrong operations")
	}
	assertDomainNeverEnteredCLI(t, server)
}
