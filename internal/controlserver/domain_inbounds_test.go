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

func TestDomainInboundIDsCRUDCASAndOpaqueNativeEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)
	secret := "private-native-password"
	settings := json.RawMessage(`{"auth":"password","accounts":[{"user":"operator","pass":"` + secret + `"}],"udp":false}`)
	request := controlapi.InboundCreateRequest{DomainMutationRequest: domainMutationRequest(0, "90000000000000000000000000000101"), ID: "one", Name: "First", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:19001", Native: &controlapi.NativeInboundInput{Settings: settings}}
	request.DryRun = true
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) {
		t.Fatalf("dry run status=%d body=%s", status, body)
	}
	read, err := configstore.Load(path)
	if err != nil || len(read.NodeInbound) != 0 || read.Revision != 0 {
		t.Fatal("dry run persisted inbound")
	}
	request.DryRun = false
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) {
		t.Fatal("create failed or exposed secret")
	}
	replayedStatus, replayedBody := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, request)
	if replayedStatus != status || !bytes.Equal(replayedBody, body) {
		t.Fatal("create replay changed response")
	}
	request.ID = "two"
	request.Listen = "127.0.0.1:19002"
	request.Revision = 1
	request.RequestID = "90000000000000000000000000000102"
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK {
		t.Fatalf("second protocol instance=%d %s", status, body)
	}
	name := "Renamed"
	patch := controlapi.InboundUpdateRequest{DomainMutationRequest: domainMutationRequest(1, "90000000000000000000000000000103"), ID: "one", Name: &name}
	status, _ = requestDomain(t, server, http.MethodPatch, controlapi.DomainInboundsPath, patch)
	if status != http.StatusConflict {
		t.Fatal("stale inbound update accepted")
	}
	patch.Revision = 2
	patch.RequestID = "90000000000000000000000000000104"
	patch.Native = &controlapi.NativeInboundInput{Sniffing: json.RawMessage(`{}`)}
	status, body = requestDomain(t, server, http.MethodPatch, controlapi.DomainInboundsPath, patch)
	if status != http.StatusOK || bytes.Contains(body, []byte(secret)) {
		t.Fatalf("edit=%d %s", status, body)
	}
	read, err = configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	in, _, ok := configstore.FindInbound(read.NodeInbound, "one")
	var actualSettings, wantedSettings bytes.Buffer
	_ = json.Compact(&actualSettings, in.Native.Settings)
	_ = json.Compact(&wantedSettings, settings)
	var actualSniffing bytes.Buffer
	_ = json.Compact(&actualSniffing, in.Native.Sniffing)
	if !ok || !bytes.Equal(actualSettings.Bytes(), wantedSettings.Bytes()) || actualSniffing.String() != "{}" {
		t.Fatal("partial edit erased native credentials")
	}
	for _, route := range []string{controlapi.DomainInboundsPath, controlapi.DomainLocalPath} {
		status, body = requestDomain(t, server, http.MethodGet, route, nil)
		if status != http.StatusOK || bytes.Contains(body, []byte(secret)) || bytes.Contains(body, []byte(`"accounts"`)) {
			t.Fatalf("public read leaked native settings: %d %s", status, body)
		}
	}
	status, body = requestDomain(t, server, http.MethodDelete, controlapi.DomainInboundsPath, controlapi.InboundRemoveRequest{DomainMutationRequest: domainMutationRequest(3, "90000000000000000000000000000105"), ID: "one"})
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"removed":"one"`)) {
		t.Fatal("remove failed")
	}
	read, _ = configstore.Load(path)
	if len(read.NodeInbound) != 1 || configstore.EffectiveInboundID(read.NodeInbound[0]) != "two" {
		t.Fatal("remove targeted wrong same-protocol inbound")
	}
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainInboundProtocolsPath, nil)
	if status != http.StatusOK {
		t.Fatalf("catalog=%d %s", status, body)
	}
	var catalog struct {
		Protocols []json.RawMessage `json:"protocols"`
	}
	if json.Unmarshal(body, &catalog) != nil || len(catalog.Protocols) != 12 {
		t.Fatal("catalog missing pinned protocol registry")
	}
	assertDomainNeverEnteredCLI(t, server)
}

func TestDomainInboundRejectsNullDuplicateAndRawSecretErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	for index, fields := range []string{`"id":"one","id":"two"`, `"id":"one","native":null`, `"id":"one","native":{"settings":null}`, `"id":"one","native":{"settings":{"auth":"password","auth":"noauth"}}`} {
		body := []byte(fmt.Sprintf(`{"api_version":1,"revision":0,"request_id":"%032x","dry_run":true,"protocol":"socks","purpose":"user","listen":"127.0.0.1:19001",%s}`, index+1, fields))
		status, result, err := requestDomainBytes(server, http.MethodPost, controlapi.DomainInboundsPath, body)
		if err != nil {
			t.Fatal(err)
		}
		if status == http.StatusOK {
			t.Fatalf("ambiguous request accepted: %s", result)
		}
	}
}
