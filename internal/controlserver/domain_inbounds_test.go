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
	if err != nil || len(read.Inbounds) != 0 || read.Revision != 0 {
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
	in, _, ok := configstore.FindInbound(read.Inbounds, "one")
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
	if len(read.Inbounds) != 1 || configstore.EffectiveInboundID(read.Inbounds[0]) != "two" {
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

// A public VLESS+REALITY node inbound written with only its transport and
// camouflage target is given its own REALITY key and short ID (11 §8.2,
// 14 WP2.4); an edit that cannot resend the key keeps it, and no response
// carries it.
func TestDomainNodeInboundGetsItsOwnREALITYMaterial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)
	stream := json.RawMessage(`{"network":"tcp","security":"reality","realitySettings":{"target":"www.example.com:443"}}`)
	request := controlapi.InboundCreateRequest{DomainMutationRequest: domainMutationRequest(0, "90000000000000000000000000000201"), ID: "node-in", Name: "node-in", Protocol: "vless", Purpose: "node", Listen: "203.0.113.5:8443",
		Native: &controlapi.NativeInboundInput{Settings: json.RawMessage(`{"decryption":"none"}`), StreamSettings: stream}}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK {
		t.Fatalf("create=%d %s", status, body)
	}
	material := func() (string, []string) {
		t.Helper()
		read, err := configstore.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		in, _, ok := configstore.FindInbound(read.Inbounds, "node-in")
		if !ok {
			t.Fatal("inbound missing")
		}
		var block struct {
			Reality struct {
				PrivateKey  string   `json:"privateKey"`
				ShortIDs    []string `json:"shortIds"`
				ServerNames []string `json:"serverNames"`
			} `json:"realitySettings"`
		}
		if json.Unmarshal(in.Native.StreamSettings, &block) != nil || block.Reality.PrivateKey == "" || len(block.Reality.ShortIDs) != 1 || len(block.Reality.ServerNames) != 1 {
			t.Fatalf("REALITY material was not provisioned")
		}
		return block.Reality.PrivateKey, block.Reality.ShortIDs
	}
	key, ids := material()
	if bytes.Contains(body, []byte(key)) {
		t.Fatal("the create response carries the REALITY private key")
	}
	patch := controlapi.InboundUpdateRequest{DomainMutationRequest: domainMutationRequest(1, "90000000000000000000000000000202"), ID: "node-in",
		Native: &controlapi.NativeInboundInput{StreamSettings: json.RawMessage(`{"network":"tcp","security":"reality","realitySettings":{}}`)}}
	status, body = requestDomain(t, server, http.MethodPatch, controlapi.DomainInboundsPath, patch)
	if status != http.StatusOK || bytes.Contains(body, []byte(key)) {
		t.Fatalf("edit=%d %s", status, body)
	}
	if after, afterIDs := material(); after != key || afterIDs[0] != ids[0] {
		t.Fatal("an edit without the key replaced the inbound's REALITY identity")
	}
	for _, route := range []string{controlapi.DomainInboundsPath, controlapi.DomainLocalPath} {
		status, body = requestDomain(t, server, http.MethodGet, route, nil)
		if status != http.StatusOK || bytes.Contains(body, []byte(key)) {
			t.Fatalf("public read leaked the REALITY key: %d", status)
		}
	}
	missing := request
	missing.ID, missing.Listen, missing.RequestID, missing.Revision = "node-two", "203.0.113.5:8444", "90000000000000000000000000000203", 2
	missing.Native = &controlapi.NativeInboundInput{StreamSettings: json.RawMessage(`{"network":"tcp","security":"reality"}`)}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainInboundsPath, missing)
	if status == http.StatusOK || !bytes.Contains(body, []byte("config.inbound_reality_target_required")) {
		t.Fatalf("REALITY without a target=%d %s", status, body)
	}
}

// A Trojan+TLS both inbound written through the API without a certificate
// gets one generated for it alone (11 §8.2), stored in the certificate
// inventory before the configuration commits; a dry run stores nothing and
// no response carries the private key.
func TestDomainBothInboundGetsItsOwnCertificate(t *testing.T) {
	server, store := startStoreTrafficServer(t, configstore.DefaultConfig(), nil)
	request := controlapi.InboundCreateRequest{DomainMutationRequest: domainMutationRequest(0, "90000000000000000000000000000301"), ID: "both-in", Name: "both-in", Protocol: "trojan", Purpose: "both", Listen: "203.0.113.5:8444", ManagedUsers: true,
		Native: &controlapi.NativeInboundInput{Settings: json.RawMessage(`{}`), StreamSettings: json.RawMessage(`{"network":"tcp","security":"tls"}`)}}
	request.DryRun = true
	status, body := requestStoreDomain(t, server, store, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK || bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if inventory, err := store.ReadTLSInventory(); err != nil || inventory != nil {
		t.Fatal("a dry run stored a certificate")
	}
	request.DryRun = false
	status, body = requestStoreDomain(t, server, store, http.MethodPost, controlapi.DomainInboundsPath, request)
	if status != http.StatusOK || bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Fatalf("create=%d %s", status, body)
	}
	cfg, err := configstore.LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	in, _, ok := configstore.FindInbound(cfg.Inbounds, "both-in")
	if !ok || in.CertificateID == "" {
		t.Fatal("no certificate was generated for the both inbound")
	}
	if _, _, err := store.LoadCertificate(in.CertificateID); err != nil {
		t.Fatalf("generated certificate is not in the inventory: %v", err)
	}
	// A refused mutation leaves no certificate behind.
	refused := request
	refused.ID, refused.RequestID, refused.Revision = "both-two", "90000000000000000000000000000302", 1
	// refused keeps both-in's listen address, which validation refuses.
	status, _ = requestStoreDomain(t, server, store, http.MethodPost, controlapi.DomainInboundsPath, refused)
	if status == http.StatusOK {
		t.Fatal("a conflicting listener was accepted")
	}
	if inventory, _ := store.ReadTLSInventory(); inventory == nil || len(inventory.Certificates) != 1 {
		t.Fatal("a refused mutation stored a certificate")
	}
}
