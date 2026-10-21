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
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// startStoreTrafficServer serves cfg from a protected state store, as the
// daemon does; geodata only exists there.
func startStoreTrafficServer(t *testing.T, cfg configstore.Config, prepare func(*statestore.Store) configstore.Config) (*Server, *statestore.Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	canonical, err := configstore.CanonicalPath(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(canonical)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if prepare != nil {
		cfg = prepare(store)
	}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := StartOwnedStore(ctx, "127.0.0.1:0", store, canonical)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	forbidDomainCLIExecution(server)
	return server, store
}

func requestStoreDomain(t *testing.T, server *Server, store *statestore.Store, method, path string, payload any) (int, []byte) {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			t.Fatal(err)
		}
	}
	token, err := controlapi.ReadStoreToken(store, statestore.ControlToken)
	if err != nil {
		t.Fatal(err)
	}
	status, response, err := controlapi.AuthenticatedRequestTokenContext(context.Background(), server.Addr(), token, method, path, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, response
}

func loadStoreConfig(t *testing.T, store *statestore.Store) configstore.Config {
	t.Helper()
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestDomainGeodataListUnbindAndReferences(t *testing.T) {
	var digest string
	server, store := startStoreTrafficServer(t, trafficTestConfig(t), func(store *statestore.Store) configstore.Config {
		manager, err := geoassets.New(store)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "BLOCKED", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "blocked.test"}}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := configstore.WithStoreLock(store, func() error {
			meta, err := manager.Stage(context.Background(), "sites.dat", "geosite", raw)
			digest = meta.Digest
			return err
		}); err != nil {
			t.Fatal(err)
		}
		cfg := trafficTestConfig(t)
		cfg.GeoData = map[string]string{"sites.dat": digest}
		cfg.Rules = map[string]configstore.RoutingRule{"geo-block": {Version: configstore.RoutingRuleVersion, ID: "geo-block", Name: "Geo block", Enabled: true, Type: "domain", Targets: []string{"ext:sites.dat:BLOCKED", "full:other.test"}, Action: "block"}}
		return cfg
	})

	status, body := requestStoreDomain(t, server, store, http.MethodGet, controlapi.DomainGeodataPath, nil)
	want := `"bindings":[{"name":"sites.dat","digest":"` + digest + `","available":true,"kind":"geosite"`
	if status != http.StatusOK || !bytes.Contains(body, []byte(want)) || !bytes.Contains(body, []byte(`"references":[{"rule_id":"geo-block","enabled":true,"target":"ext:sites.dat:BLOCKED"}]`)) || !bytes.Contains(body, []byte(`"inventory_available":true`)) || !bytes.Contains(body, []byte(`"bound_names":["sites.dat"]`)) {
		t.Fatalf("geodata read=%d %s", status, body)
	}
	assertNoCLIEnvelope(t, body)

	// Rule preview reads the bound geodata through the protected inventory.
	preview := controlapi.RulePreviewRequest{APIVersion: controlapi.DomainAPIVersion, InboundID: "user-entry", Network: "tcp", Host: "blocked.test", Port: 443}
	if status, body := requestStoreDomain(t, server, store, http.MethodPost, controlapi.DomainRulePreviewPath, preview); status != http.StatusOK || !bytes.Contains(body, []byte(`"rule_id":"geo-block"`)) {
		t.Fatalf("geodata preview=%d %s", status, body)
	}

	// A referenced name cannot be unbound; an unknown one is reported as such.
	unbind := controlapi.GeodataUnbindRequest{DomainMutationRequest: domainMutationRequest(0, "94000000000000000000000000000001"), Name: "sites.dat"}
	status, body = requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unbind)
	expectDomainError(t, "unbind in use", status, body, http.StatusUnprocessableEntity, "config.geodata_in_use")
	unknown := controlapi.GeodataUnbindRequest{DomainMutationRequest: domainMutationRequest(0, "94000000000000000000000000000002"), Name: "absent.dat"}
	status, body = requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unknown)
	expectDomainError(t, "unbind unknown", status, body, http.StatusNotFound, "config.geodata_unknown")

	// A disabled reference still blocks: enabling it later would fail.
	disable := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(0, "94000000000000000000000000000003"), ID: "geo-block"}
	if status, body := requestStoreDomain(t, server, store, http.MethodPatch, controlapi.DomainRuleStatePath, disable); status != http.StatusOK {
		t.Fatalf("disable rule=%d %s", status, body)
	}
	unbind.Revision, unbind.RequestID = 1, "94000000000000000000000000000004"
	status, body = requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unbind)
	expectDomainError(t, "unbind disabled reference", status, body, http.StatusUnprocessableEntity, "config.geodata_in_use")
	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(1, "94000000000000000000000000000005"), ID: "geo-block"}
	if status, body := requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainRulesPath, remove); status != http.StatusOK {
		t.Fatalf("remove rule=%d %s", status, body)
	}

	// Stale, dry-run, then the real unbind.
	unbind.Revision, unbind.RequestID = 1, "94000000000000000000000000000006"
	status, body = requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unbind)
	expectDomainError(t, "stale unbind", status, body, http.StatusConflict, "config.revision_conflict")
	unbind.Revision, unbind.RequestID, unbind.DryRun = 2, "94000000000000000000000000000007", true
	if status, body := requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unbind); status != http.StatusOK {
		t.Fatalf("dry-run unbind=%d %s", status, body)
	}
	if read := loadStoreConfig(t, store); read.GeoData["sites.dat"] != digest || read.Revision != 2 {
		t.Fatal("dry-run unbind persisted")
	}
	unbind.DryRun, unbind.RequestID = false, "94000000000000000000000000000008"
	if status, body := requestStoreDomain(t, server, store, http.MethodDelete, controlapi.DomainGeodataPath, unbind); status != http.StatusOK {
		t.Fatalf("unbind=%d %s", status, body)
	}
	if read := loadStoreConfig(t, store); len(read.GeoData) != 0 {
		t.Fatal("unbind not persisted")
	}
	// The content stays in the inventory, now unbound, until an explicit prune.
	status, body = requestStoreDomain(t, server, store, http.MethodGet, controlapi.DomainGeodataPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"bindings":[]`)) || !bytes.Contains(body, []byte(`"bound_names":[]`)) {
		t.Fatalf("geodata after unbind=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}

func TestDomainGeodataWithoutProtectedStoreReportsBindingsOnly(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.GeoData = map[string]string{"sites.dat": "0000000000000000000000000000000000000000000000000000000000000001"}
	server, _ := startTrafficTestServer(t, cfg)
	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainGeodataPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"inventory_available":false`)) || !bytes.Contains(body, []byte(`"available":false`)) || !bytes.Contains(body, []byte(`"blobs":[]`)) {
		t.Fatalf("file-mode geodata=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}
