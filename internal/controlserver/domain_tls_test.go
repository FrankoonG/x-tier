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
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestDomainTLSProfileAndInboundRoundTripRedactsPrivateMaterial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsurePanelTLS([]string{"localhost"}, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := configstore.SaveStore(store, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server, err := StartOwnedStore(context.Background(), "127.0.0.1:0", store, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	token, err := controlapi.ReadStoreToken(store, statestore.ControlToken)
	if err != nil {
		t.Fatal(err)
	}
	const credential = "11475b18-29fd-424d-aa17-1fe12f13f7ee"
	request := func(method, path string, payload any) (int, []byte) {
		t.Helper()
		var encoded []byte
		var err error
		if payload != nil {
			encoded, err = json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
		}
		status, body, err := controlapi.AuthenticatedRequestTokenContext(context.Background(), server.Addr(), token, method, path, encoded)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{credential, "PRIVATE KEY", "BEGIN CERTIFICATE"} {
			if bytes.Contains(body, []byte(forbidden)) {
				t.Fatal("TLS domain response exposed private configuration material")
			}
		}
		return status, body
	}
	profile := controlapi.XrayProfilePutRequest{
		DomainMutationRequest: domainMutationRequest(0, "71000000000000000000000000000001"),
		ID:                    "node", Kind: "vless", Credential: credential, Transport: "tcp", Security: "tls", ServerName: "localhost", CACertificateID: "panel-default",
	}
	profile.DryRun = true
	status, body := request(http.MethodPut, controlapi.DomainXrayProfilesPath, profile)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"security":"tls"`)) || !bytes.Contains(body, []byte(`"ca_certificate_id":"panel-default"`)) {
		t.Fatalf("TLS profile preview status=%d", status)
	}
	current, err := configstore.LoadStoreExisting(store)
	if err != nil || current.Revision != 0 {
		t.Fatal("TLS preview published a configuration")
	}
	profile.DryRun = false
	if status, _ := request(http.MethodPut, controlapi.DomainXrayProfilesPath, profile); status != http.StatusOK {
		t.Fatalf("TLS profile apply=%d", status)
	}
	if status, body := request(http.MethodGet, controlapi.DomainXrayProfilesPath, nil); status != http.StatusOK || !bytes.Contains(body, []byte(`"server_name":"localhost"`)) {
		t.Fatalf("TLS profile read=%d", status)
	}
	listen, certificate := "0.0.0.0:2443", "panel-default"
	inbound := controlapi.InboundPutRequest{DomainMutationRequest: domainMutationRequest(1, "71000000000000000000000000000002"), Kind: "node-vless", Listen: &listen, CertificateID: &certificate}
	if status, _ := request(http.MethodPut, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("TLS inbound apply=%d", status)
	}
	state := controlapi.InboundStateRequest{DomainMutationRequest: domainMutationRequest(2, "71000000000000000000000000000003"), Kind: "node-vless", Enabled: false, Reason: "maintenance"}
	if status, _ := request(http.MethodPatch, controlapi.DomainInboundStatePath, state); status != http.StatusOK {
		t.Fatalf("TLS inbound disable=%d", status)
	}
	listen = "127.0.0.1:2444"
	inbound.DomainMutationRequest = domainMutationRequest(3, "71000000000000000000000000000004")
	inbound.CertificateID = nil
	if status, _ := request(http.MethodPut, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("TLS inbound partial update=%d", status)
	}
	current, err = configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	if current.NodeInbound[0].CertificateID != certificate || current.NodeInbound[0].Enabled || current.NodeInbound[0].DisabledCause != "maintenance" {
		t.Fatal("omitted TLS binding or listener state was not preserved")
	}
	inbound.DomainMutationRequest = domainMutationRequest(4, "71000000000000000000000000000005")
	empty := ""
	inbound.CertificateID = &empty
	if status, _ := request(http.MethodPut, controlapi.DomainInboundsPath, inbound); status != http.StatusOK {
		t.Fatalf("explicit TLS unbind=%d", status)
	}
	current, err = configstore.LoadStoreExisting(store)
	if err != nil || current.NodeInbound[0].CertificateID != "" {
		t.Fatal("explicit empty certificate did not remove TLS binding")
	}
	inbound.DomainMutationRequest = domainMutationRequest(5, "71000000000000000000000000000006")
	missing := "missing"
	inbound.CertificateID = &missing
	if status, _ := request(http.MethodPut, controlapi.DomainInboundsPath, inbound); status == http.StatusOK {
		t.Fatal("missing certificate reference was accepted")
	}
	current, err = configstore.LoadStoreExisting(store)
	if err != nil || current.Revision != 5 {
		t.Fatal("missing certificate changed the configuration")
	}
	if status, _ := request(http.MethodPut, controlapi.DomainXrayProfilesPath, map[string]any{"api_version": 1, "revision": 5, "dry_run": true, "request_id": "71000000000000000000000000000007", "id": "unsafe", "kind": "vless", "credential": credential, "transport": "tcp", "security": "tls", "server_name": "localhost", "allow_insecure": true}); status != http.StatusBadRequest {
		t.Fatalf("unknown skip-verification option=%d", status)
	}
}
