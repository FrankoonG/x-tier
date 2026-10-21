package controlserver

import (
	"bytes"
	"net/http"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestDomainVPNCRUDKeepsPSKWriteOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainVPNPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"services":[]`)) || !bytes.Contains(body, []byte(`"runtime_checked":false`)) {
		t.Fatalf("empty vpn read=%d %s", status, body)
	}

	const psk = "l2tp-shared-secret-1"
	service := controlapi.VPNServiceInput{
		ID: "office-l2tp", Protocol: "l2tp", Listen: "192.0.2.10", Pool: "10.70.0.1/24",
		LocalID: "vpn.example.test", Auth: "mschapv2", PSK: psk, Users: []controlapi.VPNUserBindingInput{},
	}
	put := controlapi.VPNPutRequest{DomainMutationRequest: domainMutationRequest(0, "a1000000000000000000000000000001"), Create: true, Service: service}
	put.DryRun = true
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, put)
	if status != http.StatusOK || bytes.Contains(body, []byte(psk)) || !bytes.Contains(body, []byte(`"dry_run":true`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.VPN) != 0 || read.Revision != 0 {
		t.Fatal("dry run persisted a VPN service")
	}
	put.DryRun = false
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, put)
	if status != http.StatusOK || bytes.Contains(body, []byte(psk)) || !bytes.Contains(body, []byte(`"psk_configured":true`)) {
		t.Fatalf("create=%d %s", status, body)
	}

	// Create never overwrites; replace never creates.
	again := put
	again.Revision, again.RequestID = 1, "a1000000000000000000000000000002"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, again); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.vpn_duplicate")) {
		t.Fatalf("duplicate create=%d %s", status, body)
	}
	missing := controlapi.VPNPutRequest{DomainMutationRequest: domainMutationRequest(1, "a1000000000000000000000000000003"), Service: service}
	missing.Service.ID = "absent"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, missing); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.vpn_unknown")) {
		t.Fatalf("replace missing=%d %s", status, body)
	}

	// A replace that omits the PSK keeps it while protocol and auth are unchanged.
	service.PSK = ""
	service.LocalID = "vpn2.example.test"
	edit := controlapi.VPNPutRequest{DomainMutationRequest: domainMutationRequest(1, "a1000000000000000000000000000004"), Service: service}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, edit); status != http.StatusOK {
		t.Fatalf("edit=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); read.VPN["office-l2tp"].PSK != psk || read.VPN["office-l2tp"].LocalID != "vpn2.example.test" {
		t.Fatal("edit without PSK lost the saved PSK")
	}
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainVPNPath, nil)
	if status != http.StatusOK || bytes.Contains(body, []byte(psk)) || !bytes.Contains(body, []byte(`"psk_configured":true`)) {
		t.Fatalf("public read=%d %s", status, body)
	}

	// Stale revisions are refused by the configuration CAS.
	state := controlapi.DomainStateRequest{DomainMutationRequest: domainMutationRequest(1, "a1000000000000000000000000000005"), ID: "office-l2tp", Enabled: true}
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainVPNStatePath, state); status != http.StatusConflict || !bytes.Contains(body, []byte("config.revision_conflict")) {
		t.Fatalf("stale state=%d %s", status, body)
	}
	// Enabling IPsec is refused up front where the host can never run it.
	state.Revision, state.RequestID = 2, "a1000000000000000000000000000006"
	rev := int64(2)
	status, body = requestDomain(t, server, http.MethodPatch, controlapi.DomainVPNStatePath, state)
	if runtime.GOOS == "linux" {
		if status != http.StatusOK {
			t.Fatalf("enable=%d %s", status, body)
		}
		rev = 3
	} else if status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("vpn.platform_unsupported")) {
		t.Fatalf("enable on %s=%d %s", runtime.GOOS, status, body)
	}
	if read, _ := configstore.Load(path); read.VPN["office-l2tp"].Enabled != (runtime.GOOS == "linux") || read.VPN["office-l2tp"].PSK != psk {
		t.Fatal("state change not persisted or lost the PSK")
	}

	// Changing the protocol never carries an old PSK into the new service.
	ike := controlapi.VPNServiceInput{ID: "office-l2tp", Protocol: "ikev2", Listen: "192.0.2.10", Pool: "10.70.0.1/24", LocalID: "vpn2.example.test", Auth: "psk", Users: []controlapi.VPNUserBindingInput{}}
	change := controlapi.VPNPutRequest{DomainMutationRequest: domainMutationRequest(rev, "a1000000000000000000000000000007"), Service: ike}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, change); status != http.StatusOK {
		t.Fatalf("protocol change=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); read.VPN["office-l2tp"].PSK != "" || read.VPN["office-l2tp"].Protocol != "ikev2" {
		t.Fatal("protocol change inherited the old PSK")
	}

	// Validation stays the configstore's: an invalid pool is refused.
	bad := controlapi.VPNPutRequest{DomainMutationRequest: domainMutationRequest(rev+1, "a1000000000000000000000000000008"), Create: true, Service: controlapi.VPNServiceInput{ID: "bad", Protocol: "l2tp", Listen: "192.0.2.11", Pool: "8.8.8.0/24", LocalID: "bad.example", Auth: "mschapv2", PSK: "x", Users: []controlapi.VPNUserBindingInput{}}}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainVPNPath, bad); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.vpn_pool_invalid")) {
		t.Fatalf("invalid pool=%d %s", status, body)
	}

	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(rev+1, "a1000000000000000000000000000009"), ID: "office-l2tp"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainVPNPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.VPN) != 0 {
		t.Fatal("remove not persisted")
	}
	remove.Revision, remove.RequestID = rev+2, "a100000000000000000000000000000a"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainVPNPath, remove); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.vpn_unknown")) {
		t.Fatalf("remove missing=%d %s", status, body)
	}

	// Runtime reads need the owning daemon.
	for _, path := range []string{controlapi.DomainVPNStatusPath, controlapi.DomainVPNCapabilitiesPath} {
		read := controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion, ID: "office-l2tp"}
		if status, body := requestDomain(t, server, http.MethodPost, path, read); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("vpn.runtime_required")) {
			t.Fatalf("%s without daemon=%d %s", path, status, body)
		}
		read.ID = ""
		if status, body := requestDomain(t, server, http.MethodPost, path, read); status != http.StatusBadRequest || !bytes.Contains(body, []byte("vpn.arguments")) {
			t.Fatalf("%s without id=%d %s", path, status, body)
		}
	}
	assertDomainNeverEnteredCLI(t, server)
}
