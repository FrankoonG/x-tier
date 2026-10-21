package controlserver

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func seededConnectivityProfile() connectivity.Profile {
	source := netip.MustParseAddr("192.0.2.20")
	return connectivity.Profile{Enabled: true, TrustedNetwork: true, Protocol: connectivity.PCP, Transport: connectivity.TCP, Gateway: netip.MustParseAddrPort("192.0.2.1:5351"), Source: connectivity.Selection{InterfaceIndex: 7, Address: source, Generation: strings.Repeat("d", 64)}, Internal: netip.AddrPortFrom(source, 8443), ExternalPort: 8443, LifetimeSeconds: 120, InboundID: "node-entry"}
}

// connectivityTestRuntime is an owning-daemon stand-in. It records which
// gateway operations were attempted so dry runs can prove they reach none.
type connectivityTestRuntime struct {
	mu       sync.Mutex
	leases   []connectivity.Lease
	calls    []string
	addErr   error
	revision int64
}

func (*connectivityTestRuntime) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}
func (r *connectivityTestRuntime) ConnectivityStatus(context.Context) ([]connectivity.Lease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]connectivity.Lease(nil), r.leases...), nil
}
func (r *connectivityTestRuntime) AddMapping(_ context.Context, revision int64, id, profile string) (connectivity.Lease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "add:"+id+":"+profile)
	r.revision = revision
	if r.addErr != nil {
		return connectivity.Lease{}, r.addErr
	}
	return connectivity.Lease{Handle: connectivity.Handle{ID: id, OwnerGeneration: "owner", Fence: 1}, State: connectivity.LeaseActive}, nil
}
func (r *connectivityTestRuntime) RenewMapping(_ context.Context, _ int64, handle connectivity.Handle) (connectivity.Lease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "renew:"+handle.ID)
	return connectivity.Lease{Handle: handle, State: connectivity.LeaseActive}, nil
}
func (r *connectivityTestRuntime) RemoveMapping(_ context.Context, _ int64, handle connectivity.Handle) (connectivity.Lease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "remove:"+handle.ID)
	return connectivity.Lease{Handle: handle, State: connectivity.LeaseRemoved}, nil
}
func (r *connectivityTestRuntime) failAdds(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addErr = err
}
func (r *connectivityTestRuntime) callLog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func TestDomainConnectivityProfilesUseConfigCASAndNeedNoDaemon(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.Connectivity = map[string]connectivity.Profile{"seeded": seededConnectivityProfile()}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainConnectivityPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"seeded":{`)) || !bytes.Contains(body, []byte(`"max_profiles":64`)) {
		t.Fatalf("profile read=%d %s", status, body)
	}
	status, body = requestDomain(t, server, http.MethodGet, controlapi.DomainConnectivityInterfacesPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"scope":"host-local"`)) {
		t.Fatalf("interfaces=%d %s", status, body)
	}

	// Dry-run removal is checked but never persisted; stale revisions conflict.
	remove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(0, "d1000000000000000000000000000001"), ID: "seeded"}
	remove.DryRun = true
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainConnectivityPath, remove); status != http.StatusOK || !bytes.Contains(body, []byte(`"removed":"seeded"`)) {
		t.Fatalf("dry-run remove=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Connectivity) != 1 || read.Revision != 0 {
		t.Fatal("dry run removed the profile")
	}
	stale := remove
	stale.DryRun, stale.Revision, stale.RequestID = false, 5, "d1000000000000000000000000000002"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainConnectivityPath, stale); status != http.StatusConflict || !bytes.Contains(body, []byte("config.revision_conflict")) {
		t.Fatalf("stale remove=%d %s", status, body)
	}

	// Creating over an existing ID and replacing a missing one are refused
	// before the host inventory is consulted.
	input := controlapi.ConnectivityProfileInput{ID: "seeded", Protocol: "pcp", Transport: "tcp", Gateway: "192.0.2.1:5351", Source: "192.0.2.20", InterfaceIndex: 7, InternalPort: 8443, ExternalPort: 8443, InboundID: "node-entry"}
	put := controlapi.ConnectivityProfilePutRequest{DomainMutationRequest: domainMutationRequest(0, "d1000000000000000000000000000003"), Create: true, Profile: input}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, put); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.connectivity_profile_duplicate")) {
		t.Fatalf("duplicate create=%d %s", status, body)
	}
	put.Create, put.Profile.ID, put.RequestID = false, "absent", "d1000000000000000000000000000004"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, put); status != http.StatusNotFound || !bytes.Contains(body, []byte("config.connectivity_profile_unknown")) {
		t.Fatalf("replace missing=%d %s", status, body)
	}
	put.Create, put.Profile.InterfaceIndex, put.RequestID = true, 0, "d1000000000000000000000000000005"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, put); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.connectivity_profile_invalid")) {
		t.Fatalf("invalid profile=%d %s", status, body)
	}
	// A source that is not a live publishable address of the host is refused.
	put.Profile.InterfaceIndex, put.RequestID = 7, "d1000000000000000000000000000006"
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, put); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.connectivity_source_invalid")) {
		t.Fatalf("foreign source=%d %s", status, body)
	}

	// With a live publishable source, a create resolves the observed generation.
	if source, ok := publishableTestSource(t); ok {
		live := controlapi.ConnectivityProfileInput{ID: "live", Protocol: "pcp", Transport: "tcp", Gateway: netip.AddrPortFrom(source.Address, 5351).String(), Source: source.Address.String(), InterfaceIndex: source.InterfaceIndex, InternalPort: 18443, ExternalPort: 18443, InboundID: "node-entry"}
		create := controlapi.ConnectivityProfilePutRequest{DomainMutationRequest: domainMutationRequest(0, "d1000000000000000000000000000007"), Create: true, Profile: live}
		create.DryRun = true
		if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, create); status != http.StatusOK {
			t.Fatalf("dry-run create=%d %s", status, body)
		}
		if read, _ := configstore.Load(path); len(read.Connectivity) != 1 {
			t.Fatal("dry run created a profile")
		}
		create.DryRun = false
		if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainConnectivityPath, create); status != http.StatusOK || !bytes.Contains(body, []byte(source.Generation)) {
			t.Fatalf("create=%d %s", status, body)
		}
		read, _ := configstore.Load(path)
		if got := read.Connectivity["live"]; got.Source.Generation != source.Generation || got.LifetimeSeconds != 60 {
			t.Fatal("profile did not record the observed source and CLI default lifetime", got)
		}
		remove.DryRun, remove.Revision, remove.RequestID = false, 1, "d1000000000000000000000000000008"
	}

	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainConnectivityPath, remove); status != http.StatusOK {
		t.Fatalf("remove=%d %s", status, body)
	}

	probe := controlapi.ConnectivityProbeRequest{DomainRequest: controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion}, Helper: "not-an-endpoint", Source: "192.0.2.20"}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityProbePath, probe); status != http.StatusBadRequest || !bytes.Contains(body, []byte("connectivity.arguments")) {
		t.Fatalf("invalid probe=%d %s", status, body)
	}

	// Mapping leases exist only in the owning daemon.
	statusRead := controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingStatusPath, statusRead); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("connectivity.runtime_required")) {
		t.Fatalf("mapping status=%d %s", status, body)
	}
	add := controlapi.ConnectivityMappingAddRequest{DomainMutationRequest: domainMutationRequest(0, "d1000000000000000000000000000009"), ID: "m1", ProfileID: "seeded"}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, add); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("connectivity.runtime_required")) {
		t.Fatalf("mapping add=%d %s", status, body)
	}
	handle := controlapi.ConnectivityMappingHandleRequest{DomainMutationRequest: domainMutationRequest(0, "d100000000000000000000000000000a"), ID: "m1", OwnerGeneration: "owner", Fence: 1}
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		handle.RequestID = "d10000000000000000000000000000b" + map[string]string{http.MethodPatch: "1", http.MethodDelete: "2"}[method]
		if status, body := requestDomain(t, server, method, controlapi.DomainConnectivityMappingsPath, handle); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("connectivity.runtime_required")) {
			t.Fatalf("mapping %s=%d %s", method, status, body)
		}
	}
	assertDomainNeverEnteredCLI(t, server)
}

func publishableTestSource(t *testing.T) (connectivity.Source, bool) {
	t.Helper()
	view, err := connectivity.Inventory(context.Background())
	if err != nil {
		return connectivity.Source{}, false
	}
	for _, source := range view.Sources {
		if source.DefaultCandidate && source.Up && source.Address.Is4() {
			if _, err := connectivity.SelectSource(view, source.InterfaceIndex, source.Address, false); err == nil {
				return source, true
			}
		}
	}
	t.Log("no publishable IPv4 source on this host; live profile creation not exercised")
	return connectivity.Source{}, false
}

func TestDomainConnectivityMappingsGoThroughTheOwningDaemon(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.Connectivity = map[string]connectivity.Profile{"seeded": seededConnectivityProfile()}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	runtime := &connectivityTestRuntime{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := Start(ctx, "127.0.0.1:0", path, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	forbidDomainCLIExecution(server)

	// Dry run checks revision and profile without contacting the gateway.
	add := controlapi.ConnectivityMappingAddRequest{DomainMutationRequest: domainMutationRequest(0, "e1000000000000000000000000000001"), ID: "m1", ProfileID: "seeded"}
	add.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, add); status != http.StatusOK || !bytes.Contains(body, []byte(`"gateway_contacted":false`)) || !bytes.Contains(body, []byte(`"before_revision":0,`)) || !bytes.Contains(body, []byte(`"changed":false`)) {
		t.Fatalf("dry-run add=%d %s", status, body)
	}
	add.Revision = 3
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, add); status != http.StatusConflict || !bytes.Contains(body, []byte("config.revision_conflict")) {
		t.Fatalf("stale dry-run add=%d %s", status, body)
	}
	if calls := runtime.callLog(); len(calls) != 0 {
		t.Fatal("dry run reached the gateway", calls)
	}
	add.DryRun, add.Revision = false, 0
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, add); status != http.StatusOK || !bytes.Contains(body, []byte(`"peer_verified":false`)) || !bytes.Contains(body, []byte(`"after_revision":0,`)) || !bytes.Contains(body, []byte(`"outcome":"applied"`)) {
		t.Fatalf("add=%d %s", status, body)
	}
	// The same request_id replays the recorded result instead of re-mapping.
	if status, _ := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, add); status != http.StatusOK {
		t.Fatal("idempotent replay failed")
	}
	runtime.mu.Lock()
	recordedRevision := runtime.revision
	runtime.mu.Unlock()
	if calls := runtime.callLog(); len(calls) != 1 || calls[0] != "add:m1:seeded" || recordedRevision != 0 {
		t.Fatal("add was not executed exactly once with the config revision", calls)
	}

	// An uncertain gateway result is indeterminate, never "not applied".
	runtime.failAdds(connectivity.ErrUncertain)
	uncertain := controlapi.ConnectivityMappingAddRequest{DomainMutationRequest: domainMutationRequest(0, "e1000000000000000000000000000002"), ID: "m2", ProfileID: "seeded"}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, uncertain)
	if status != http.StatusInternalServerError || !bytes.Contains(body, []byte("connectivity.outcome_uncertain")) || !bytes.Contains(body, []byte(`"outcome":"indeterminate"`)) {
		t.Fatalf("uncertain add=%d %s", status, body)
	}
	runtime.failAdds(connectivity.ErrStale)
	stale := controlapi.ConnectivityMappingAddRequest{DomainMutationRequest: domainMutationRequest(0, "e1000000000000000000000000000003"), ID: "m3", ProfileID: "seeded"}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingsPath, stale)
	if status != http.StatusConflict || !bytes.Contains(body, []byte("connectivity.stale")) || !bytes.Contains(body, []byte(`"outcome":"not_applied"`)) {
		t.Fatalf("stale add=%d %s", status, body)
	}

	// Renew/remove dry runs need the exact current handle.
	runtime.mu.Lock()
	runtime.leases = []connectivity.Lease{{Handle: connectivity.Handle{ID: "m1", OwnerGeneration: "owner", Fence: 1}, Profile: seededConnectivityProfile(), State: connectivity.LeaseActive}}
	runtime.mu.Unlock()
	renew := controlapi.ConnectivityMappingHandleRequest{DomainMutationRequest: domainMutationRequest(0, "e1000000000000000000000000000004"), ID: "m1", OwnerGeneration: "other-owner", Fence: 1}
	renew.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainConnectivityMappingsPath, renew); status != http.StatusConflict || !bytes.Contains(body, []byte("connectivity.stale")) {
		t.Fatalf("foreign-handle dry run=%d %s", status, body)
	}
	renew.OwnerGeneration = "owner"
	if status, body := requestDomain(t, server, http.MethodPatch, controlapi.DomainConnectivityMappingsPath, renew); status != http.StatusOK {
		t.Fatalf("renew dry run=%d %s", status, body)
	}
	remove := renew
	remove.DryRun, remove.RequestID = false, "e1000000000000000000000000000005"
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainConnectivityMappingsPath, remove); status != http.StatusOK || !bytes.Contains(body, []byte(`"state":"removed"`)) {
		t.Fatalf("remove=%d %s", status, body)
	}

	// A profile that still owns a lease cannot be removed.
	profileRemove := controlapi.DomainIDMutationRequest{DomainMutationRequest: domainMutationRequest(0, "e1000000000000000000000000000006"), ID: "seeded"}
	if status, body := requestDomain(t, server, http.MethodDelete, controlapi.DomainConnectivityPath, profileRemove); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("config.connectivity_profile_in_use")) {
		t.Fatalf("in-use profile removal=%d %s", status, body)
	}
	if read, _ := configstore.Load(path); len(read.Connectivity) != 1 {
		t.Fatal("in-use profile removed")
	}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainConnectivityMappingStatusPath, controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion})
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"owner_generation":"owner"`)) {
		t.Fatalf("mapping status=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}
