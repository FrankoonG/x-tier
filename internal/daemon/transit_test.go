package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// stubVerifier stands in for the transit target verifier.
type stubVerifier struct{}

func (stubVerifier) VerifyTarget(context.Context, forwarding.TargetRef) (forwarding.VerifiedTarget, error) {
	return forwarding.VerifiedTarget{}, forwarding.ErrTargetUnverified
}
func (stubVerifier) StillVerified(realm.Principal, forwarding.VerifiedTarget) bool { return false }

// The transit service runs from start to shutdown; a reload only changes
// its setting. This node publishes the offer of its setting and, once a
// verifier is attached, how many mappings it still accepts (13 §3, §5.9).
func TestTransitServicePublishesTheOfferAndCapacity(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	if d.Realms() == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	previous := transitVerifier
	transitVerifier = func(*realmRuntime, *realmsync.Transit) forwarding.TargetVerifier { return stubVerifier{} }
	t.Cleanup(func() { transitVerifier = previous })
	ctx := context.Background()
	cfg := configstore.DefaultConfig()
	if err := d.startTransit(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.stopTransit(context.Background()) })
	service := d.transitService()
	d.attachTransit(d.currentRealmRuntime())
	waitCapacity(t, service, forwarding.MaxLeases)
	local := d.localInfo(cfg)
	if !local.Transit.Serve || !local.Transit.PortMapping || local.MappingCapacity != forwarding.MaxLeases {
		t.Fatalf("default offer = %+v, capacity %d", local.Transit, local.MappingCapacity)
	}
	cfg.Transit = &configstore.TransitConfig{Serve: true, PortMapping: configstore.TransitPortMapping{Enabled: false}}
	if err := d.startTransit(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if d.transitService() != service {
		t.Fatal("a reload replaced the transit service and its leases")
	}
	waitCapacity(t, service, 0)
	if local := d.localInfo(cfg); !local.Transit.Serve || local.Transit.PortMapping || local.MappingCapacity != 0 {
		t.Fatalf("nesting-only offer = %+v, capacity %d", local.Transit, local.MappingCapacity)
	}
	cfg.Transit = &configstore.TransitConfig{Serve: false, PortMapping: configstore.TransitPortMapping{Enabled: true}}
	if local := d.localInfo(cfg); local.Transit.Serve || local.Transit.PortMapping {
		t.Fatalf("an operator who opted out still offers %+v", local.Transit)
	}
	if err := d.stopTransit(ctx); err != nil || d.transitService() != nil {
		t.Fatalf("stop = %v", err)
	}
}

// The realm runtime's target verifier is the one mapping uses: mapping is
// offered while the realm runtime runs, and not once it stops.
func TestTransitMapsWithTheRealmRuntimesVerifier(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	cfg := configstore.DefaultConfig()
	if err := d.startTransit(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.stopTransit(context.Background()) })
	runtime := d.currentRealmRuntime()
	if runtime == nil || runtime.targets == nil {
		t.Fatal("the realm runtime has no target verifier")
	}
	verifier, ok := transitVerifier(runtime, d.transitService()).(mappingTargets)
	if !ok || verifier.verifier != runtime.targets {
		t.Fatal("mapping does not use the nesting verifier")
	}
	waitCapacity(t, d.transitService(), forwarding.MaxLeases)
	if err := d.stopRealmRuntime(); err != nil {
		t.Fatal(err)
	}
	waitCapacity(t, d.transitService(), 0)
	if local := d.localInfo(cfg); local.MappingCapacity != 0 {
		t.Fatalf("capacity = %d", local.MappingCapacity)
	}
}

func waitCapacity(t *testing.T, service *realmsync.Transit, want uint64) {
	t.Helper()
	for range 200 {
		if service.Capacity() == want {
			return
		}
		service.Refresh()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("capacity = %d, want %d", service.Capacity(), want)
}

// A transit service whose journal cannot be read is reported failed, and
// degrades the daemon.
func TestTransitJournalFailureIsReported(t *testing.T) {
	d := &Daemon{ctx: context.Background()}
	if err := d.startTransit(context.Background(), configstore.DefaultConfig()); err == nil {
		t.Fatal("a transit service started without a state store")
	}
	list := d.transitStatusList(context.Background())
	if len(list) != 1 || list[0].State != "failed" || list[0].Failure != "journal_unavailable" || !transitLeaseFaulted(list[0].State) {
		t.Fatalf("status = %+v", list)
	}
	for _, state := range []string{"active", "renewing", "revoking", "preparing"} {
		if transitLeaseFaulted(state) {
			t.Errorf("%s degrades the daemon", state)
		}
	}
	for _, state := range []string{"uncertain", "recovery_required", "journal_unavailable"} {
		if !transitLeaseFaulted(state) {
			t.Errorf("%s does not degrade the daemon", state)
		}
	}
	if view, err := d.TransitView(context.Background()); err != nil || view.Provided.Available || view.Provided.Failure != "journal_unavailable" {
		t.Fatalf("transit view = %+v, %v", view.Provided, err)
	}
}

type recordingRemover struct {
	tables []forwarding.LegacyKernelTable
}

func (r *recordingRemover) RemoveLegacyTable(_ context.Context, table forwarding.LegacyKernelTable) error {
	r.tables = append(r.tables, table)
	return nil
}

// A version 1 journal is retired at start and the kernel tables it names
// are removed first; with tables but no way to remove them the daemon does
// not start.
func TestLegacyForwardingJournalIsSweptAtStart(t *testing.T) {
	ctx := context.Background()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	table := "xtier_fwd_" + strings.Repeat("1f", 16)
	inner, _ := json.Marshal(map[string]any{"version": 1, "records": []any{map[string]any{"kernel": map[string]any{
		"family": "ip", "table": table, "ownership": "xtier-forward-" + table[10:],
		"spec": map[string]any{"protocol": "tcp", "kernel": map[string]any{"conntrack_zone": 5, "flow_mark": 6}}}}}})
	document, _ := json.Marshal(map[string]any{"version": 1, "store_id": "old", "journal": json.RawMessage(inner)})
	path, err := store.DiagnosticPath(statestore.ForwardingJournal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "forwarding-leases.v1.json"), document, 0o600); err != nil {
		t.Fatal(err)
	}
	if moved, err := store.RetireLegacyObjects(); err != nil || len(moved) != 1 {
		t.Fatalf("retire = %v, %v", moved, err)
	}
	remover := &recordingRemover{}
	swept, err := sweepLegacyForwarding(ctx, store, remover)
	if err != nil || len(swept) != 1 || swept[0].Table != table || len(remover.tables) != 1 {
		t.Fatalf("sweep = %v, %v", swept, err)
	}
	if _, err := sweepLegacyForwarding(ctx, store, failingRemover{}); !errors.Is(err, forwarding.ErrLegacySweep) {
		t.Fatalf("tables that could not be removed = %v, want the sweep to fail", err)
	}
}

// failingRemover cannot prove a table removed.
type failingRemover struct{}

func (failingRemover) RemoveLegacyTable(context.Context, forwarding.LegacyKernelTable) error {
	return forwarding.ErrUncertain
}
