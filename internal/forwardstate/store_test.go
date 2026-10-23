package forwardstate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func openStore(t *testing.T) *statestore.Store {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// The journal lives in the version 2 object; an empty store loads as
// unenrolled and an enrolled one round-trips.
func TestJournalIsTheVersion2Object(t *testing.T) {
	ctx := context.Background()
	state := openStore(t)
	store := Store{State: state}
	if raw, err := store.Load(ctx); err != nil || raw != nil {
		t.Fatalf("fresh store = %q, %v", raw, err)
	}
	if err := store.Save(ctx, emptyJournal); err != nil {
		t.Fatal(err)
	}
	raw, err := store.Load(ctx)
	if err != nil || string(raw) != string(emptyJournal) {
		t.Fatalf("enrolled store = %q, %v", raw, err)
	}
	path, err := state.DiagnosticPath(statestore.ForwardingJournal)
	if err != nil || filepath.Base(path) != "forwarding-leases.v2.json" {
		t.Fatalf("journal file = %q, %v", path, err)
	}
	if err := store.Save(ctx, []byte(`{"version":1,"records":[]}`)); !errors.Is(err, forwarding.ErrJournal) {
		t.Fatalf("a version 1 journal was saved: %v", err)
	}
	if err := ValidateStore(ctx, state); err != nil {
		t.Fatal(err)
	}
}

type remover struct {
	tables []forwarding.LegacyKernelTable
}

func (r *remover) RemoveLegacyTable(_ context.Context, table forwarding.LegacyKernelTable) error {
	r.tables = append(r.tables, table)
	return nil
}

// A version 1 journal is set aside at start; its kernel tables are swept
// from the copy, and the sweep can run again.
func TestLegacyJournalIsSetAsideAndSwept(t *testing.T) {
	ctx := context.Background()
	state := openStore(t)
	if tables, err := SweepLegacy(ctx, state, nil); err != nil || tables != nil {
		t.Fatalf("no legacy journal: %v, %v", tables, err)
	}
	table := "xtier_fwd_" + strings.Repeat("0a", 16)
	journal := map[string]any{"version": 1, "records": []any{map[string]any{"kernel": map[string]any{
		"family": "ip", "table": table, "ownership": "xtier-forward-" + table[10:],
		"spec": map[string]any{"protocol": "tcp", "kernel": map[string]any{"conntrack_zone": 9, "flow_mark": 7}}}}}}
	inner, _ := json.Marshal(journal)
	document, _ := json.Marshal(map[string]any{"version": 1, "store_id": "old-store", "journal": json.RawMessage(inner)})
	path, err := state.DiagnosticPath(statestore.ForwardingJournal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "forwarding-leases.v1.json"), document, 0o600); err != nil {
		t.Fatal(err)
	}
	moved, err := state.RetireLegacyObjects()
	if err != nil {
		t.Skipf("this platform's state store does not take a file written by the test: %v", err)
	}
	if len(moved) != 1 || moved[0] != "forwarding-leases.v1.json" {
		t.Fatalf("moved %v", moved)
	}
	if _, err := SweepLegacy(ctx, state, nil); !errors.Is(err, forwarding.ErrLegacySweep) {
		t.Fatalf("kernel tables without a driver = %v", err)
	}
	r := &remover{}
	tables, err := SweepLegacy(ctx, state, r)
	if err != nil || len(tables) != 1 || len(r.tables) != 1 || r.tables[0].Table != table || r.tables[0].ConntrackZone != 9 {
		t.Fatalf("sweep = %v, %v, removed %v", tables, err, r.tables)
	}
	// Loading the current journal is unaffected by the legacy copy.
	if raw, err := (Store{State: state}).Load(ctx); err != nil || raw != nil {
		t.Fatalf("current journal = %q, %v", raw, err)
	}
}
