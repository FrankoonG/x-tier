package statestore

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
)

// A retired object is exported as it is until the next start sets it aside
// in legacy-v2; from then on it is kept but never exported, and setting it
// aside again is a no-op.
func TestRetiredObjectsAreSetAsideKeptAndNotExported(t *testing.T) {
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
	defer store.Close()
	if err := store.CreateConfigExclusive([]byte(`{"retired":"fixture"}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateExclusive(ControlToken, []byte("kept-state")); err != nil {
		t.Fatal(err)
	}
	retired := map[string][]byte{
		"circuit-replay.v1.json":       []byte(`{"retired":"replay"}`),
		"circuit-replay-enrollment.v1": []byte("enrolled"),
	}
	for name, payload := range retired {
		if !RetiredObjectName(name) || SnapshotObjectName(name) {
			t.Fatalf("%s is not classified as retired only", name)
		}
		if err := createExclusiveInRoot(store.state, store.stateDir, name, payload); err != nil {
			t.Fatal(err)
		}
	}

	before, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal("a store holding retired objects could not be exported", err)
	}
	defer before.Destroy()
	for name, payload := range retired {
		if !bytes.Equal(before.Objects[name], payload) {
			t.Fatalf("export before retirement lost %s", name)
		}
	}

	moved, err := store.RetireLegacyObjects()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(moved)
	if !slices.Equal(moved, []string{"circuit-replay-enrollment.v1", "circuit-replay.v1.json"}) {
		t.Fatalf("moved %v", moved)
	}
	legacy, err := store.state.OpenRoot(LegacyDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	for name, payload := range retired {
		if _, err := store.state.Lstat(name); err == nil {
			t.Fatalf("%s is still in the state directory", name)
		}
		kept, err := readFromRoot(legacy, name, MaxSnapshotObjectBytes)
		if err != nil || !bytes.Equal(kept, payload) {
			t.Fatalf("%s was not kept in %s: %v", name, LegacyDirectory, err)
		}
	}

	after, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal("export failed with retired objects set aside", err)
	}
	defer after.Destroy()
	for name := range retired {
		if _, exists := after.Objects[name]; exists {
			t.Fatalf("export carried retired %s from %s", name, LegacyDirectory)
		}
	}
	if !bytes.Equal(after.Objects["control-token.v1"], []byte("kept-state")) {
		t.Fatal("export lost a current object")
	}
	if again, err := store.RetireLegacyObjects(); err != nil || len(again) != 0 {
		t.Fatalf("second retirement = %v, %v", again, err)
	}
}

// A copy left by an interrupted move completes; a different object under
// the same legacy name is never overwritten.
func TestRetiredObjectMoveResumesButNeverOverwrites(t *testing.T) {
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
	defer store.Close()
	name := "circuit-replay-fence.v1.json"
	legacy, err := ensureDirectory(store.state, LegacyDirectory, filepath.Join(store.statePath, LegacyDirectory))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	legacyDir, err := legacy.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer legacyDir.Close()
	payload := []byte(`{"fence":1}`)
	// The copy into legacy-v2 completed; removing the original did not.
	if err := createExclusiveInRoot(store.state, store.stateDir, name, payload); err != nil {
		t.Fatal(err)
	}
	if err := createExclusiveInRoot(legacy, legacyDir, name, payload); err != nil {
		t.Fatal(err)
	}
	if moved, err := store.RetireLegacyObjects(); err != nil || len(moved) != 1 {
		t.Fatalf("resumed move = %v, %v", moved, err)
	}
	if err := createExclusiveInRoot(store.state, store.stateDir, name, []byte(`{"fence":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RetireLegacyObjects(); err == nil {
		t.Fatal("a different retired object overwrote the one set aside")
	}
	if kept, err := readFromRoot(legacy, name, MaxSnapshotObjectBytes); err != nil || !bytes.Equal(kept, payload) {
		t.Fatal("the object set aside changed", err)
	}
}
