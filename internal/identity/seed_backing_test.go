package identity

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func openBackingStore(t *testing.T) (*statestore.Store, string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "xtier.json")
	store, err := statestore.Open(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, configPath
}

func writeSeedObject(t *testing.T, store *statestore.Store, seed NodeSeed) {
	t.Helper()
	envelope, err := MarshalSeedEnvelope(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateExclusive(statestore.IdentitySeed, envelope); err != nil {
		t.Fatal(err)
	}
}

func writeSeedFile(t *testing.T, path string, seed NodeSeed) {
	t.Helper()
	envelope, err := MarshalSeedEnvelope(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveAtomic(path, envelope); err != nil {
		t.Fatal(err)
	}
}

// identityOf returns the NodeID and recipient key seed a backing yields: the
// two values that must not depend on which home the seed was read from.
func identityOf(t *testing.T, backing SeedBacking) (NodeID, []byte) {
	t.Helper()
	seed, err := backing.LoadSeed()
	if err != nil {
		t.Fatal(err)
	}
	root, err := backing.Load()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := RecipientKEMSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.NodeID(), kem
}

func TestSameSeedThroughBothPathsYieldsSameNodeID(t *testing.T) {
	store, configPath := openBackingStore(t)
	seed := fixedSeed(t, 0x41)
	writeSeedObject(t, store, seed)
	writeSeedFile(t, LegacySeedPath(configPath), seed)

	want, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	wantKEM, err := RecipientKEMSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	for name, backing := range map[string]SeedBacking{
		"store only":  {Store: store},
		"legacy only": {LegacyPath: LegacySeedPath(configPath)},
		"combined":    NewSeedBacking(store, configPath),
	} {
		gotID, gotKEM := identityOf(t, backing)
		if gotID != want.NodeID() || !bytes.Equal(gotKEM, wantKEM) {
			t.Errorf("%s: NodeID %s, want %s (recipient seed equal: %v)", name, gotID, want.NodeID(), bytes.Equal(gotKEM, wantKEM))
		}
	}

	// The pre-existing entry points read the same homes and must agree too.
	viaStore, err := LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	viaFile, err := Load(LegacySeedPath(configPath))
	if err != nil {
		t.Fatal(err)
	}
	if viaStore.NodeID() != want.NodeID() || viaFile.NodeID() != want.NodeID() {
		t.Fatalf("LoadStore=%s Load=%s want %s", viaStore.NodeID(), viaFile.NodeID(), want.NodeID())
	}
}

func TestLegacyMigrationKeepsTheNodeID(t *testing.T) {
	store, configPath := openBackingStore(t)
	legacy, err := Create(LegacySeedPath(configPath))
	if err != nil {
		t.Fatal(err)
	}
	// Before migration the combined backing already answers with the
	// legacy seed rather than reporting a missing identity.
	before, _ := identityOf(t, NewSeedBacking(store, configPath))
	if before != legacy.NodeID() {
		t.Fatalf("pre-migration NodeID %s, want %s", before, legacy.NodeID())
	}
	_, err = store.MigrateLegacy(statestore.LegacyMigrationOptions{
		Identity: legacy.NodeID().String(),
		ValidateIdentitySeed: func(expected string, payload []byte) error {
			seed, err := UnmarshalSeedEnvelope(payload)
			if err != nil {
				return err
			}
			root, err := FromSeed(seed)
			if err != nil {
				return err
			}
			if root.NodeID().String() != expected {
				return fmt.Errorf("seed identity does not match")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, backing := range map[string]SeedBacking{
		"store only": {Store: store},
		"combined":   NewSeedBacking(store, configPath),
	} {
		if got, _ := identityOf(t, backing); got != legacy.NodeID() {
			t.Errorf("%s after migration: NodeID %s, want %s", name, got, legacy.NodeID())
		}
	}
}

func TestSeedBackingRefusesDivergentHomes(t *testing.T) {
	store, configPath := openBackingStore(t)
	writeSeedObject(t, store, fixedSeed(t, 0x41))
	writeSeedFile(t, LegacySeedPath(configPath), fixedSeed(t, 0x42))
	backing := NewSeedBacking(store, configPath)
	if _, err := backing.LoadSeed(); !errors.Is(err, ErrSeedConflict) {
		t.Fatalf("LoadSeed with divergent homes: %v, want ErrSeedConflict", err)
	}
	if _, err := backing.Load(); !errors.Is(err, ErrSeedConflict) {
		t.Fatalf("Load with divergent homes: %v, want ErrSeedConflict", err)
	}
}

func TestSeedBackingDoesNotReplaceAnUnreadableLegacySeed(t *testing.T) {
	store, configPath := openBackingStore(t)
	path := LegacySeedPath(configPath)
	if err := writeExclusiveAtomic(path, []byte(`{"seed":"not-valid"}`)); err != nil {
		t.Fatal(err)
	}
	backing := NewSeedBacking(store, configPath)
	if _, err := backing.LoadSeed(); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unreadable legacy seed loaded as %v; a caller would mint a new identity", err)
	}
	if _, err := backing.CreateSeed(); !errors.Is(err, ErrAlreadyExists) || !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateSeed beside a legacy seed: %v, want ErrAlreadyExists", err)
	}
}

func TestSeedBackingCreatesOnlyWhenBothHomesAreEmpty(t *testing.T) {
	store, configPath := openBackingStore(t)
	backing := NewSeedBacking(store, configPath)
	if _, err := backing.LoadSeed(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty backing: %v, want fs.ErrNotExist", err)
	}
	created, err := backing.Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(LegacySeedPath(configPath)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a store-backed create wrote the legacy file: %v", err)
	}
	if got, _ := identityOf(t, backing); got != created.NodeID() {
		t.Fatalf("loaded %s, created %s", got, created.NodeID())
	}
	if _, err := backing.CreateSeed(); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("second create: %v, want ErrAlreadyExists", err)
	}

	legacyOnly := SeedBacking{LegacyPath: filepath.Join(t.TempDir(), "keystore", "node-seed.v1.json")}
	fromFile, err := legacyOnly.Create()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := identityOf(t, legacyOnly); got != fromFile.NodeID() {
		t.Fatalf("legacy-only loaded %s, created %s", got, fromFile.NodeID())
	}
	if _, err := (SeedBacking{}).LoadSeed(); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("empty SeedBacking: %v, want fs.ErrInvalid", err)
	}
}
