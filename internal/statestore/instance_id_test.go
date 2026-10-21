package statestore

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestInstanceIDBindsStoreAcrossReopenButNotEqualFilenames(t *testing.T) {
	firstPath := filepath.Join(canonicalTempDir(t), "config.json")
	first := openTestStore(t, firstPath)
	firstID, err := first.InstanceID()
	if err != nil || len(firstID) != 32 {
		t.Fatalf("read initial instance ID: %v", err)
	}
	firstKey := first.ConfigKey()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestStore(t, firstPath)
	defer reopened.Close()
	reopenedID, err := reopened.InstanceID()
	if err != nil || reopenedID != firstID {
		t.Fatal("reopen changed the protected store identity")
	}
	second := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
	defer second.Close()
	secondID, err := second.InstanceID()
	if err != nil || second.ConfigKey() != firstKey || secondID == firstID {
		t.Fatal("equal filenames did not retain distinct random store identities")
	}
}

func TestInstanceIDDoesNotCreateOrRepairManifest(t *testing.T) {
	for _, scenario := range []string{"missing", "corrupt", "closed", "nil"} {
		t.Run(scenario, func(t *testing.T) {
			store := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
			defer store.Close()
			reader := store
			switch scenario {
			case "missing":
				if err := store.state.Remove("manifest.v2.json"); err != nil {
					t.Fatal(err)
				}
			case "corrupt":
				if err := replaceInRoot(store.state, store.stateDir, "manifest.v2.json", []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
			case "closed":
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			case "nil":
				reader = nil
			}
			if id, err := reader.InstanceID(); err == nil || id != "" {
				t.Fatal("unavailable or invalid manifest supplied an instance identity")
			}
			if scenario == "missing" {
				if _, err := store.state.Stat("manifest.v2.json"); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("instance identity read recreated a missing manifest")
				}
			}
			if scenario == "corrupt" {
				raw, err := readFromRoot(store.state, "manifest.v2.json", maxManifestSize)
				if err != nil || string(raw) != `{}` {
					t.Fatal("instance identity read repaired the corrupt manifest")
				}
			}
		})
	}
}
