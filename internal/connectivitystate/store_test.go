package connectivitystate

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestValidateAbsentMappingStateNeverInitializes(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := ValidateStore(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	for _, object := range []statestore.Object{statestore.ConnectivityJournal, statestore.ConnectivityEnrollment} {
		if _, err := store.Read(object, 1<<20); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("validation initialized absent state", err)
		}
	}
}

func TestMappingStoreRejectsWrongIdentityAndMissingJournal(t *testing.T) {
	for _, kind := range []string{"wrong-identity", "missing-journal", "duplicate-field"} {
		t.Run(kind, func(t *testing.T) {
			store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			id, err := store.InstanceID()
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(document{1, id, emptyJournal})
			if kind == "wrong-identity" {
				raw, _ = json.Marshal(document{1, "wrong", emptyJournal})
			}
			if kind == "duplicate-field" {
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			}
			if kind != "missing-journal" {
				if err := store.CreateExclusive(statestore.ConnectivityJournal, raw); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.CreateExclusive(statestore.ConnectivityEnrollment, []byte(id)); err != nil {
				t.Fatal(err)
			}
			adapter := Store{store}
			if err := ValidateStore(context.Background(), store); err == nil {
				t.Fatal("invalid ownership accepted")
			}
			if err := adapter.Save(context.Background(), emptyJournal); err == nil {
				t.Fatal("Save adopted invalid ownership")
			}
		})
	}
}

func TestMappingStoreResumesOnlyEmptyUnenrolledPrefix(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, err := store.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(document{1, id, emptyJournal})
	if err := store.CreateExclusive(statestore.ConnectivityJournal, raw); err != nil {
		t.Fatal(err)
	}
	if err := ValidateStore(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(statestore.ConnectivityEnrollment, 128); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("read-only check repaired enrollment")
	}
	if err := (Store{store}).Save(context.Background(), emptyJournal); err != nil {
		t.Fatal(err)
	}
	if err := ValidateStore(context.Background(), store); err != nil {
		t.Fatal(err)
	}
}
