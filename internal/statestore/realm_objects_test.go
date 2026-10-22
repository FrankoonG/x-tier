package statestore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newRealmObjectStore(t *testing.T) *Store {
	t.Helper()
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func readRealm(t *testing.T, store *Store, object Object) RealmObjectState {
	t.Helper()
	state, err := store.ReadRealmObject(object)
	if err != nil {
		t.Fatalf("ReadRealmObject: %v", err)
	}
	return state
}

func TestRealmObjectCommitIsCompareAndSwap(t *testing.T) {
	store := newRealmObjectStore(t)
	for _, object := range []Object{RealmKeyring, RealmDirectory} {
		if state := readRealm(t, store, object); state.Data != nil || state.Revision != 0 || state.Restored {
			t.Fatalf("fresh object = %+v", state)
		}
		revision, err := store.CommitRealmObject(object, 0, []byte("one"))
		if err != nil || revision != 1 {
			t.Fatalf("first commit = %d, %v", revision, err)
		}
		if _, err := store.CommitRealmObject(object, 0, []byte("stale writer")); !errors.Is(err, ErrRealmObjectConflict) {
			t.Fatalf("stale expected revision accepted: %v", err)
		}
		if revision, err = store.CommitRealmObject(object, 1, []byte("two")); err != nil || revision != 2 {
			t.Fatalf("second commit = %d, %v", revision, err)
		}
		state := readRealm(t, store, object)
		if string(state.Data) != "two" || state.Revision != 2 || state.Restored {
			t.Fatalf("read back = %q rev %d restored %v", state.Data, state.Revision, state.Restored)
		}
	}
	if _, err := store.ReadRealmObject(ControlToken); err == nil {
		t.Fatal("ReadRealmObject accepted a non-realm object")
	}
	if _, err := store.CommitRealmObject(RealmKeyringFence, 0, []byte("x")); err == nil {
		t.Fatal("CommitRealmObject accepted a fence object")
	}
	if _, err := store.CommitRealmObject(RealmKeyring, 2, nil); err == nil {
		t.Fatal("CommitRealmObject accepted empty data")
	}
}

// writeFenceAhead simulates a commit that stopped after its fence.
func writeFenceAhead(t *testing.T, store *Store, object Object, revision uint64, data []byte, previous []byte) {
	t.Helper()
	fenceObject, _, _ := realmObjectFence(object)
	name, _ := objectName(object)
	storeID, err := store.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	fence := realmFence{Version: realmFenceVersion, Object: name, StoreID: storeID, Revision: revision, Digest: realmObjectDigest(name, data)}
	if previous != nil {
		fence.Previous = realmObjectDigest(name, previous)
	}
	raw, _ := json.Marshal(fence)
	if err := store.Replace(fenceObject, raw); err != nil {
		t.Fatal(err)
	}
}

func TestRealmObjectInterruptedCommitKeepsThePreviousRevision(t *testing.T) {
	store := newRealmObjectStore(t)
	// The very first commit stopped between fence and data.
	writeFenceAhead(t, store, RealmKeyring, 1, []byte("first"), nil)
	if state := readRealm(t, store, RealmKeyring); state.Data != nil || state.Revision != 0 {
		t.Fatalf("interrupted first commit = %+v", state)
	}
	if _, err := store.CommitRealmObject(RealmKeyring, 0, []byte("first")); err != nil {
		t.Fatal(err)
	}
	// A later commit stopped between fence and data.
	writeFenceAhead(t, store, RealmKeyring, 2, []byte("second"), []byte("first"))
	state := readRealm(t, store, RealmKeyring)
	if string(state.Data) != "first" || state.Revision != 1 {
		t.Fatalf("interrupted commit = %q rev %d", state.Data, state.Revision)
	}
	if revision, err := store.CommitRealmObject(RealmKeyring, 1, []byte("retried")); err != nil || revision != 2 {
		t.Fatalf("retry = %d, %v", revision, err)
	}
	if state := readRealm(t, store, RealmKeyring); string(state.Data) != "retried" || state.Revision != 2 {
		t.Fatalf("after retry = %q rev %d", state.Data, state.Revision)
	}
}

func TestRealmObjectRejectsRollbackAndForeignFences(t *testing.T) {
	cases := map[string]func(t *testing.T, store *Store){
		"older data under a newer fence": func(t *testing.T, store *Store) {
			if err := store.Replace(RealmDirectory, []byte("v1")); err != nil {
				t.Fatal(err)
			}
		},
		"data deleted under a later fence": func(t *testing.T, store *Store) {
			if err := store.state.Remove("realm-directory.v1.json"); err != nil {
				t.Fatal(err)
			}
		},
		"fence of another store": func(t *testing.T, store *Store) {
			raw, _ := store.Read(RealmDirectoryFence, maxRealmFenceBytes)
			var fence realmFence
			_ = json.Unmarshal(raw, &fence)
			fence.StoreID = strings.Repeat("ab", 16)
			again, _ := json.Marshal(fence)
			if err := store.Replace(RealmDirectoryFence, again); err != nil {
				t.Fatal(err)
			}
		},
		"fence of the other realm object": func(t *testing.T, store *Store) {
			raw, _ := store.Read(RealmKeyringFence, maxRealmFenceBytes)
			if err := store.Replace(RealmDirectoryFence, raw); err != nil {
				t.Fatal(err)
			}
		},
		"non-canonical fence": func(t *testing.T, store *Store) {
			raw, _ := store.Read(RealmDirectoryFence, maxRealmFenceBytes)
			if err := store.Replace(RealmDirectoryFence, append(raw, '\n')); err != nil {
				t.Fatal(err)
			}
		},
		"unknown fence field": func(t *testing.T, store *Store) {
			raw, _ := store.Read(RealmDirectoryFence, maxRealmFenceBytes)
			edited := bytes.Replace(raw, []byte(`{"version"`), []byte(`{"extra":1,"version"`), 1)
			if err := store.Replace(RealmDirectoryFence, edited); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			store := newRealmObjectStore(t)
			for _, data := range []string{"v1", "v2", "v3"} {
				state := readRealm(t, store, RealmDirectory)
				if _, err := store.CommitRealmObject(RealmDirectory, state.Revision, []byte(data)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.CommitRealmObject(RealmKeyring, 0, []byte("keyring")); err != nil {
				t.Fatal(err)
			}
			tamper(t, store)
			if _, err := store.ReadRealmObject(RealmDirectory); !errors.Is(err, ErrRealmObjectIntegrity) {
				t.Fatalf("ReadRealmObject = %v", err)
			}
			if _, err := store.CommitRealmObject(RealmDirectory, 3, []byte("v4")); !errors.Is(err, ErrRealmObjectIntegrity) {
				t.Fatalf("CommitRealmObject over a broken fence = %v", err)
			}
		})
	}
}

func TestRealmObjectWithoutFenceIsRestored(t *testing.T) {
	store := newRealmObjectStore(t)
	if err := store.CreateExclusive(RealmKeyring, []byte("from backup")); err != nil {
		t.Fatal(err)
	}
	state := readRealm(t, store, RealmKeyring)
	if string(state.Data) != "from backup" || state.Revision != 0 || !state.Restored {
		t.Fatalf("restored object = %q rev %d restored %v", state.Data, state.Revision, state.Restored)
	}
	if revision, err := store.CommitRealmObject(RealmKeyring, 0, []byte("behind")); err != nil || revision != 1 {
		t.Fatalf("commit over restored = %d, %v", revision, err)
	}
	if state := readRealm(t, store, RealmKeyring); state.Restored || state.Revision != 1 {
		t.Fatalf("after commit = rev %d restored %v", state.Revision, state.Restored)
	}
}

func TestRealmFencesStayOutOfSnapshots(t *testing.T) {
	store := newRealmObjectStore(t)
	if err := store.CreateConfigExclusive([]byte(`{"realm":"fixture"}`)); err != nil {
		t.Fatal(err)
	}
	for _, object := range []Object{RealmKeyring, RealmDirectory} {
		if _, err := store.CommitRealmObject(object, 0, []byte("payload")); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Destroy()
	for _, name := range []string{"realm-keyring.v1.json", "realm-directory.v1.json"} {
		if string(snapshot.Objects[name]) != "payload" {
			t.Fatalf("snapshot lacks %s", name)
		}
	}
	for _, name := range []string{"realm-keyring-fence.v1.json", "realm-directory-fence.v1.json"} {
		if _, ok := snapshot.Objects[name]; ok {
			t.Fatalf("snapshot carries %s", name)
		}
		if SnapshotObjectName(name) {
			t.Fatalf("%s is a snapshot object", name)
		}
		forged := snapshot
		forged.Objects = map[string][]byte{name: []byte("{}")}
		if ValidateProtectedSnapshot(forged) == nil {
			t.Fatalf("a snapshot carrying %s validates", name)
		}
	}
}

func TestRealmObjectStateRedacts(t *testing.T) {
	state := RealmObjectState{Data: []byte("secret-key-material"), Revision: 3}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		if text := fmt.Sprintf(verb, state); strings.Contains(text, "secret") || strings.Contains(text, "7365637265") || strings.Contains(text, "115 101 99") {
			t.Fatalf("%s leaks: %s", verb, text)
		}
	}
	if _, err := json.Marshal(state); err == nil {
		t.Fatal("RealmObjectState marshaled")
	}
}

// The fence and data are ordinary state files: an insecure mode or a
// symlink is refused by the open itself, before any realm logic runs.
func TestRealmObjectRefusesSymlinkedData(t *testing.T) {
	store := newRealmObjectStore(t)
	if _, err := store.CommitRealmObject(RealmKeyring, 0, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, _ := store.DiagnosticPath(RealmKeyring)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := store.ReadRealmObject(RealmKeyring); !errors.Is(err, ErrInsecureState) {
		t.Fatalf("symlinked keyring = %v", err)
	}
}
