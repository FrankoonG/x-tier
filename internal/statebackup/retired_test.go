package statebackup

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// A backup taken while address book files were current still verifies and
// restores once books are retired. The restored store carries them as they
// are until its next start sets them aside; after that a new export omits
// them.
func TestBackupWithRetiredBookFilesRestoresAndSetsThemAside(t *testing.T) {
	f := newBackupFixture(t)
	ctx := context.Background()
	books := map[string][]byte{
		"books-inventory.v1.json":  []byte(`{"version":1,"books":{}}`),
		"books-fence.v1.json":      []byte(`{"revision":3}`),
		"books-enrollment.v1.json": []byte(`{"enrolled":true}`),
		"books-pending.v1.json":    []byte(`{"pending":null}`),
	}
	older := f.snapshot
	older.Objects = map[string][]byte{}
	for name, raw := range f.snapshot.Objects {
		older.Objects[name] = raw
	}
	for name, raw := range books {
		if statestore.SnapshotObjectName(name) || !statestore.RetiredObjectName(name) {
			t.Fatalf("%s is not classified as retired only", name)
		}
		older.Objects[name] = raw
	}
	pass, err := password(f.password)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := encryptArchive(ctx, makeArchive(older, time.Now().UTC()), string(pass))
	clear(pass)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "with-books.age")
	if err := statestore.WriteSnapshotArchiveExclusive(archivePath, sealed); err != nil {
		t.Fatal(err)
	}
	if verified, err := Verify(ctx, archivePath, f.password); err != nil || !verified.Verified {
		t.Fatal("a backup holding retired book files did not verify", err)
	}
	target := filepath.Join(t.TempDir(), "restored", filepath.Base(f.config))
	if restored, err := Restore(ctx, archivePath, f.password, target); err != nil || !restored.Restored {
		t.Fatal("a backup holding retired book files did not restore", err)
	}

	store, err := statestore.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	carried, err := store.ExportProtectedSnapshot()
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	for name, raw := range books {
		if !bytes.Equal(carried.Objects[name], raw) {
			t.Errorf("restore did not carry %s as it was", name)
		}
	}
	carried.Destroy()
	moved, err := store.RetireLegacyObjects()
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	slices.Sort(moved)
	if !slices.Equal(moved, []string{"books-enrollment.v1.json", "books-fence.v1.json", "books-inventory.v1.json", "books-pending.v1.json"}) {
		t.Errorf("set aside %v", moved)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	output := filepath.Join(t.TempDir(), "after.age")
	if exported, err := Export(ctx, target, f.password, output); err != nil || !exported.Verified {
		t.Fatal("export after retirement failed", err)
	}
	manifest, err := Inspect(ctx, output, f.password)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range manifest.Files {
		if _, retired := books[filepath.Base(file.Name)]; retired {
			t.Fatalf("export after retirement carried %s", file.Name)
		}
	}
}
