package statebackup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/stablelock"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

type backupFixture struct {
	config, password, output string
	store                    *statestore.Store
	snapshot                 statestore.ProtectedSnapshot
}

func protectedTestFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if _, err := controlapi.CreateToken(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func newBackupFixture(t *testing.T) *backupFixture {
	t.Helper()
	parent := t.TempDir()
	path := filepath.Join(parent, "config.json")
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Node = configstore.NodeConfig{NodeID: root.NodeID().String(), PublicKey: root.Public().PublicKey, DisplayName: "Backup node"}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	for _, object := range []statestore.Object{statestore.ControlToken, statestore.WebToken} {
		if _, err := controlapi.CreateStoreToken(store, object); err != nil {
			t.Fatal(err)
		}
	}
	m, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Create(context.Background(), 0, bookstore.CreateOptions{Name: "Backup book", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, MaxFutureSkewSeconds: 0, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Backup node"}}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := userruntime.New(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if err := usage.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateBackup([]byte("historical-config-not-part-of-complete-state-snapshot")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateCredentialRecoveryAudit([]byte(`{"evidence":"preserved-audit"}`)); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snapshot.Destroy)
	pass := filepath.Join(parent, "backup-passphrase")
	protectedTestFile(t, pass, []byte("synthetic backup passphrase\n"))
	return &backupFixture{config: path, password: pass, output: filepath.Join(parent, "backup.age"), store: store, snapshot: snapshot}
}

func TestEncryptedCompleteSnapshotRoundTripAndExclusiveRestore(t *testing.T) {
	f := newBackupFixture(t)
	ctx := context.Background()
	exported, err := Export(ctx, f.config, f.password, f.output)
	if err != nil || !exported.Verified {
		t.Fatal("complete export failed", err)
	}
	sealed, err := configstore.ReadProtectedFile(f.output, MaxEncryptedBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte("age-encryption.org/v1\n")) || bytes.Contains(sealed, []byte("Backup node")) || bytes.Contains(sealed, []byte("private_key")) {
		t.Fatal("archive is not standard encrypted age data")
	}
	manifest, err := Inspect(ctx, f.output, f.password)
	if err != nil || manifest.StoreID != f.snapshot.StoreID || manifest.ConfigKey != f.snapshot.ConfigKey {
		t.Fatal("encrypted metadata could not be inspected", err)
	}
	for _, file := range manifest.Files {
		if strings.Contains(file.Name, "backup.") || strings.HasSuffix(file.Name, ".lock") {
			t.Fatal("ephemeral/automatic backup entered complete snapshot")
		}
	}
	verified, err := Verify(ctx, f.output, f.password)
	if err != nil || !verified.Verified {
		t.Fatal("complete semantic verification failed", err)
	}
	target := filepath.Join(t.TempDir(), "restored", filepath.Base(f.config))
	restored, err := Restore(ctx, f.output, f.password, target)
	if err != nil || !restored.Restored || restored.StoreID != f.snapshot.StoreID {
		t.Fatal("protected restore failed", err)
	}
	store, err := statestore.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	snapshot, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Destroy()
	// Restoring an identity advances only replay admission to a fresh time
	// floor. Root keys, book fences, tokens and usage remain exact archive bytes.
	for _, name := range []string{"circuit-replay.v1.json", "circuit-replay-fence.v1.json", "circuit-replay-enrollment.v1", "circuit-replay-pending.v1.json"} {
		if len(snapshot.Objects[name]) == 0 {
			t.Fatal("restore omitted replay floor evidence")
		}
		if old, exists := f.snapshot.Objects[name]; exists {
			snapshot.Objects[name] = bytes.Clone(old)
		} else {
			delete(snapshot.Objects, name)
		}
	}
	if !statestore.EqualProtectedSnapshots(f.snapshot, snapshot) {
		t.Fatal("restore regenerated identity, fenced state or tokens")
	}
	if _, err := Restore(ctx, f.output, f.password, target); !errors.Is(err, ErrTarget) {
		t.Fatal("restore overwrote existing target", err)
	}
	if _, err := Export(ctx, f.config, f.password, f.output); err == nil {
		t.Fatal("export overwrote existing archive")
	}
}

func TestBackupOfflineOwnershipAndWrongPasswordAreExplicit(t *testing.T) {
	f := newBackupFixture(t)
	owner, err := maintenancelease.Acquire(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Export(context.Background(), f.config, f.password, f.output); !errors.Is(err, ErrUnavailable) {
		t.Fatal("backup bypassed actual maintenance/daemon owner", err)
	}
	_ = owner.Close()
	if _, err := Export(context.Background(), f.config, f.password, f.output); err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(t.TempDir(), "wrong-pass")
	protectedTestFile(t, wrong, []byte("different synthetic passphrase"))
	if _, err := Inspect(context.Background(), f.output, wrong); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong password disclosed metadata", err)
	}
	if _, err := Verify(context.Background(), f.output, wrong); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong password verified", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Export(canceled, f.config, f.password, filepath.Join(t.TempDir(), "canceled.age")); err == nil {
		t.Fatal("canceled export ran")
	}
}

func archivePlaintext(t *testing.T, a archive, change func(*tar.Header, string) []byte, extra bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	raw, _ := json.Marshal(a.manifest)
	data := archiveFiles(a.snapshot)
	items := []FileMetadata{{Name: "manifest.json", Bytes: int64(len(raw))}}
	items = append(items, a.manifest.Files...)
	for _, item := range items {
		contents := data[item.Name]
		if item.Name == "manifest.json" {
			contents = raw
		}
		header := &tar.Header{Name: item.Name, Size: int64(len(contents)), Mode: 0600, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if change != nil {
			if replaced := change(header, item.Name); replaced != nil {
				contents = replaced
			}
		}
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(contents))
		} else {
			header.Size = 0
			contents = nil
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if extra {
		if err := tw.WriteHeader(&tar.Header{Name: "config.json", Mode: 0600, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
func TestSnapshotArchiveRejectsPathLinksDuplicatesAndHashMismatch(t *testing.T) {
	f := newBackupFixture(t)
	a := makeArchive(f.snapshot, time.Now().UTC())
	for _, variant := range []string{"path", "absolute", "symlink", "hardlink", "duplicate-entry", "hash", "duplicate-json", "unknown-json", "trailing", "truncated", "mode"} {
		t.Run(variant, func(t *testing.T) {
			raw := archivePlaintext(t, a, func(header *tar.Header, name string) []byte {
				if name == "manifest.json" {
					if variant == "duplicate-json" {
						value, _ := json.Marshal(a.manifest)
						return []byte(strings.Replace(string(value), `"version":1`, `"version":1,"version":1`, 1))
					}
					if variant == "unknown-json" {
						value, _ := json.Marshal(a.manifest)
						return append([]byte(`{"unexpected":true,`), value[1:]...)
					}
				}
				if name != "config.json" {
					return nil
				}
				switch variant {
				case "path":
					header.Name = "../config.json"
				case "absolute":
					header.Name = "/config.json"
				case "symlink":
					header.Typeflag = tar.TypeSymlink
					header.Linkname = "../victim"
				case "hardlink":
					header.Typeflag = tar.TypeLink
					header.Linkname = "state/manifest.v2.json"
				case "hash":
					return []byte("bad config bytes")
				case "mode":
					header.Mode = 0644
				}
				return nil
			}, variant == "duplicate-entry")
			if variant == "trailing" {
				raw = append(raw, 'x')
			}
			if variant == "truncated" {
				raw = raw[:len(raw)-1100]
			}
			parsed, err := decodeArchive(raw)
			parsed.destroy()
			if err == nil {
				t.Fatal("ambiguous archive accepted", variant)
			}
		})
	}
	valid := archivePlaintext(t, a, nil, false)
	parsed, err := decodeArchive(valid)
	if err != nil {
		t.Fatal("own exact archive rejected", err)
	}
	defer parsed.destroy()
	if !statestore.EqualProtectedSnapshots(f.snapshot, parsed.snapshot) {
		t.Fatal("archive content changed")
	}
}

func TestSnapshotSemanticValidationRejectsIdentityAndUsageDamage(t *testing.T) {
	f := newBackupFixture(t)
	for _, variant := range []string{"missing-seed", "wrong-usage-fence", "missing-book-fence", "wrong-token", "unknown-object"} {
		t.Run(variant, func(t *testing.T) {
			s := f.snapshot
			s.Objects = map[string][]byte{}
			for name, raw := range f.snapshot.Objects {
				s.Objects[name] = raw
			}
			switch variant {
			case "missing-seed":
				delete(s.Objects, "identity-seed.v1.json")
			case "wrong-usage-fence":
				s.Objects["user-usage-fence.v1.json"] = []byte(`{}`)
			case "missing-book-fence":
				delete(s.Objects, "books-fence.v1.json")
			case "wrong-token":
				s.Objects["control-token.v1"] = []byte("malformed")
			case "unknown-object":
				s.Objects["extra-private-state.json"] = []byte(`{}`)
			}
			if validateSnapshot(context.Background(), s) == nil {
				t.Fatal("invalid whole-store evidence accepted", variant)
			}
		})
	}
}

func TestSnapshotImportOnlyUsesNewSameKeyDirectoryAndPreservesPrivateCleanup(t *testing.T) {
	f := newBackupFixture(t)
	base := t.TempDir()
	wrong := filepath.Join(base, "wrong-name", "different.json")
	if staged, err := statestore.CreateSnapshotStore(wrong, f.snapshot, lockSnapshotFile); err == nil {
		_ = staged.Abort()
		t.Fatal("config filename/key silently rebound")
	}
	target := filepath.Join(base, "valid", f.snapshot.ConfigName)
	staged, err := statestore.CreateSnapshotStore(target, f.snapshot, lockSnapshotFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("target config published before state validation")
	}
	if id, err := staged.Store().InstanceID(); err != nil || id != f.snapshot.StoreID {
		t.Fatal("import regenerated StoreID", err)
	}
	if err := staged.Abort(); err != nil {
		t.Fatal("staged plaintext cleanup failed", err)
	}
	if _, err := os.Lstat(filepath.Dir(target)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("aborted staging left plaintext directory")
	}
	existing := filepath.Join(base, "existing")
	if err := os.Mkdir(existing, 0700); err != nil {
		t.Fatal(err)
	}
	if staged, err := statestore.CreateSnapshotStore(filepath.Join(existing, f.snapshot.ConfigName), f.snapshot, lockSnapshotFile); err == nil {
		_ = staged.Abort()
		t.Fatal("existing empty directory treated as owned restore target")
	}
}

func TestAgeRejectsTamperingAndCrossOSRestore(t *testing.T) {
	f := newBackupFixture(t)
	a := makeArchive(f.snapshot, time.Now().UTC())
	sealed, err := encryptArchive(context.Background(), a, "synthetic backup passphrase")
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(sealed)
	corrupt[len(corrupt)-1] ^= 1
	path := filepath.Join(t.TempDir(), "corrupt.age")
	protectedTestFile(t, path, corrupt)
	if _, err := Verify(context.Background(), path, f.password); err == nil {
		t.Fatal("tampered age payload accepted")
	}
	otherOS := "linux"
	if runtime.GOOS == "linux" {
		otherOS = "windows"
	}
	a.manifest.GOOS = otherOS
	sealed, err = encryptArchive(context.Background(), a, "synthetic backup passphrase")
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "other-os.age")
	protectedTestFile(t, path, sealed)
	if _, err := Restore(context.Background(), path, f.password, filepath.Join(t.TempDir(), "new", f.snapshot.ConfigName)); !errors.Is(err, ErrTarget) {
		t.Fatal("cross-OS restore rewrote namespace binding", err)
	}
}

func TestSnapshotFixedAuthorityObjectInventoryIncludesUsageAndGeodata(t *testing.T) {
	for _, name := range []string{"control-token.v1", "web-token.v1", "identity-seed.v1.json", "last-known-good.json", "peer-credential-quarantines.v1.json", "config-revision-high-water.v1.json", "rejected-config.json", "pre-migration-config.json", "web-account.v1.json", "web-account-enrolled.v1", "tls-certificates.v1.json", "tls-enrolled.v1", "books-inventory.v1.json", "books-fence.v1.json", "books-enrollment.v1.json", "books-pending.v1.json", "user-usage.v1.json", "user-usage-fence.v1.json", "user-usage-enrollment.v1.json", "user-usage-pending.v1.json", "geodata-blobs.v1.json"} {
		if !statestore.SnapshotObjectName(name) {
			t.Fatal("missing durable authority object", name)
		}
	}
	for _, name := range []string{"../config.json", "/etc/passwd", "state/../x", "config.lock", "daemon.lock", ".tmp-file", "backup.old.json", "unknown.json"} {
		if statestore.SnapshotObjectName(name) {
			t.Fatal("snapshot accepted forbidden object name", name)
		}
	}
}

func TestSnapshotImportClaimsAliasOwnershipBeforeAnyAuthorityWrite(t *testing.T) {
	f := newBackupFixture(t)
	target := filepath.Join(t.TempDir(), "new", f.snapshot.ConfigName)
	called := false
	staged, err := statestore.CreateSnapshotStore(target, f.snapshot, func(file *os.File) (io.Closer, error) {
		called = true
		if owner, err := stablelock.AcquirePath("daemon", target); err == nil {
			_ = owner.Close()
			t.Error("snapshot callback ran before acquiring daemon directory-object ownership")
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Error("config existed before OS lock")
		}
		manifest := filepath.Join(filepath.Dir(target), statestore.DirectoryName, statestore.LayoutVersion, f.snapshot.ConfigKey, "manifest.v2.json")
		if _, err := os.Lstat(manifest); !errors.Is(err, os.ErrNotExist) {
			t.Error("manifest was written before OS daemon lock")
		}
		return lockSnapshotFile(file)
	})
	if err != nil || !called {
		t.Fatal("owned import callback missing", err)
	}
	if err := staged.Abort(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotFailedOwnershipPreservesAnotherOwnersDirectory(t *testing.T) {
	f := newBackupFixture(t)
	target := filepath.Join(t.TempDir(), "contested", f.snapshot.ConfigName)
	marker := filepath.Join(filepath.Dir(target), "other-owner-marker")
	_, err := statestore.CreateSnapshotStore(target, f.snapshot, func(*os.File) (io.Closer, error) {
		// A denied OS lock is evidence that this directory cannot be cleaned as
		// solely ours. A competing actor's marker must survive the failure.
		if err := os.WriteFile(marker, []byte("other owner"), 0600); err != nil {
			return nil, err
		}
		return nil, errors.New("synthetic owner lock contention")
	})
	if !errors.Is(err, statestore.ErrSnapshotPreserved) {
		t.Fatal("ownership failure did not report preserved staging", err)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatal("failed restore deleted another owner's resources")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed owner acquisition published config")
	}
	manifest := filepath.Join(filepath.Dir(target), statestore.DirectoryName, statestore.LayoutVersion, f.snapshot.ConfigKey, "manifest.v2.json")
	if _, err := os.Lstat(manifest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed owner acquisition imported secret-bound authority")
	}
}
