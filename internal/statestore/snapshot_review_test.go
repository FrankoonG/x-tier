//go:build linux || windows

package statestore

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/stablelock"
)

func snapshotReviewFixture(t *testing.T) ProtectedSnapshot {
	t.Helper()
	store := openTestStore(t, filepath.Join(canonicalTempDir(t), "config.json"))
	defer store.Close()
	// Filesystem ownership fixtures deliberately use opaque synthetic content;
	// config/identity semantic validation is exercised by statebackup tests.
	if err := store.CreateConfigExclusive([]byte(`{"review":"original-config"}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateExclusive(ControlToken, []byte("synthetic-original-state")); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snapshot.Destroy)
	return snapshot
}

func TestSnapshotImportPinsOriginalDirectoryWhenLockCallbackReplacesPath(t *testing.T) {
	snapshot := snapshotReviewFixture(t)
	container := canonicalTempDir(t)
	targetDir, movedDir := filepath.Join(container, "target"), filepath.Join(container, "original-moved")
	target := filepath.Join(targetDir, snapshot.ConfigName)
	var originalKey, replacementKey string
	var renameErr error
	replacementConfig := []byte(`{"review":"replacement-must-stay-untouched"}`)
	staged, err := CreateSnapshotStore(target, snapshot, func(file *os.File) (io.Closer, error) {
		// This deterministic seam occurs after actual directory object locks
		// are held, before imported bytes and bindSnapshotStore. The callback
		// retains the supplied descriptor as its test-owned OS-lock resource.
		root, err := openPinnedRoot(targetDir)
		if err != nil {
			return nil, err
		}
		dir, err := root.Open(".")
		if err != nil {
			_ = root.Close()
			return nil, err
		}
		originalKey, err = stableIdentityKey(dir, snapshot.ConfigName)
		_ = dir.Close()
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		renameErr = renameOpenDirectoryForTest(targetDir, movedDir)
		if renameErr != nil {
			return nil, renameErr
		}
		parent, err := openPinnedRoot(container)
		if err != nil {
			return nil, err
		}
		err = createSecureRootDirectory(parent, filepath.Base(targetDir))
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		replacement, err := Open(target)
		if err != nil {
			return nil, err
		}
		defer replacement.Close()
		// Copying the original StoreID is intentional: matching manifest bytes
		// cannot stand in for ownership of the original directory object.
		if err := replaceInRoot(replacement.state, replacement.stateDir, "manifest.v2.json", snapshot.Manifest); err != nil {
			return nil, err
		}
		for name, raw := range snapshot.Objects {
			if err := createExclusiveInRoot(replacement.state, replacement.stateDir, name, raw); err != nil {
				return nil, err
			}
		}
		if err := replacement.CreateConfigExclusive(replacementConfig); err != nil {
			return nil, err
		}
		replacementKey, err = replacement.StableIdentityKey()
		if err != nil {
			return nil, err
		}
		return file, nil
	})
	if renameErr != nil && openAncestorRenameBlockedForTest(renameErr) {
		t.Skipf("platform prevents this open-directory replacement: %v", renameErr)
	}
	if err != nil {
		t.Fatal("pinned snapshot import failed after controlled path replacement", err)
	}
	defer staged.Close()
	key, err := staged.Store().StableIdentityKey()
	if err != nil || key != originalKey || key == replacementKey {
		t.Fatal("snapshot adopted the replacement directory despite different locked object identity", err)
	}
	if id, err := staged.Store().InstanceID(); err != nil || id != snapshot.StoreID {
		t.Fatal("pinned original store identity changed", err)
	}
	if _, err := staged.Store().ReadConfig(1 << 20); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("snapshot read replacement config instead of original unpublished directory", err)
	}
	if owner, err := stablelock.Acquire("config-object", originalKey); err == nil {
		_ = owner.Close()
		t.Fatal("original directory object lock was not retained")
	}
	if err := staged.PublishConfig(); !errors.Is(err, ErrSnapshotPreserved) {
		t.Fatal("publication accepted rebound target pathname", err)
	}
	if err := staged.Abort(); !errors.Is(err, ErrSnapshot) {
		t.Fatal("abort did not preserve unknown replacement ownership", err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, replacementConfig) {
		t.Fatal("rejected publication/abort modified the replacement", err)
	}
	if _, err := os.Lstat(filepath.Join(movedDir, snapshot.ConfigName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("rejected publication created runnable config in moved original", err)
	}
	if _, err := os.Stat(filepath.Join(movedDir, DirectoryName, LayoutVersion, snapshot.ConfigKey, "manifest.v2.json")); err != nil {
		t.Fatal("abort erased preserved original state", err)
	}
}

func TestSnapshotPublicationRejectsReplacementAfterSuccessfulStage(t *testing.T) {
	snapshot := snapshotReviewFixture(t)
	container := canonicalTempDir(t)
	targetDir, movedDir := filepath.Join(container, "target"), filepath.Join(container, "moved")
	target := filepath.Join(targetDir, snapshot.ConfigName)
	staged, err := CreateSnapshotStore(target, snapshot, func(file *os.File) (io.Closer, error) { return file, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Close()
	if err := renameOpenDirectoryForTest(targetDir, movedDir); err != nil {
		if openAncestorRenameBlockedForTest(err) {
			t.Skipf("platform prevents open-parent replacement: %v", err)
		}
		t.Fatal(err)
	}
	parent, err := openPinnedRoot(container)
	if err != nil {
		t.Fatal(err)
	}
	err = createSecureRootDirectory(parent, filepath.Base(targetDir))
	_ = parent.Close()
	if err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(targetDir, "replacement-owner")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := staged.PublishConfig(); !errors.Is(err, ErrSnapshotPreserved) {
		t.Fatal("config-last publication ignored target replacement", err)
	}
	if err := staged.Abort(); !errors.Is(err, ErrSnapshot) {
		t.Fatal("abort did not refuse substituted directory", err)
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "untouched" {
		t.Fatal("replacement directory was removed or changed", err)
	}
	for _, path := range []string{target, filepath.Join(movedDir, snapshot.ConfigName)} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("failed publication made a runnable target", err)
		}
	}
}
