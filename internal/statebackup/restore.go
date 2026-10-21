package statebackup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/stablelock"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func installSnapshot(ctx context.Context, target string, a archive) (result Report, resultErr error) {
	canonical, err := configstore.CanonicalPath(target)
	if err != nil {
		return Report{}, ErrTarget
	}
	if _, err := os.Lstat(filepath.Dir(canonical)); !errors.Is(err, os.ErrNotExist) {
		return Report{}, ErrTarget
	}
	// These are exactly the names used by daemon/maintenancelease via
	// AcquirePathIdentityKey. Before the parent exists only its name can be
	// claimed; the opened directory's object locks join the claim before config
	// publication. No PID/lock-file-exists heuristic substitutes for ownership.
	var owners []io.Closer
	defer func() {
		for i := len(owners) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, owners[i].Close())
		}
	}()
	for _, namespace := range []string{"daemon-name", "config-name"} {
		owner, err := stablelock.Acquire(namespace, canonical)
		if err != nil {
			return Report{}, ErrUnavailable
		}
		owners = append(owners, owner)
	}
	if ctxOK(ctx) != nil {
		return Report{}, ErrInvalid
	}
	staged, err := statestore.CreateSnapshotStore(canonical, a.snapshot, lockSnapshotFile)
	if err != nil {
		if errors.Is(err, statestore.ErrSnapshotPreserved) {
			return Report{}, errors.Join(ErrTarget, statestore.ErrSnapshotPreserved)
		}
		return Report{}, ErrTarget
	}
	keep := false
	defer func() {
		if keep {
			resultErr = errors.Join(resultErr, staged.Close())
		} else if err := staged.Abort(); err != nil {
			resultErr = errors.Join(resultErr, ErrUnavailable, statestore.ErrSnapshotPreserved)
		}
	}()
	store := staged.Store()
	// SnapshotImport already holds both actual object locks from before the
	// first imported state byte. Together with these path-name locks this is
	// the daemon's complete stable ownership protocol.
	err = configstore.WithStoreLock(store, func() error {
		if ctxOK(ctx) != nil {
			return ErrInvalid
		}
		if name := store.ConfigName(); name != a.snapshot.ConfigName || store.ConfigKey() != a.snapshot.ConfigKey {
			return ErrTarget
		}
		if id, err := store.InstanceID(); err != nil || id != a.snapshot.StoreID {
			return ErrTarget
		}
		if err := circuit.RaiseRestoredReplayFloor(ctx, store, time.Now().UTC()); err != nil {
			return err
		}
		return staged.PublishConfig()
	})
	if err != nil {
		if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
			keep = true
		}
		return Report{}, err
	}
	keep = true
	result = report(a.manifest)
	result.Restored = true
	return result, nil
}

type snapshotFileLock struct {
	file *os.File
	once sync.Once
	err  error
}

func (l *snapshotFileLock) Close() error {
	l.once.Do(func() { l.err = errors.Join(unlockRestore(l.file), l.file.Close()) })
	return l.err
}
func lockSnapshotFile(file *os.File) (io.Closer, error) {
	if err := lockRestore(file); err != nil {
		return nil, ErrUnavailable
	}
	return &snapshotFileLock{file: file}, nil
}
