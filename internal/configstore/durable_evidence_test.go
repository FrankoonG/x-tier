package configstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestStoreRevisionHighWaterPreservesUnknownCommitOutcome(t *testing.T) {
	store := openConfigObjectStore(t)
	defer store.Close()
	injected := fmt.Errorf("%w: injected post-rename sync failure", statestore.ErrCommitOutcomeUnknown)
	err := persistStoreConfigRevisionHighWaterWithReplace(
		store,
		41,
		func(statestore.Object, []byte) error { return injected },
	)
	if !errors.Is(err, ErrCommitOutcomeUnknown) || !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatalf("high-water error=%v, want both config and statestore unknown outcomes", err)
	}
	if !strings.Contains(err.Error(), "config.revision_high_water_outcome_indeterminate") {
		t.Fatalf("high-water error=%v, want indeterminate stage", err)
	}
}

func TestPathCASWaitsForShortLastKnownGoodContention(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "xtier.json")
	if err := Save(configPath, DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	locked := make(chan struct{})
	release := make(chan struct{})
	lockResult := make(chan error, 1)
	go func() {
		lockResult <- withLockedPathKey(configPath, configPath, false, true, func(string) error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	result := make(chan struct {
		update UpdateResult
		err    error
	}, 1)
	go func() {
		update, err := UpdatePinnedCAS(configPath, configPath, 0, func(cfg *Config) error {
			cfg.Node.DisplayName = "updated"
			return nil
		})
		result <- struct {
			update UpdateResult
			err    error
		}{update, err}
	}()
	select {
	case early := <-result:
		t.Fatalf("CAS did not wait for short checkpoint contention: %+v", early)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-lockResult; err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.err != nil || got.update != (UpdateResult{BeforeRevision: 0, AfterRevision: 1}) {
			t.Fatalf("CAS result=%+v error=%v", got.update, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CAS did not resume after checkpoint contention")
	}
}

func TestObjectCASWaitsForShortLastKnownGoodContention(t *testing.T) {
	store := openConfigObjectStore(t)
	defer store.Close()
	if err := SaveStore(store, DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	locked := make(chan struct{})
	release := make(chan struct{})
	lockResult := make(chan error, 1)
	go func() {
		lockResult <- WithStoreLock(store, func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	result := make(chan struct {
		update UpdateResult
		err    error
	}, 1)
	go func() {
		update, err := UpdateStoreCAS(store, 0, func(cfg *Config) error {
			cfg.Node.DisplayName = "updated"
			return nil
		})
		result <- struct {
			update UpdateResult
			err    error
		}{update, err}
	}()
	select {
	case early := <-result:
		t.Fatalf("CAS did not wait for short checkpoint contention: %+v", early)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-lockResult; err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.err != nil || got.update != (UpdateResult{BeforeRevision: 0, AfterRevision: 1}) {
			t.Fatalf("CAS result=%+v error=%v", got.update, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CAS did not resume after checkpoint contention")
	}
}

func TestPathRestoreAcceptsManagedLegacyBackupWithoutRevision(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "xtier.json")
	checkpoint := DefaultConfig()
	checkpoint.Revision = 4
	if err := Save(configPath, checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := SaveLastKnownGood(configPath, checkpoint); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"node":{},"system":{}}`)
	backup := configPath + ".bak.20000101T000000.000000000"
	if err := writeFileAtomic(backup, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{"revision":4`), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := RestorePinnedLastKnownGood(configPath, configPath, checkpoint.Revision, false)
	if err != nil || result.AfterRevision != 5 {
		t.Fatalf("legacy backup restore result=%+v error=%v", result, err)
	}
}

func TestObjectRestoreAcceptsManagedLegacyBackupWithoutRevision(t *testing.T) {
	store := openConfigObjectStore(t)
	defer store.Close()
	checkpoint := DefaultConfig()
	checkpoint.Revision = 4
	if err := SaveStore(store, checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := SaveStoreLastKnownGood(store, checkpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateBackup([]byte(`{"node":{},"system":{}}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceConfig([]byte(`{"revision":4`)); err != nil {
		t.Fatal(err)
	}
	result, err := RestoreStoreLastKnownGood(store, checkpoint.Revision, false)
	if err != nil || result.AfterRevision != 5 {
		t.Fatalf("legacy backup restore result=%+v error=%v", result, err)
	}
}

