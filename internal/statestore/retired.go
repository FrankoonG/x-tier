package statestore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// LegacyDirectory holds retired state objects. A retired object is moved
// there at daemon start, never loaded again, and skipped by snapshot export;
// its file name is never reused for another object.
const LegacyDirectory = "legacy-v2"

// retiredObjectNames lists the files of objects removed from the Object
// enumeration, in the order they were retired.
var retiredObjectNames = []string{
	// Relay circuit replay admission, removed with relay circuits.
	"circuit-replay.v1.json",
	"circuit-replay-enrollment.v1",
	"circuit-replay-fence.v1.json",
	"circuit-replay-pending.v1.json",
	// Traversal ticket replay, removed with the ticketed traversal shell.
	"traversal-replay.v1.json",
	"traversal-replay-enrollment.v1",
	// Address book inventory, removed with books, governance and admission.
	"books-inventory.v1.json",
	"books-fence.v1.json",
	"books-enrollment.v1.json",
	"books-pending.v1.json",
	// The peer credential quarantine ledger, removed with manual peers.
	"peer-credential-quarantines.v1.json",
	// The version 1 lease journal of signed forwarding intents, replaced by
	// the version 2 journal of transit port mapping. The kernel tables it
	// names are swept from the copy set aside (forwardstate.SweepLegacy).
	"forwarding-leases.v1.json",
	"forwarding-enrollment.v1",
}

// ReadLegacyObject reads a retired object that RetireLegacyObjects set aside,
// at most limit bytes. Only retired object names are readable; a name never
// set aside reports fs.ErrNotExist. The caller must own the store.
func (s *Store) ReadLegacyObject(name string, limit int64) ([]byte, error) {
	if s == nil || s.state == nil {
		return nil, fmt.Errorf("statestore.closed")
	}
	if !RetiredObjectName(name) {
		return nil, fmt.Errorf("statestore.object_invalid")
	}
	info, err := s.state.Lstat(LegacyDirectory)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrInsecureState, LegacyDirectory)
	}
	legacy, err := s.state.OpenRoot(LegacyDirectory)
	if err != nil {
		return nil, err
	}
	defer legacy.Close()
	return readFromRoot(legacy, name, limit)
}

// Credential recovery forensic and audit records carry their creation time
// and a nonce in their names; they were removed with the ledger they audited.
const retiredCredentialRecoveryPrefix = "credential-recovery"

func retiredCredentialRecoveryRecordName(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) != 6 || parts[0] != retiredCredentialRecoveryPrefix || parts[1] != "forensic" && parts[1] != "audit" || parts[5] != "json" {
		return false
	}
	if len(parts[2]) != len("20060102T150405") || len(parts[3]) != 9 {
		return false
	}
	if _, err := time.Parse("20060102T150405.000000000", parts[2]+"."+parts[3]); err != nil {
		return false
	}
	if len(parts[4]) != 32 || parts[4] != strings.ToLower(parts[4]) {
		return false
	}
	_, err := hex.DecodeString(parts[4])
	return err == nil
}

// RetiredObjectName reports a file name of a retired object.
func RetiredObjectName(name string) bool {
	return slices.Contains(retiredObjectNames, name) || retiredCredentialRecoveryRecordName(name)
}

// RetireLegacyObjects moves every retired object found in the state
// directory into LegacyDirectory and returns the names it moved. The data is
// kept, not deleted. The caller must own the store (the daemon lease or
// maintenance ownership). A move interrupted after the copy completes on the
// next call; a different object already under the same legacy name is an
// error, never overwritten.
func (s *Store) RetireLegacyObjects() ([]string, error) {
	if s == nil || s.state == nil {
		return nil, fmt.Errorf("statestore.closed")
	}
	present := []string{}
	candidates := slices.Clone(retiredObjectNames)
	entries, err := fs.ReadDir(s.state.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if retiredCredentialRecoveryRecordName(entry.Name()) {
			candidates = append(candidates, entry.Name())
		}
	}
	for _, name := range candidates {
		info, err := s.state.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: retired object %q is not a regular file", ErrInsecureState, name)
		}
		present = append(present, name)
	}
	if len(present) == 0 {
		return nil, nil
	}
	legacy, err := ensureDirectory(s.state, LegacyDirectory, filepath.Join(s.statePath, LegacyDirectory))
	if err != nil {
		return nil, err
	}
	defer legacy.Close()
	legacyDir, err := legacy.Open(".")
	if err != nil {
		return nil, err
	}
	defer legacyDir.Close()
	moved := []string{}
	for _, name := range present {
		payload, err := readFromRoot(s.state, name, MaxSnapshotObjectBytes)
		if err != nil {
			return moved, err
		}
		if err := createExclusiveInRoot(legacy, legacyDir, name, payload); errors.Is(err, fs.ErrExist) {
			existing, readErr := readFromRoot(legacy, name, MaxSnapshotObjectBytes)
			if readErr != nil || !bytes.Equal(existing, payload) {
				return moved, fmt.Errorf("%w: a different retired %q is already set aside", ErrInsecureState, name)
			}
		} else if err != nil {
			return moved, err
		}
		if err := s.state.Remove(name); err != nil {
			return moved, err
		}
		moved = append(moved, name)
	}
	return moved, syncDirectory(s.stateDir)
}
