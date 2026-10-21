package statestore

import (
	"errors"
	"path/filepath"
)

// WriteSecretExportExclusive writes an operator-requested credential export.
// It uses the same pinned-parent, no-follow, private ACL and atomic exclusive
// creation rules as protected state. Existing files are never replaced.
func WriteSecretExportExclusive(path string, payload []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(payload) == 0 || len(payload) > 4<<20 {
		return errors.New("statestore: invalid secret export destination or size")
	}
	root, err := openPinnedRoot(filepath.Dir(path))
	if err != nil {
		return errors.New("statestore: secret export parent unavailable")
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return errors.New("statestore: secret export parent unavailable")
	}
	defer directory.Close()
	return createExclusiveInRoot(root, directory, filepath.Base(path), payload)
}
