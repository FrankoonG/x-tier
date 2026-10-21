package statestore

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// InstanceID returns the random identity of this already-open protected store.
// It rereads the pinned-root manifest and never creates or repairs one. ConfigKey
// alone identifies a normalized filename and is not a cross-directory identity.
func (s *Store) InstanceID() (string, error) {
	if s == nil || s.state == nil {
		return "", fmt.Errorf("statestore.closed")
	}
	payload, err := readFromRoot(s.state, "manifest.v2.json", maxManifestSize)
	if err != nil {
		return "", fmt.Errorf("statestore.manifest_read: %w", err)
	}
	value, err := decodeManifest(payload)
	if err != nil {
		return "", fmt.Errorf("statestore.manifest_invalid: %w", err)
	}
	if value.Version != manifestVersion || value.Kind != manifestKind || value.ConfigKey != s.configKey || len(value.StoreID) != 32 || strings.ToLower(value.StoreID) != value.StoreID {
		return "", fmt.Errorf("statestore.manifest_mismatch")
	}
	if _, err := hex.DecodeString(value.StoreID); err != nil {
		return "", fmt.Errorf("statestore.manifest_store_id: %w", err)
	}
	return value.StoreID, nil
}
