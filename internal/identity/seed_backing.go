package identity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// ErrSeedConflict reports a node whose state-store seed object and legacy
// seed file hold different seeds. Either path alone would yield a different
// NodeID, and with it a different identity in every realm, so loading fails
// closed instead of picking one (11 §5.4).
var ErrSeedConflict = errors.New("identity: state-store seed and legacy seed file differ")

// LegacySeedPath returns the seed file used before the state store existed,
// keystore/node-seed.v1.json beside the config file. The state store's legacy
// migration copies it into the IdentitySeed object and leaves it in place.
func LegacySeedPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "keystore", "node-seed.v1.json")
}

// SeedBacking is the one way to reach a node's seed. A seed has two possible
// homes: the IdentitySeed object of the state store and the legacy seed file.
// Both hold the same envelope (MarshalSeedEnvelope), so the same seed yields
// the same NodeID through either; SeedBacking makes sure no caller can end up
// with a different seed depending on which home it looked in (11 §5.4):
//
//   - With a store, the object is authoritative. A legacy file that loads
//     must hold the same seed, or loading fails with ErrSeedConflict.
//   - With a store but no object yet (migration pending), a legacy file that
//     loads is used as is, so the node keeps its NodeID. A legacy file that
//     exists but does not load is an error, never a reason to start afresh.
//   - Without a store, the legacy file is the only home.
//   - Creating a seed is refused while either home already holds one.
type SeedBacking struct {
	// Store is the open state store, or nil when the caller runs without one.
	Store *statestore.Store
	// LegacyPath is the legacy seed file, normally LegacySeedPath(config).
	// Empty means the caller has no legacy home, which requires a Store.
	LegacyPath string
}

// NewSeedBacking returns the backing for a node with this state store (nil
// when the caller has none) and config file path.
func NewSeedBacking(store *statestore.Store, configPath string) SeedBacking {
	backing := SeedBacking{Store: store}
	if configPath != "" {
		backing.LegacyPath = LegacySeedPath(configPath)
	}
	return backing
}

// LoadSeed returns the node's seed under the rules on SeedBacking. A node
// with no seed in either home gets an error matching fs.ErrNotExist.
func (b SeedBacking) LoadSeed() (NodeSeed, error) {
	if b.Store == nil {
		if b.LegacyPath == "" {
			return NodeSeed{}, fs.ErrInvalid
		}
		return LoadSeed(b.LegacyPath)
	}
	stored, err := LoadStoreSeed(b.Store)
	switch {
	case err == nil:
		if b.LegacyPath != "" {
			if legacy, legacyErr := LoadSeed(b.LegacyPath); legacyErr == nil && !legacy.Equal(stored) {
				return NodeSeed{}, ErrSeedConflict
			}
		}
		return stored, nil
	case errors.Is(err, fs.ErrNotExist) && b.LegacyPath != "":
		legacy, legacyErr := LoadSeed(b.LegacyPath)
		if legacyErr == nil {
			return legacy, nil
		}
		if !errors.Is(legacyErr, fs.ErrNotExist) {
			return NodeSeed{}, legacyErr
		}
		return NodeSeed{}, err
	default:
		return NodeSeed{}, err
	}
}

// Load derives the node identity from LoadSeed.
func (b SeedBacking) Load() (*Identity, error) {
	seed, err := b.LoadSeed()
	if err != nil {
		return nil, err
	}
	return FromSeed(seed)
}

// CreateSeed generates a seed in the backing's authoritative home: the state
// store object when there is a store, the legacy file otherwise. It refuses,
// with ErrAlreadyExists and fs.ErrExist, when either home already holds one.
func (b SeedBacking) CreateSeed() (NodeSeed, error) {
	if b.Store == nil {
		if b.LegacyPath == "" {
			return NodeSeed{}, fs.ErrInvalid
		}
		return CreateSeed(b.LegacyPath)
	}
	if b.LegacyPath != "" {
		if _, err := os.Lstat(b.LegacyPath); err == nil {
			return NodeSeed{}, errors.Join(ErrAlreadyExists, fs.ErrExist)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return NodeSeed{}, fmt.Errorf("inspect legacy node seed file: %w", err)
		}
	}
	return CreateStoreSeed(b.Store)
}

// Create generates a seed with CreateSeed and derives its identity.
func (b SeedBacking) Create() (*Identity, error) {
	seed, err := b.CreateSeed()
	if err != nil {
		return nil, err
	}
	return FromSeed(seed)
}
