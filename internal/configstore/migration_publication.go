package configstore

import (
	"errors"
	"io/fs"
	"math"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// PrepareMigrationPublication prepares a candidate only on a new snapshot
// staging store with no config file. The caller owns ConfigLock and the entire
// import lifecycle. No runnable configuration is published by this method.
func PrepareMigrationPublication(store *statestore.Store, base, candidate Config) ([]byte, error) {
	if store == nil || base.Revision < 0 || base.Revision == math.MaxInt64 || candidate.Revision != base.Revision+1 || candidate.Node.NodeID != base.Node.NodeID || candidate.Node.PublicKey != base.Node.PublicKey {
		return nil, configErrorf("config.migration_candidate_invalid")
	}
	if _, err := store.ReadConfig(maxConfigFileBytes); !errors.Is(err, fs.ErrNotExist) {
		return nil, configErrorf("config.migration_requires_unpublished_store")
	}
	if err := Validate(base); err != nil {
		return nil, err
	}
	if err := ValidateStoredRevisionEvidence(store, base); err != nil {
		return nil, err
	}
	ledger, exists, err := loadStorePeerCredentialLedger(store)
	if err != nil {
		return nil, err
	}
	if err := validateConfigMatchesCredentialLedger(base, ledger, exists); err != nil {
		return nil, err
	}
	payload, err := prepareStoreConfigPublication(store, candidate)
	if err != nil {
		return nil, err
	}
	if err := persistStoreConfigRevisionHighWater(store, candidate.Revision); err != nil {
		clear(payload)
		return nil, err
	}
	return payload, nil
}
