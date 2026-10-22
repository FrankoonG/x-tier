package configstore

import (
	"os"
	"path/filepath"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// preparePathConfigPublication normalizes, validates and encodes one
// configuration for publication at configPath.
func preparePathConfigPublication(configPath string, cfg Config) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return nil, err
	}
	normalize(&cfg)
	return EncodeDocument(cfg)
}

// prepareStoreConfigPublication additionally checks the certificate
// references against the state store that will hold the configuration.
func prepareStoreConfigPublication(store *statestore.Store, cfg Config) ([]byte, error) {
	normalize(&cfg)
	if err := ValidateCertificateReferences(cfg, store); err != nil {
		return nil, err
	}
	return EncodeDocument(cfg)
}
