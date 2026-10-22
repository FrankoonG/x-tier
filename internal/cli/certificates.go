package cli

import (
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// Real publication validates under ConfigLock. A dry run verifies the same
// references without promising that a certificate will still exist on apply.
func validateDraftCertificates(g globals, cfg configstore.Config) error {
	if g.stateStore != nil {
		return configstore.ValidateCertificateReferences(cfg, g.stateStore)
	}
	needed := false
	for _, inbound := range cfg.Inbounds {
		needed = needed || inbound.CertificateID != ""
	}
	if !needed {
		return nil
	}
	path, err := configstore.CanonicalPath(g.configPath)
	if err != nil {
		return err
	}
	store, err := statestore.Open(path)
	if err != nil {
		return err
	}
	defer store.Close()
	return configstore.ValidateCertificateReferences(cfg, store)
}
