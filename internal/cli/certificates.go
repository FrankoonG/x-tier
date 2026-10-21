package cli

import (
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Real publication validates under ConfigLock. A dry run verifies the same
// references without promising that a certificate will still exist on apply.
func validateDraftCertificates(g globals, cfg configstore.Config) error {
	if g.stateStore != nil {
		return configstore.ValidateCertificateReferences(cfg, g.stateStore)
	}
	needed := false
	for _, inbound := range cfg.NodeInbound {
		needed = needed || inbound.CertificateID != ""
	}
	for _, profile := range cfg.XrayProfiles {
		needed = needed || (profile.VLESS != nil && profile.VLESS.CACertificateID != "")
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

func compileCLIProfile(g globals, profile configstore.XrayProfile) error {
	if g.stateStore != nil {
		return xrayconfig.CompileProfileWithCertificates(profile, g.stateStore)
	}
	if profile.VLESS == nil || profile.VLESS.CACertificateID == "" {
		return xrayconfig.CompileProfile(profile)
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
	return xrayconfig.CompileProfileWithCertificates(profile, store)
}
