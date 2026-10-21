package cli

import (
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestCLIAllowsPairwiseTransportProfileWithoutCredentialFile(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	args := []string{"--json", "--revision", "0", "local", "xray", "profile", "add", "transport-only", "--kind", "vless", "--pairwise", "--transport", "tcp", "--security", "none", "--allow-insecure-plaintext"}
	code, out := runStoreDaemonCLI(t, store, args...)
	if code != 0 || !strings.Contains(out, `"credential_mode": "pairwise"`) {
		t.Fatal("pairwise transport profile CLI rejected", out)
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	profile := cfg.XrayProfiles["transport-only"]
	if profile.VLESS == nil || profile.VLESS.CredentialMode != "pairwise" || profile.VLESS.UUID != "" {
		t.Fatal("CLI persisted a generated/shared carrier UUID")
	}
	args = append(args, "--credential-file", "must-not-be-read")
	if code, out := runStoreDaemonCLI(t, store, args...); code == 0 || !strings.Contains(out, "config.profile_option_unavailable") {
		t.Fatal("pairwise profile accepted a static credential source", out)
	}
}
