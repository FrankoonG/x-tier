package cli

import (
	"os"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestCLIProfileTLSOptionsReachStoredProfile(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	// Seed creates a protected Windows DACL as well as POSIX 0600; truncating
	// this test-only file retains that protection for the credential fixture.
	credentialFile := seedConfig(t, configstore.DefaultConfig())
	if err := os.WriteFile(credentialFile, []byte("d342d11e-d424-4583-b36e-524ab1f0afa4"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, output := runDaemonCLI(t, "--offline", "--config", path, "--json", "--revision", "0",
		"local", "xray", "profile", "add", "tls-link", "--kind", "vless", "--credential-file", credentialFile,
		"--security", "tls", "--server-name", "node.example.com")
	if code != 0 {
		t.Fatalf("TLS profile was rejected: %d %s", code, output)
	}
	cfg, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := cfg.XrayProfiles["tls-link"].VLESS
	if profile == nil || profile.Security != "tls" || profile.ServerName != "node.example.com" || profile.AllowInsecurePlaintext {
		t.Fatal("TLS flags did not reach the stored profile")
	}
}

func TestCLICertificateReferenceFailsClosedWhenMissing(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	code, _ := runDaemonCLI(t, "--offline", "--config", path, "--json", "--revision", "0",
		"local", "inbound", "set", "node-vless", "--listen", "127.0.0.1:24443", "--certificate", "missing")
	if code == 0 {
		t.Fatal("missing TLS certificate was accepted")
	}
	cfg, err := configstore.Load(path)
	if err != nil || cfg.Revision != 0 || len(cfg.NodeInbound) != 0 {
		t.Fatal("rejected TLS reference changed the config")
	}
}
