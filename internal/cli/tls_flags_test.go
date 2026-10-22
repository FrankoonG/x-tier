package cli

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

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
