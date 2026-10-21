package cli

import (
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestCLIUDPEgressExplicitNetworkLifecycle(t *testing.T) {
	cfg := cliEgressConfigWithGrant()
	path := seedConfig(t, cfg)
	source := cfg.Peers[0].NodeID
	run := func(revision string, args ...string) string {
		t.Helper()
		base := []string{"--offline", "--config", path, "--json", "--revision", revision, "local", "peer", "egress"}
		code, output := runDaemonCLI(t, append(base, args...)...)
		if code != 0 {
			t.Fatal(output)
		}
		return output
	}
	run("0", "set", "A", "--network", "udp", "--allow-private-cidrs", "10.0.0.0/8", "--allow-ports", "53")
	loaded, err := configstore.Load(path)
	if err != nil || len(loaded.NodeEgressGrants) != 2 {
		t.Fatal("CLI UDP set overwrote TCP")
	}
	for _, network := range []string{"tcp", "udp"} {
		args := []string{"--offline", "--config", path, "--json", "local", "peer", "egress", "show", "A"}
		if network == "udp" {
			args = append(args, "--network", "udp")
		}
		code, output := runCLI(t, args...)
		if code != 0 || objectField(t, decodeJSON(t, output), "node_egress_grant")["network"] != network {
			t.Fatal("CLI show did not select requested network")
		}
	}
	run("1", "revoke", "A", "--network", "tcp")
	loaded, err = configstore.Load(path)
	if err != nil || len(loaded.NodeEgressGrants) != 1 {
		t.Fatal("TCP-only revoke removed both")
	}
	if _, ok := configstore.LookupNodeEgressGrant(loaded.NodeEgressGrants, source, "udp"); !ok {
		t.Fatal("TCP-only revoke erased UDP")
	}
	run("2", "revoke", "A")
	loaded, err = configstore.Load(path)
	if err != nil || len(loaded.NodeEgressGrants) != 0 {
		t.Fatal("default revoke failed on UDP-only permission")
	}
	for _, action := range []string{"show", "revoke"} {
		code, output := runDaemonCLI(t, "--offline", "--config", path, "--json", "--revision", "3", "local", "peer", "egress", action, "A", "--network", "")
		if code == 0 || !strings.Contains(output, "network_invalid") {
			t.Fatal("explicit empty network silently changed operation scope")
		}
	}
}
