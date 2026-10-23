package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

// `xtierctl transit` is a read of the typed route by the local process: it
// takes no arguments (there is nothing to revoke), needs the daemon, and is
// not a command the daemon runs itself.
func TestTransitCommandIsALocalReadOfTheDaemon(t *testing.T) {
	path := seedConfig(t, configstore.Config{Revision: 1, Node: node("A"), System: configstore.DefaultConfig().System})
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"--offline", "--config", path, "--json", "transit"}, "transit.daemon_required"},
		{[]string{"--offline", "--config", path, "--json", "transit", "revoke", "lease-1"}, "transit.arguments"},
	} {
		code, out := runCLI(t, tc.args...)
		var answer map[string]any
		if code != 1 || json.Unmarshal([]byte(out), &answer) != nil || answer["error_code"] != tc.code {
			t.Fatalf("%v: %d %s, want %s", tc.args, code, out, tc.code)
		}
	}
	var stdout, stderr bytes.Buffer
	result := RunDaemonContext(context.Background(), []string{"--json", "transit"}, &stdout, &stderr)
	var answer map[string]any
	if result.ExitCode != 1 || json.Unmarshal(stdout.Bytes(), &answer) != nil || answer["error_code"] != "transit.local_process_required" {
		t.Fatalf("daemon-side transit = %d %s %s", result.ExitCode, stdout.Bytes(), stderr.Bytes())
	}
	stdout.Reset()
	if code := RunTransit(context.Background(), TransitConnection{JSON: true}, []string{"extra"}, &stdout, &stderr); code != 1 ||
		!bytes.Contains(stdout.Bytes(), []byte("transit.arguments")) {
		t.Fatalf("extra argument = %d %s", code, stdout.Bytes())
	}
}
