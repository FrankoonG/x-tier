package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// The CLI's --target reaches the same remote path the panel does: a read
// shows the target's state, a change lands on the target, and local-only
// commands never leave the calling node (14 §11.3, WP2.10).
func TestCLITargetRunsOnTheTargetNode(t *testing.T) {
	a, _, aPath, bPath, bID, link := remotePair(t)
	token, err := controlapi.ReadToken(controlapi.TokenPath(a.configPath))
	if err != nil {
		t.Fatal(err)
	}
	conn := cli.RealmConnection{Control: a.Addr(), Token: token, JSON: true}
	run := func(stdin string, args ...string) (int, []byte, []byte) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := cli.RunTarget(context.Background(), conn, bID, args, strings.NewReader(stdin), &stdout, &stderr)
		return code, stdout.Bytes(), stderr.Bytes()
	}
	code, out, errOut := run("", "local", "inbound", "list")
	if code != 0 || !bytes.Contains(out, []byte(`"id":"b-entry"`)) {
		t.Fatalf("remote inbound list: %d %s %s", code, out, errOut)
	}
	body, _ := json.Marshal(controlapi.InboundStateRequest{DomainMutationRequest: domainMutationRequest(0, "98000000000000000000000000000001"), ID: "b-entry", Enabled: false})
	code, out, errOut = run(string(body), "api", "PATCH", controlapi.DomainInboundStatePath)
	if code != 0 || !bytes.Contains(out, []byte(`"outcome":"applied"`)) {
		t.Fatalf("remote disable: %d %s %s", code, out, errOut)
	}
	if cfg := loadTestConfig(t, bPath); cfg.Inbounds[0].Enabled {
		t.Fatal("the CLI's remote change did not land on the target")
	}
	if cfg := loadTestConfig(t, aPath); !cfg.Inbounds[0].Enabled || cfg.Revision != 0 {
		t.Fatal("the CLI's remote change touched the calling node")
	}
	// The usual inbound command names the target's revision and lands
	// there too.
	conn.Revision = 1
	code, out, errOut = run("", "local", "inbound", "update", "b-entry", "--name", "renamed-remotely")
	conn.Revision = 0
	if code != 0 || !bytes.Contains(out, []byte(`"outcome":"applied"`)) {
		t.Fatalf("remote inbound update: %d %s %s", code, out, errOut)
	}
	if cfg := loadTestConfig(t, bPath); cfg.Inbounds[0].Name != "renamed-remotely" {
		t.Fatal("the remote inbound update did not land on the target")
	}
	calls := link.called()
	for _, args := range [][]string{{"realm", "list"}, {"api", "POST", controlapi.DomainRealmLeavePath}, {"api", "GET", controlapi.DomainIdentityPath}} {
		code, out, _ := run(`{"api_version":1}`, args...)
		if code == 0 || !bytes.Contains(out, []byte(`"remote.target_forbidden"`)) {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
	if link.called() != calls {
		t.Fatal("a local-only command was forwarded")
	}
	// The daemon's refusal reaches the CLI as the domain error it is.
	link.mu.Lock()
	link.targets = nil
	link.mu.Unlock()
	code, out, _ = run("", "local", "status")
	if code == 0 || !bytes.Contains(out, []byte(`"domain.remote_target_forbidden"`)) {
		t.Fatalf("no full control: %d %s", code, out)
	}
}
