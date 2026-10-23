package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func TestTargetCommandsMapToRemoteRoutes(t *testing.T) {
	body := filepath.Join(t.TempDir(), "body.json")
	if err := os.WriteFile(body, []byte(`{"api_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args         []string
		stdin        string
		method, path string
		mutating     bool
		code         string
	}{
		{args: []string{"local", "status"}, method: http.MethodGet, path: controlapi.DomainLocalPath},
		{args: []string{"local", "inbound", "list"}, method: http.MethodGet, path: controlapi.DomainInboundsPath},
		{args: []string{"local", "settings", "show"}, method: http.MethodGet, path: controlapi.DomainSettingsPath},
		{args: []string{"transit"}, method: http.MethodGet, path: controlapi.DomainTransitPath},
		{args: []string{"api", "GET", controlapi.DomainTransitPath}, method: http.MethodGet, path: controlapi.DomainTransitPath},
		{args: []string{"transit", "revoke", "lease-1"}, code: "remote.target_unsupported"},
		{args: []string{"api", "get", controlapi.DomainRulesPath}, method: http.MethodGet, path: controlapi.DomainRulesPath},
		{args: []string{"api", "PATCH", controlapi.DomainSettingsPath}, stdin: `{"api_version":1}`, method: http.MethodPatch, path: controlapi.DomainSettingsPath, mutating: true},
		{args: []string{"api", "PUT", controlapi.DomainRulesPath, "--file", body}, method: http.MethodPut, path: controlapi.DomainRulesPath, mutating: true},
		{args: []string{"realm", "list"}, code: "remote.target_forbidden"},
		{args: []string{"realm", "token", "x"}, code: "remote.target_forbidden"},
		{args: []string{"remote", "exec"}, code: "remote.target_forbidden"},
		{args: []string{"web", "account", "set"}, code: "remote.target_forbidden"},
		{args: []string{"local", "identity", "show"}, code: "remote.target_forbidden"},
		{args: []string{"api", "GET", controlapi.DomainIdentityPath}, code: "remote.target_forbidden"},
		{args: []string{"api", "POST", controlapi.DomainRealmTokenPath}, code: "remote.target_forbidden"},
		{args: []string{"api", "POST", controlapi.DomainConfigRestorePath}, code: "remote.target_forbidden"},
		{args: []string{"api", "POST", controlapi.CommandPath}, code: "remote.route_unknown"},
		{args: []string{"api", "GET", controlapi.DomainLocalPath, "--file", body}, code: "remote.body_forbidden"},
		{args: []string{"api", "PATCH", controlapi.DomainSettingsPath}, stdin: "not json", code: "remote.body_invalid"},
		{args: []string{"api", "PATCH", controlapi.DomainSettingsPath}, code: "remote.body_invalid"},
		{args: []string{"local", "inbound", "add"}, code: "remote.target_unsupported"},
		{args: []string{"local", "inbound", "update", "socks-u", "--name", "renamed"}, method: http.MethodPatch, path: controlapi.DomainInboundsPath, mutating: true},
		{args: []string{"local", "inbound", "add", "socks-u", "--protocol", "socks", "--purpose", "user"}, method: http.MethodPost, path: controlapi.DomainInboundsPath, mutating: true},
		{args: []string{"local", "inbound", "remove", "socks-u"}, method: http.MethodDelete, path: controlapi.DomainInboundsPath, mutating: true},
		{args: []string{"local", "inbound", "disable", "socks-u", "--reason", "x"}, method: http.MethodPatch, path: controlapi.DomainInboundStatePath, mutating: true},
		{args: []string{"local", "inbound", "update", "socks-u", "--bogus"}, code: "remote.target_unsupported"},
		{args: []string{"local", "inbound", "frob", "socks-u"}, code: "remote.target_unsupported"},
		{args: []string{"api"}, code: "remote.target_unsupported"},
	} {
		call, err := parseTargetCall(tc.args, strings.NewReader(tc.stdin), 0)
		if tc.code != "" {
			if errorCode(err) != tc.code {
				t.Fatalf("%v: %v, want %s", tc.args, err, tc.code)
			}
			continue
		}
		if err != nil || call.method != tc.method || call.path != tc.path || call.mutating != tc.mutating {
			t.Fatalf("%v: %+v %v", tc.args, call, err)
		}
	}
	// A remote inbound update carries the target's revision, a request ID
	// and only the fields given.
	call, err := parseTargetCall([]string{"local", "inbound", "update", "socks-u", "--name", "renamed"}, strings.NewReader(""), 7)
	if err != nil {
		t.Fatal(err)
	}
	var update controlapi.InboundUpdateRequest
	if json.Unmarshal(call.body, &update) != nil || update.Revision != 7 || update.RequestID == "" || update.ID != "socks-u" ||
		update.Name == nil || *update.Name != "renamed" || update.Listen != nil || update.ManagedUsers != nil {
		t.Fatalf("remote update body %s", call.body)
	}
}

func TestTargetIsNamedOnlyByALocalProcess(t *testing.T) {
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		daemon bool
		args   []string
		code   string
	}{
		// Inside the daemon (the command endpoint, SSH remote) a target is
		// never honoured: the command would otherwise run here.
		{true, []string{"--json", "--target", string(node.NodeID()), "local", "status"}, "remote.local_process_required"},
		{false, []string{"--json", "--target", "", "local", "status"}, "remote.target_invalid"},
		{false, []string{"--json", "--target", "node-elsewhere", "local", "status"}, "remote.target_invalid"},
		{false, []string{"--json", "--offline", "--target", string(node.NodeID()), "local", "status"}, "remote.daemon_required"},
		{false, []string{"--json", "--dry-run", "--target", string(node.NodeID()), "api", "PATCH", controlapi.DomainSettingsPath}, "remote.dry_run_in_body"},
	} {
		var stdout, stderr bytes.Buffer
		var result ExecutionResult
		if tc.daemon {
			result = RunDaemonContext(context.Background(), tc.args, &stdout, &stderr)
		} else {
			result = ExecutionResult{ExitCode: Run(tc.args, &stdout, &stderr)}
		}
		var failure struct {
			ErrorCode string `json:"error_code"`
		}
		if result.ExitCode == 0 || json.Unmarshal(stdout.Bytes(), &failure) != nil || failure.ErrorCode != tc.code {
			t.Fatalf("%v: exit %d stdout %s stderr %s, want %s", tc.args, result.ExitCode, stdout.Bytes(), stderr.Bytes(), tc.code)
		}
	}
}
