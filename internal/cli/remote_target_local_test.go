package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// --target is a global flag (14 §11.3): the daemon status, rules, routes,
// settings and the transit setting map to the routes the panel uses, and a
// put carries the creation it falls back to when the target has none.
func TestTargetMapsStatusRulesRoutesAndSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(name, doc string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if _, err := controlapi.CreateToken(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rule := write("rule.json", `{"version":1,"id":"from-a1","name":"from-a1","enabled":true,"priority":10,"type":"ip","targets":["192.0.2.0/24"],"action":"block"}`)
	routeFile := write("route.json", `{"id":"to-b","name":"to-b","enabled":true,"terminal_node_id":"xtier-v2-ed25519-b","networks":["tcp"],"strategy":"selector","paths":[{"id":"p1","hops":[{"node_id":"xtier-v2-ed25519-b"}]}]}`)
	transit := write("transit.json", `{"serve":false,"port_mapping":{"enabled":false,"port_range":null},"kernel":null}`)
	for _, tc := range []struct {
		args         []string
		method, path string
		mutating     bool
		create       bool
		code         string
	}{
		{args: []string{"daemon", "status"}, method: http.MethodGet, path: controlapi.DomainStatusPath},
		{args: []string{"local", "rule", "list"}, method: http.MethodGet, path: controlapi.DomainRulesPath},
		{args: []string{"local", "rule", "put", "from-a1", "--file", rule}, method: http.MethodPut, path: controlapi.DomainRulesPath, mutating: true, create: true},
		{args: []string{"local", "rule", "put", "other", "--file", rule}, code: "rule.arguments"},
		{args: []string{"local", "rule", "remove", "from-a1"}, method: http.MethodDelete, path: controlapi.DomainRulesPath, mutating: true},
		{args: []string{"local", "rule", "enable", "from-a1"}, method: http.MethodPatch, path: controlapi.DomainRuleStatePath, mutating: true},
		{args: []string{"local", "route", "list"}, method: http.MethodGet, path: controlapi.DomainRouteIntentsPath},
		{args: []string{"local", "route", "explain", "to-b"}, method: http.MethodPost, path: controlapi.DomainRouteIntentExplainPath},
		{args: []string{"local", "route", "put", "to-b", "--file", routeFile}, method: http.MethodPut, path: controlapi.DomainRouteIntentsPath, mutating: true, create: true},
		{args: []string{"local", "route", "disable", "to-b"}, method: http.MethodPatch, path: controlapi.DomainRouteIntentStatePath, mutating: true},
		{args: []string{"local", "settings", "set", "--max-path-hops", "3"}, method: http.MethodPatch, path: controlapi.DomainSettingsPath, mutating: true},
		{args: []string{"local", "settings", "set", "--bogus"}, code: "remote.target_unsupported"},
		{args: []string{"local", "transit", "show"}, method: http.MethodGet, path: controlapi.DomainSettingsPath},
		{args: []string{"local", "transit", "set", "--file", transit}, method: http.MethodPatch, path: controlapi.DomainSettingsPath, mutating: true},
		{args: []string{"local", "user", "list"}, code: "remote.target_unsupported"},
	} {
		call, err := parseTargetCall(tc.args, strings.NewReader(""), 4)
		if tc.code != "" {
			if errorCode(err) != tc.code {
				t.Fatalf("%v: %v, want %s", tc.args, err, tc.code)
			}
			continue
		}
		if err != nil || call.method != tc.method || call.path != tc.path || call.mutating != tc.mutating || (call.create != nil) != tc.create {
			t.Fatalf("%v: %+v %v", tc.args, call, err)
		}
	}
	call, err := parseTargetCall([]string{"local", "rule", "put", "from-a1", "--file", rule}, strings.NewReader(""), 4)
	if err != nil {
		t.Fatal(err)
	}
	var replace, create controlapi.RulePutRequest
	if json.Unmarshal(call.body, &replace) != nil || json.Unmarshal(call.create, &create) != nil || replace.Create || !create.Create ||
		replace.Revision != 4 || create.Revision != 4 || replace.Rule.ID != "from-a1" || create.Rule.Targets[0] != "192.0.2.0/24" {
		t.Fatalf("rule put bodies %s / %s", call.body, call.create)
	}
	call, err = parseTargetCall([]string{"local", "settings", "set", "--max-path-hops", "3"}, strings.NewReader(""), 4)
	var settings controlapi.SettingsUpdateRequest
	if err != nil || json.Unmarshal(call.body, &settings) != nil || settings.Settings.MaxPathHops == nil || *settings.Settings.MaxPathHops != 3 ||
		settings.Settings.LogLevel != nil {
		t.Fatalf("settings body %s %v", call.body, err)
	}
	if !targetObjectUnknown([]byte(`{"ok":false,"error_code":"config.rule_unknown","outcome":"not_applied"}`)) ||
		targetObjectUnknown([]byte(`{"ok":false,"error_code":"config.rule_unknown","outcome":"indeterminate"}`)) ||
		targetObjectUnknown([]byte(`{"ok":false,"error_code":"config.revision_conflict"}`)) {
		t.Fatal("targetObjectUnknown")
	}
}
