package cli

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestRemoteScopeUsesFinalParsedPurposeAndCurrentResource(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.Inbounds = []configstore.InboundConfig{{ID: "node-in", Purpose: "node", Protocol: "vless"}}
	for _, args := range [][]string{
		{"local", "inbound", "update", "node-in", "-purpose", "user"},
		{"local", "inbound", "update", "node-in", "--purpose", "user", "extra", "--purpose", "node"},
		{"local", "inbound", "update", "node-in", "--purpose", "node", "--purpose", "user"},
	} {
		ctx := WithScopedCommand(WithRemoteScopes(context.Background(), []string{"node.write"}), args)
		if CheckTargetScope(ctx, cfg) == nil {
			t.Fatal("node scope acquired user ingress authority", args)
		}
	}
	args := []string{"local", "inbound", "add", "user-in", "--purpose", "user", "--protocol", "socks"}
	ctx := WithScopedCommand(WithRemoteScopes(context.Background(), []string{"user.write"}), args)
	if err := CheckTargetScope(ctx, cfg); err != nil {
		t.Fatal("explicit user scope refused", err)
	}
	ctx = WithScopedCommand(WithRemoteScopes(context.Background(), []string{"node.write"}), []string{"local", "inbound", "disable", "node-in"})
	if err := CheckTargetScope(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Inbounds[0].Purpose = "user"
	if CheckTargetScope(ctx, cfg) == nil {
		t.Fatal("stale node resource scope survived target-local purpose change")
	}
}

func TestRemoteStatusHidesMigrationIDsFromPartialReaders(t *testing.T) {
	stdout := `{"ok":true,"inbounds":[{"id":"n","purpose":"node"},{"id":"u","purpose":"user"},{"id":"b","purpose":"both"}],` +
		`"warnings":[{"code":"config.migration.user_route_disabled","message":"m","count":1,"ids":["alice"]}]}`
	read := func(allow ...string) map[string]any {
		t.Helper()
		response, err := filterRemoteNodeRead(controlapi.Request{Args: []string{"local", "status"}}, allow, configstore.DefaultConfig(), controlapi.Response{Stdout: stdout})
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(response.Stdout), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	inboundIDs := func(doc map[string]any) []string {
		ids := []string{}
		for _, entry := range doc["inbounds"].([]any) {
			ids = append(ids, entry.(map[string]any)["id"].(string))
		}
		return ids
	}
	partial := read("node.read")
	if got := inboundIDs(partial); !slices.Equal(got, []string{"n"}) {
		t.Fatalf("node reader saw inbounds %v", got)
	}
	warning := partial["warnings"].([]any)[0].(map[string]any)
	if _, leaked := warning["ids"]; leaked || warning["count"] != float64(1) || warning["code"] != "config.migration.user_route_disabled" {
		t.Fatalf("node reader warning = %v", warning)
	}
	full := read("node.read", "user.read", "policy.read")
	if got := inboundIDs(full); !slices.Equal(got, []string{"n", "u", "b"}) {
		t.Fatalf("full reader saw inbounds %v", got)
	}
	if ids := full["warnings"].([]any)[0].(map[string]any)["ids"]; ids == nil {
		t.Fatal("full reader lost warning IDs")
	}
}
