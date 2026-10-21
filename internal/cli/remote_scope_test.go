package cli

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestRemoteScopeUsesFinalParsedPurposeAndCurrentResource(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{{ID: "node-in", Purpose: "node", Protocol: "vless"}}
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
	cfg.NodeInbound[0].Purpose = "user"
	if CheckTargetScope(ctx, cfg) == nil {
		t.Fatal("stale node resource scope survived target-local purpose change")
	}
}
