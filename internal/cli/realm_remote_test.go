package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/remotecontrol"
)

// SSH remote reads realms as node reads and does nothing else with them: no
// token export, no membership change (14 WP2.7, 11 §14.2).
func TestSSHRemoteClassifiesRealmCommands(t *testing.T) {
	realmID := "realm-AAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, args := range [][]string{
		{"realm", "list"}, {"realm", "show", realmID}, {"realm", "members", realmID}, {"realm", "events", realmID},
		{"realm", "credentials", realmID, "--inbound", "node-in"}, {"realm", "tree"}, {"realm", "tree", realmID},
	} {
		op, err := remotecontrol.Classify(args)
		if err != nil || op.Scope != "node.read" || op.Mutation {
			t.Fatalf("%v: op=%+v err=%v", args, op, err)
		}
		request := controlapi.Request{Args: args, RequestID: "0123456789abcdef0123456789abcdef", Revision: -1}
		if _, err := remotecontrol.ValidateCommand(request, []string{"node.read"}); err != nil {
			t.Fatalf("%v refused with node.read: %v", args, err)
		}
		if _, err := remotecontrol.ValidateCommand(request, []string{"user.read"}); !errors.Is(err, remotecontrol.ErrCommand) {
			t.Fatalf("%v accepted without node.read", args)
		}
		ctx := WithScopedCommand(WithRemoteScopes(context.Background(), []string{"node.read"}), args)
		if err := CheckTargetScope(ctx, configstore.DefaultConfig()); err != nil {
			t.Fatalf("%v refused on the target: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"realm", "token", realmID}, {"realm", "token", realmID, "--out", "/tmp/t"}, {"realm", "join"}, {"realm", "join", "--file", "t"},
		{"realm", "create", "--name", "x"}, {"realm", "rename", realmID, "--name", "x"}, {"realm", "leave", realmID},
		{"realm", "kick", realmID, "node"}, {"realm", "rotate", realmID}, {"realm", "adopt", realmID}, {"realm"}, {"realm", "unknown"},
	} {
		if _, err := remotecontrol.Classify(args); !errors.Is(err, remotecontrol.ErrCommand) {
			t.Fatalf("%v was admitted to SSH remote", args)
		}
		ctx := WithScopedCommand(WithRemoteScopes(context.Background(), []string{"node.read", "node.write", "user.read", "user.write", "policy.read", "policy.write"}), args)
		if CheckTargetScope(ctx, configstore.DefaultConfig()) == nil {
			t.Fatalf("%v passed the target scope check", args)
		}
	}
}
