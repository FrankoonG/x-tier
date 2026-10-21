package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

type UserRuntime interface {
	UserUsage(context.Context, string) (any, error)
	UserSessions(context.Context, string) (any, error)
	KickUserSessions(context.Context, string, string) error
}
type userRuntimeKey struct{}

func WithUserRuntime(ctx context.Context, runtime UserRuntime) context.Context {
	return context.WithValue(ctx, userRuntimeKey{}, runtime)
}
func userKickCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "user" && args[2] == "kick"
}
func runtimeSideEffectCommand(args []string) bool {
	return traversalMutationCommand(args) || bootstrapExchangeCommand(args) || userKickCommand(args) || bookSyncCommand(args) || connectivityMutationCommand(args)
}
func connectivityMutationCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "connectivity" && args[2] == "mapping" && (args[3] == "add" || args[3] == "renew" || args[3] == "remove")
}
func localUser(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"user.arguments", errors.New("use local user list, show/usage/sessions <id>, put <id> --file <private-user.json>, enable/disable/remove/reset-traffic <id>, or kick <id> [--session <id>]")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "share" {
		return localUserShare(g, args[1:], out)
	}
	if action == "import" {
		return localUserImport(g, args[1:], out)
	}
	if action == "usage" || action == "sessions" || action == "kick" {
		if len(args) < 2 || g.dryRun {
			return invalid()
		}
		runtime, ok := g.ctx.Value(userRuntimeKey{}).(UserRuntime)
		if !g.daemon || !ok {
			return commandError{"user.runtime_required", errors.New("user runtime operations require the owning daemon")}
		}
		if action == "kick" {
			flags := flag.NewFlagSet("user kick", flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			session := flags.String("session", "", "")
			if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
				return invalid()
			}
			if err := runtime.KickUserSessions(g.ctx, args[1], *session); err != nil {
				return err
			}
			if err := writeOutput(g, out, map[string]any{"ok": true, "user_id": args[1], "session_id": *session, "disconnected": true}); err != nil {
				return commandError{"user.kick_outcome_unknown", errors.Join(configstore.ErrCommitOutcomeUnknown, err)}
			}
			return nil
		}
		if len(args) != 2 {
			return invalid()
		}
		var view any
		var err error
		if action == "usage" {
			view, err = runtime.UserUsage(g.ctx, args[1])
		} else {
			view, err = runtime.UserSessions(g.ctx, args[1])
		}
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, action: view})
	}
	if action == "list" || action == "show" {
		if action == "list" && len(args) != 1 || action == "show" && len(args) != 2 {
			return invalid()
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		if action == "list" {
			return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "users": configstore.PublicUsers(cfg)})
		}
		u, ok := cfg.Users[args[1]]
		if !ok {
			return commandError{"user.unknown", errors.New("user does not exist")}
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "user": configstore.PublicUserView(u)})
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var user configstore.User
	if action == "put" {
		flags := flag.NewFlagSet("user put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 64<<10)
		if err != nil {
			return commandError{"user.file", errors.New("cannot read protected user configuration")}
		}
		defer clear(raw)
		if configstore.ValidateJSONObject(raw) != nil {
			return invalid()
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&user) != nil || d.Decode(new(any)) != io.EOF || user.ID != id {
			return invalid()
		}
	} else if action != "remove" && action != "enable" && action != "disable" && action != "reset-traffic" || len(args) != 2 {
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		var next configstore.Config
		var err error
		switch action {
		case "put":
			next, err = configstore.PutUser(*cfg, user)
		case "remove":
			next, err = configstore.RemoveUser(*cfg, id)
		case "enable", "disable":
			next, err = configstore.SetUserEnabled(*cfg, id, action == "enable")
		case "reset-traffic":
			next, err = configstore.ResetUserTraffic(*cfg, id)
		}
		if err != nil {
			return nil, err
		}
		if err = compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"action": "user-" + action, "id": id}, nil
	})
}

func traversalMutationCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "traversal" && (args[2] == "prepare" || args[2] == "accept" || args[2] == "remove")
}
