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

type ForwardRuntime interface {
	ForwardStatus(context.Context) (any, error)
}
type forwardRuntimeKey struct{}

func WithForwardRuntime(ctx context.Context, r ForwardRuntime) context.Context {
	return context.WithValue(ctx, forwardRuntimeKey{}, r)
}
func localForward(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"forwarding.arguments", errors.New("use local forward list/status, put <id> --file <signed-intent.json>, enable/disable/remove <id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "status" {
		if len(args) != 1 {
			return invalid()
		}
		r, ok := g.ctx.Value(forwardRuntimeKey{}).(ForwardRuntime)
		if !ok || !g.daemon {
			return commandError{"forwarding.daemon_required", errors.New("forward runtime status requires daemon")}
		}
		v, err := r.ForwardStatus(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "forwarding": v})
	}
	if action == "list" {
		if len(args) != 1 {
			return invalid()
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "intents": configstore.ForwardIntents(cfg)})
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var intent configstore.ForwardIntent
	if action == "put" {
		f := flag.NewFlagSet("forward put", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		file := f.String("file", "", "")
		if f.Parse(args[2:]) != nil || f.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 64<<10)
		if err != nil {
			return err
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if configstore.ValidateJSONObject(raw) != nil || d.Decode(&intent) != nil || d.Decode(new(any)) != io.EOF || intent.Spec.ID != id {
			return invalid()
		}
	} else if len(args) != 2 {
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		if cfg.Forwarding == nil {
			cfg.Forwarding = map[string]configstore.ForwardIntent{}
		}
		switch action {
		case "put":
			cfg.Forwarding[id] = configstore.CloneForwarding(intent)
		case "remove":
			if _, ok := cfg.Forwarding[id]; !ok {
				return nil, errors.New("forwarding: unknown intent")
			}
			delete(cfg.Forwarding, id)
		case "enable", "disable":
			v, ok := cfg.Forwarding[id]
			if !ok {
				return nil, errors.New("forwarding: unknown intent")
			}
			v.Enabled = action == "enable"
			cfg.Forwarding[id] = v
		default:
			return nil, invalid()
		}
		return map[string]any{"action": action, "id": id}, nil
	})
}
