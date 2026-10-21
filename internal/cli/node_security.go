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

type NodeSecurityRuntime interface {
	NodeSecurityStatus(context.Context, string) (any, error)
}
type nodeSecurityRuntimeKey struct{}

func WithNodeSecurityRuntime(ctx context.Context, runtime NodeSecurityRuntime) context.Context {
	return context.WithValue(ctx, nodeSecurityRuntimeKey{}, runtime)
}

func localNodeSecurity(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"node_security.arguments", errors.New("use local node-security list, show <id>, status [id], put <id> --file <binding.json>, or remove <id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "status" {
		if len(args) > 2 || g.dryRun {
			return invalid()
		}
		runtime, ok := g.ctx.Value(nodeSecurityRuntimeKey{}).(NodeSecurityRuntime)
		if !g.daemon || !ok {
			return commandError{"node_security.runtime_required", errors.New("node security status requires the owning daemon")}
		}
		id := ""
		if len(args) == 2 {
			id = args[1]
		}
		view, err := runtime.NodeSecurityStatus(g.ctx, id)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "node_security": view})
	}
	if action == "list" || action == "show" {
		if action == "list" && len(args) != 1 || action == "show" && len(args) != 2 {
			return invalid()
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		payload := map[string]any{"ok": true, "revision": cfg.Revision, "runtime": nil, "runtime_checked": false, "book_authorization_checked": false}
		if action == "list" {
			payload["bindings"] = configstore.PublicNodeSecurityBindings(cfg)
		} else {
			binding, exists := cfg.NodeSecurity[args[1]]
			if !exists {
				return commandError{"node_security.unknown", errors.New("node security binding does not exist")}
			}
			payload["binding"] = configstore.PublicNodeSecurityBinding{ID: args[1], Binding: binding}
		}
		return writeOutput(g, out, payload)
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var binding configstore.NodeSecurityBinding
	switch action {
	case "put":
		flags := flag.NewFlagSet("node-security put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 16<<10)
		if err != nil {
			return commandError{"node_security.file", errors.New("cannot read protected node security binding")}
		}
		defer clear(raw)
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if configstore.ValidateJSONObject(raw) != nil || decoder.Decode(&binding) != nil || decoder.Decode(new(any)) != io.EOF {
			return invalid()
		}
	case "remove":
		if len(args) != 2 {
			return invalid()
		}
	default:
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		var next configstore.Config
		var err error
		if action == "put" {
			next, err = configstore.PutNodeSecurity(*cfg, id, binding)
		} else {
			next, err = configstore.RemoveNodeSecurity(*cfg, id)
		}
		if err != nil {
			return nil, err
		}
		if err := compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"action": "node-security-" + action, "id": id, "runtime_checked": false, "book_authorization_checked": false}, nil
	})
}
