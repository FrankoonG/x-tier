package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/vpn"
)

type VPNRuntime interface {
	VPNStatus(context.Context, string) (any, error)
	VPNCapabilities(context.Context, string) (any, error)
}
type vpnRuntimeKey struct{}

func WithVPNRuntime(ctx context.Context, runtime VPNRuntime) context.Context {
	return context.WithValue(ctx, vpnRuntimeKey{}, runtime)
}

// VPNHookCommand must run before normal CLI config loading/daemon forwarding.
// It carries no credential on argv; only the root-owned helper socket accepts
// it, after verifying that this process descends from its own PPP daemon.
func VPNHookCommand(ctx context.Context, args []string) (bool, error) {
	if len(args) == 0 || args[0] != "vpn-hook" {
		return false, nil
	}
	if len(args) < 3 || (args[2] != "net-init" && args[2] != "ip-up" && args[2] != "ip-down") {
		return true, errors.New("vpn: invalid private helper arguments")
	}
	return true, vpn.SendHook(ctx, args[1], args[2], args[3:])
}

func localVPN(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"vpn.arguments", errors.New("use local vpn list, show/status/capabilities <id>, put <id> --file <private-vpn.json>, enable/disable/remove <id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "status" || action == "capabilities" {
		if len(args) != 2 || g.dryRun {
			return invalid()
		}
		runtime, ok := g.ctx.Value(vpnRuntimeKey{}).(VPNRuntime)
		if !g.daemon || !ok {
			return commandError{"vpn.runtime_required", errors.New("VPN runtime operations require the owning daemon")}
		}
		var view any
		var err error
		if action == "status" {
			view, err = runtime.VPNStatus(g.ctx, args[1])
		} else {
			view, err = runtime.VPNCapabilities(g.ctx, args[1])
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
		payload := map[string]any{"ok": true, "revision": cfg.Revision, "runtime_checked": false}
		if action == "list" {
			payload["services"] = configstore.PublicVPNs(cfg)
		} else {
			s, ok := cfg.VPN[args[1]]
			if !ok {
				return commandError{"vpn.unknown", errors.New("VPN service does not exist")}
			}
			payload["service"] = configstore.PublicVPN(s)
		}
		return writeOutput(g, out, payload)
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var service configstore.VPNService
	if action == "put" {
		flags := flag.NewFlagSet("vpn put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 1<<20)
		if err != nil {
			return commandError{"vpn.file", errors.New("cannot read protected VPN configuration")}
		}
		defer clear(raw)
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if configstore.ValidateJSONObject(raw) != nil || d.Decode(&service) != nil || d.Decode(new(any)) != io.EOF || service.ID != id {
			return invalid()
		}
	} else if len(args) != 2 || action != "enable" && action != "disable" && action != "remove" {
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		var next configstore.Config
		var err error
		if action == "remove" {
			next, err = configstore.RemoveVPN(*cfg, id)
		} else {
			if action != "put" {
				var ok bool
				service, ok = cfg.VPN[id]
				if !ok {
					return nil, commandError{"vpn.unknown", errors.New("VPN service does not exist")}
				}
				service.Enabled = action == "enable"
			}
			if err = vpn.HostRefusal(service); err != nil {
				return nil, err
			}
			next, err = configstore.PutVPN(*cfg, service)
		}
		if err != nil {
			return nil, err
		}
		if err := compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"action": "vpn-" + action, "id": id, "runtime_checked": false}, nil
	})
}
