package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"sort"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

type RouteRuntime interface {
	DirectRouteStatus(context.Context, string) (any, error)
}
type routeRuntimeKey struct{}

// RouteChecker is a route runtime that checks a route intent against the
// realm tree before it is saved (xrayconfig.CheckRouteIntent) and plans it
// for route explain (xrayconfig.PlanRouteIntent).
type RouteChecker interface {
	CheckRouteIntent(cfg configstore.Config, id string) error
	PlanRouteIntent(cfg configstore.Config, id string) error
}

// ExplainPlanning adds the refusal of planning the route against the realm
// trees to explain's payload: configured_error is its code and
// planning_error says which path and hop (13 §7.2).
func ExplainPlanning(payload map[string]any, runtime any, cfg configstore.Config, id string) {
	checker, ok := runtime.(RouteChecker)
	if !ok {
		return
	}
	var compile *route.CompileError
	if err := checker.PlanRouteIntent(cfg, id); errors.As(err, &compile) {
		payload["configured_candidate_available"] = false
		payload["configured_error"] = compile.Code
		payload["planning_error"] = map[string]any{"code": compile.Code, "path_id": compile.Path, "node_id": string(compile.Node)}
	}
}

func WithRouteRuntime(ctx context.Context, runtime RouteRuntime) context.Context {
	return context.WithValue(ctx, routeRuntimeKey{}, runtime)
}

func localRoute(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"route.arguments", errors.New("use local route list, show/explain <id>, put <id> --file <intent.json>, apply <id> --inbound <id>, unbind <inbound-id>, enable/disable/remove <id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "list" || action == "show" || action == "explain" {
		if action == "list" && len(args) != 1 || action != "list" && len(args) != 2 {
			return invalid()
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		if action == "list" {
			ids := make([]string, 0, len(cfg.RouteIntents))
			for id := range cfg.RouteIntents {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			items := make([]configstore.RouteIntent, 0, len(ids))
			for _, id := range ids {
				items = append(items, cfg.RouteIntents[id])
			}
			return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "route_intents": items})
		}
		intent, ok := cfg.RouteIntents[args[1]]
		if !ok {
			return commandError{"route.unknown", errors.New("route intent does not exist")}
		}
		payload := map[string]any{"ok": true, "revision": cfg.Revision, "route_intent": intent}
		if action == "explain" {
			_, resolveErr := configstore.ResolveRouteIntent(cfg, args[1])
			payload["configured_candidate_available"] = resolveErr == nil
			if resolveErr != nil {
				payload["configured_error"] = sanitizeCommandError(resolveErr)
			}
			bound := []string{}
			for _, in := range cfg.Inbounds {
				if in.RouteIntentID == args[1] {
					bound = append(bound, configstore.EffectiveInboundID(in))
				}
			}
			sort.Strings(bound)
			payload["bound_inbounds"] = bound
			payload["runtime"] = nil
			if g.ctx != nil {
				if resolveErr == nil {
					ExplainPlanning(payload, g.ctx.Value(routeRuntimeKey{}), cfg, args[1])
				}
				if runtime, ok := g.ctx.Value(routeRuntimeKey{}).(RouteRuntime); ok {
					view, err := runtime.DirectRouteStatus(g.ctx, args[1])
					if err != nil {
						return err
					}
					payload["runtime"] = view
				}
			}
		}
		return writeOutput(g, out, payload)
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var intent configstore.RouteIntent
	inboundID := ""
	switch action {
	case "put":
		flags := flag.NewFlagSet("route put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 16<<10)
		if err != nil {
			return commandError{"route.file", errors.New("cannot read protected route intent file")}
		}
		if configstore.ValidateJSONObject(raw) != nil {
			return invalid()
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&intent) != nil || decoder.Decode(new(any)) != io.EOF || intent.ID != id {
			return invalid()
		}
	case "apply":
		flags := flag.NewFlagSet("route apply", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		inbound := flags.String("inbound", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *inbound == "" {
			return invalid()
		}
		inboundID = *inbound
	case "enable", "disable", "remove", "unbind":
		if len(args) != 2 {
			return invalid()
		}
	default:
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		var next configstore.Config
		var err error
		switch action {
		case "put":
			next, err = configstore.PutRouteIntent(*cfg, intent)
		case "apply":
			next, err = configstore.BindRouteIntent(*cfg, inboundID, id)
		case "unbind":
			next, err = configstore.BindRouteIntent(*cfg, id, "")
		case "enable", "disable":
			next, err = configstore.SetRouteIntentEnabled(*cfg, id, action == "enable")
		case "remove":
			next, err = configstore.RemoveRouteIntent(*cfg, id)
		}
		if err != nil {
			return nil, err
		}
		if err = compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		if action == "put" && g.ctx != nil {
			if checker, ok := g.ctx.Value(routeRuntimeKey{}).(RouteChecker); ok {
				if err = checker.CheckRouteIntent(next, id); err != nil {
					return nil, err
				}
			}
		}
		*cfg = next
		return map[string]any{"action": "route-" + action, "id": id, "inbound_id": inboundID}, nil
	})
}

func compileRouteDraft(g globals, cfg configstore.Config) error {
	if g.stateStore != nil {
		compiled, err := xrayconfig.CompileWithCertificates(cfg, g.stateStore)
		if compiled.Policy != nil {
			defer compiled.Policy.Close(context.Background())
		}
		return err
	}
	path, err := configstore.CanonicalPath(g.configPath)
	if err != nil {
		return err
	}
	store, err := statestore.Open(path)
	if err != nil {
		return err
	}
	defer store.Close()
	compiled, err := xrayconfig.CompileWithCertificates(cfg, store)
	if compiled.Policy != nil {
		defer compiled.Policy.Close(context.Background())
	}
	return err
}
