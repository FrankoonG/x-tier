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
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func readPolicyJSON(file string, target any) error {
	raw, err := configstore.ReadProtectedFile(file, 1<<20)
	if err != nil {
		return errors.New("cannot read protected routing policy file")
	}
	if configstore.ValidateJSONObject(raw) != nil {
		return errors.New("invalid routing policy object")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid routing policy fields")
	}
	return nil
}
func localRule(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"rule.arguments", errors.New("use local rule list, show <id>, put <id> --file <rule.json>, enable/disable/remove <id>, or preview --file <request.json>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	action := args[0]
	if action == "list" || action == "show" {
		if action == "list" && len(args) != 1 || action == "show" && len(args) != 2 {
			return invalid()
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		if action == "show" {
			rule, ok := cfg.Rules[args[1]]
			if !ok {
				return commandError{"rule.unknown", errors.New("routing rule does not exist")}
			}
			return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "rule": rule})
		}
		rules := make([]configstore.RoutingRule, 0, len(cfg.Rules))
		for _, rule := range cfg.Rules {
			rules = append(rules, rule)
		}
		sort.Slice(rules, func(i, j int) bool {
			if rules[i].Priority != rules[j].Priority {
				return rules[i].Priority < rules[j].Priority
			}
			return rules[i].ID < rules[j].ID
		})
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "rules": rules})
	}
	if action == "preview" {
		flags := flag.NewFlagSet("rule preview", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		var request routingpolicy.Request
		if err := readPolicyJSON(*file, &request); err != nil {
			return err
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		router, err := xrayconfig.BuildRoutingPolicy(g.ctx, cfg, g.stateStore)
		if err != nil {
			return err
		}
		defer router.Close(context.Background())
		decision, err := router.Match(g.ctx, request)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "decision": decision, "source": "configured_policy_preview"})
	}
	if len(args) < 2 {
		return invalid()
	}
	id := args[1]
	var rule configstore.RoutingRule
	if action == "put" {
		flags := flag.NewFlagSet("rule put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		if err := readPolicyJSON(*file, &rule); err != nil {
			return err
		}
		if rule.ID != id {
			return invalid()
		}
	} else if action != "remove" && action != "enable" && action != "disable" || len(args) != 2 {
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		var next configstore.Config
		var err error
		switch action {
		case "put":
			next, err = configstore.PutRoutingRule(*cfg, rule)
		case "remove":
			next, err = configstore.RemoveRoutingRule(*cfg, id)
		case "enable", "disable":
			next, err = configstore.SetRoutingRuleEnabled(*cfg, id, action == "enable")
		}
		if err != nil {
			return nil, err
		}
		if err = compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"action": "rule-" + action, "id": id}, nil
	})
}
func localDNS(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"dns.arguments", errors.New("use local dns show, set --file <dns.json>, or resolve <name>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	if args[0] == "show" && len(args) == 1 {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "dns": cfg.DNS})
	}
	if args[0] == "resolve" && len(args) == 2 {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		router, err := xrayconfig.BuildRoutingPolicy(g.ctx, cfg, g.stateStore)
		if err != nil {
			return err
		}
		defer router.Close(context.Background())
		addresses, err := router.Resolve(g.ctx, args[1])
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "host": args[1], "addresses": addresses})
	}
	if args[0] != "set" {
		return invalid()
	}
	flags := flag.NewFlagSet("dns set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
		return invalid()
	}
	var policy configstore.DNSPolicy
	if err := readPolicyJSON(*file, &policy); err != nil {
		return err
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		next, err := configstore.SetDNSPolicy(*cfg, &policy)
		if err != nil {
			return nil, err
		}
		if err = compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"dns": policy}, nil
	})
}
