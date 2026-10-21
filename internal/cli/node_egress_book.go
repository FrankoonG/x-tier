package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"sort"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func localBookEgress(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"egress.arguments", errors.New("use local egress list or put --file <grant.json> or remove <source-node-id> --network tcp|udp")}
	}
	if len(args) == 0 {
		return invalid()
	}
	if len(args) == 1 && args[0] == "list" {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		keys := []string{}
		for id := range cfg.NodeEgressGrants {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		items := []configstore.NodeEgressGrant{}
		for _, key := range keys {
			items = append(items, cfg.NodeEgressGrants[key])
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "grants": items})
	}
	var grant configstore.NodeEgressGrant
	var key string
	switch args[0] {
	case "put":
		flags := flag.NewFlagSet("egress put", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		raw, err := configstore.ReadProtectedFile(*file, 64<<10)
		if err != nil {
			return err
		}
		defer clear(raw)
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if configstore.ValidateJSONObject(raw) != nil || d.Decode(&grant) != nil || d.Decode(new(any)) != io.EOF {
			return invalid()
		}
		key, err = configstore.NodeEgressGrantKey(grant.SourceNodeID, grant.Network)
		if err != nil {
			return err
		}
	case "remove":
		if len(args) < 2 {
			return invalid()
		}
		flags := flag.NewFlagSet("egress remove", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		network := flags.String("network", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
			return invalid()
		}
		var err error
		key, err = configstore.NodeEgressGrantKey(args[1], *network)
		if err != nil {
			return err
		}
	default:
		return invalid()
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		if args[0] == "put" {
			if cfg.NodeEgressGrants == nil {
				cfg.NodeEgressGrants = map[string]configstore.NodeEgressGrant{}
			}
			if err := configstore.PutNodeEgressGrant(cfg.NodeEgressGrants, grant); err != nil {
				return nil, err
			}
		} else {
			if _, ok := cfg.NodeEgressGrants[key]; !ok {
				return nil, errors.New("egress: grant not found")
			}
			delete(cfg.NodeEgressGrants, key)
		}
		return map[string]any{"action": args[0], "grant_id": key}, nil
	})
}
