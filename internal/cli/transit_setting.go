package cli

import (
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

// `xtierctl local transit show|set` is the node-local transit setting
// (13 §5.9): whether this node serves transit, whether it maps ports and on
// which range, and the kernel backend. It is the CLI's peer of the panel's
// transit form, which writes the same setting through PATCH
// /v1/domain/settings {"transit": ...}; `xtierctl transit` (no "local")
// is the read-only transit view.

const localTransitUsage = "use local transit show, or local transit set --file <transit.json> (the whole setting: serve, port_mapping, kernel)"

func localTransit(g globals, args []string, out io.Writer) error {
	invalid := commandError{"transit.arguments", errors.New(localTransitUsage)}
	if len(args) == 0 {
		return invalid
	}
	switch args[0] {
	case "show":
		if len(args) != 1 {
			return invalid
		}
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "transit": configstore.EffectiveTransit(cfg)})
	case "set":
		flags := flag.NewFlagSet("local transit set", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid
		}
		raw, err := configstore.ReadProtectedFile(*file, 4<<10)
		if err != nil {
			return commandError{"transit.file", errors.New("cannot read the protected transit setting file")}
		}
		transit, err := configstore.DecodeTransitConfig(raw)
		if err != nil {
			return err
		}
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			cfg.Transit = &transit
			return map[string]any{"transit": configstore.EffectiveTransit(*cfg)}, nil
		})
	}
	return invalid
}
