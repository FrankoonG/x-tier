package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"maps"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func localGeodata(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"geodata.arguments", errors.New("use local geodata list, import <name.dat> --kind geoip|geosite --file <file>, or unbind <name.dat>")}
	}
	if len(args) == 0 || g.stateStore == nil {
		return invalid()
	}
	assets, err := geoassets.New(g.stateStore)
	if err != nil {
		return err
	}
	if args[0] == "list" && len(args) == 1 {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		blobs, err := assets.List(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "bindings": cfg.GeoData, "blobs": blobs})
	}
	if args[0] == "prune" && len(args) == 1 {
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			refs, err := retainedGeoDigests(g, *cfg)
			if err != nil {
				return nil, err
			}
			if g.dryRun {
				return map[string]any{"protected_digests": refs}, nil
			}
			return assets.Prune(g.ctx, refs)
		})
	}
	if len(args) < 2 {
		return invalid()
	}
	name := args[1]
	if args[0] == "unbind" && len(args) == 2 {
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			next := *cfg
			next.GeoData = maps.Clone(cfg.GeoData)
			delete(next.GeoData, name)
			if err := compileRouteDraft(g, next); err != nil {
				return nil, err
			}
			*cfg = next
			return map[string]any{"unbound": name}, nil
		})
	}
	if args[0] != "import" {
		return invalid()
	}
	flags := flag.NewFlagSet("geodata import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	kind := flags.String("kind", "", "")
	file := flags.String("file", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *kind == "" || *file == "" {
		return invalid()
	}
	data, err := configstore.ReadProtectedFile(*file, geoassets.MaxBlobBytes)
	if err != nil {
		return commandError{"geodata.file", errors.New("cannot read protected geodata input")}
	}
	if g.dryRun {
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			meta, provider, err := assets.Preview(g.ctx, name, *kind, data, cfg.GeoData)
			if err != nil {
				return nil, geodataImportError(err)
			}
			next := *cfg
			next.GeoData = maps.Clone(cfg.GeoData)
			if next.GeoData == nil {
				next.GeoData = map[string]string{}
			}
			next.GeoData[name] = meta.Digest
			router, err := routingpolicy.Build(g.ctx, next, routingpolicy.Options{Assets: provider})
			if err != nil {
				return nil, err
			}
			defer router.Close(context.Background())
			*cfg = next
			return map[string]any{"asset": meta, "policy": router.Describe()}, nil
		})
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		// mutate owns ConfigLock. The staged content remains unreferenced if the
		// following config CAS/publication fails; no old name binding is replaced.
		meta, err := assets.Stage(g.ctx, name, *kind, data)
		if err != nil {
			return nil, geodataImportError(err)
		}
		next := *cfg
		next.GeoData = maps.Clone(cfg.GeoData)
		if next.GeoData == nil {
			next.GeoData = map[string]string{}
		}
		next.GeoData[name] = meta.Digest
		if err = compileRouteDraft(g, next); err != nil {
			return nil, err
		}
		*cfg = next
		return map[string]any{"asset": meta}, nil
	})
}

// geodataImportError names the two refusals an operator can act on; storage
// and publication failures keep their own handling.
func geodataImportError(err error) error {
	switch {
	case errors.Is(err, geoassets.ErrLimit):
		return commandError{"geodata.limit", errors.New("geodata file exceeds the entry, record or storage limit")}
	case errors.Is(err, geoassets.ErrInvalid):
		return commandError{"geodata.invalid", errors.New("file is not a public GeoIPList/GeoSiteList of the selected kind, or the name is invalid")}
	}
	return err
}

// Config rollback and last-known-good repair must retain their referenced
// datasets too. Malformed retained configurations block destructive pruning.
func retainedGeoDigests(g globals, cfg configstore.Config) ([]string, error) {
	set := map[string]bool{}
	for _, hash := range cfg.GeoData {
		set[hash] = true
	}
	add := func(raw []byte) error {
		var document struct {
			GeoData map[string]string `json:"geo_data"`
		}
		if json.Unmarshal(raw, &document) != nil {
			return errors.New("geodata: retained configuration cannot be inspected")
		}
		for _, hash := range document.GeoData {
			if !geoassets.ValidDigest(hash) {
				return errors.New("geodata: retained content digest is invalid")
			}
			set[hash] = true
		}
		return nil
	}
	for _, object := range []statestore.Object{statestore.LastKnownGood, statestore.RejectedConfig, statestore.PreMigrationConfig} {
		raw, err := g.stateStore.Read(object, 4<<20)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err = add(raw); err != nil {
			return nil, err
		}
	}
	names, err := g.stateStore.BackupNames()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		raw, err := g.stateStore.ReadBackup(name, 4<<20)
		if err != nil {
			return nil, err
		}
		if err = add(raw); err != nil {
			return nil, err
		}
	}
	refs := make([]string, 0, len(set))
	for hash := range set {
		refs = append(refs, hash)
	}
	return refs, nil
}
