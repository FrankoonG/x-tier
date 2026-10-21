package controlserver

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"sort"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
)

func init() {
	registerDomainRead(controlapi.DomainGeodataPath, readDomainGeodata)
	registerDomainMutation(http.MethodDelete, controlapi.DomainGeodataPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.GeodataUnbindRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.GeodataUnbindRequest) domainMutation { return s.geodataUnbindMutation(r) })
	})
}

type domainGeodataReference struct {
	RuleID  string `json:"rule_id"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target"`
}

type domainGeodataBinding struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	// Available reports that the exact bound content is in the protected
	// inventory. Kind, Bytes and Entries are only known when it is.
	Available  bool                     `json:"available"`
	Kind       string                   `json:"kind,omitempty"`
	Bytes      int                      `json:"bytes,omitempty"`
	Entries    int                      `json:"entries,omitempty"`
	References []domainGeodataReference `json:"references"`
}

type domainGeodataBlob struct {
	Digest  string   `json:"digest"`
	Kind    string   `json:"kind"`
	Bytes   int      `json:"bytes"`
	Entries int      `json:"entries"`
	Names   []string `json:"bound_names"`
}

// geodataReferences lists every rule target (enabled or not) that reads the
// named file. Only enabled rules are compiled, but a disabled reference would
// make a later enable fail, so both count.
func geodataReferences(cfg configstore.Config, name string) []domainGeodataReference {
	refs := []domainGeodataReference{}
	for _, rule := range sortedRules(cfg) {
		for _, target := range rule.Targets {
			if file, ok := routingpolicy.GeoDataAssetName(rule.Type, target); ok && file == name {
				refs = append(refs, domainGeodataReference{RuleID: rule.ID, Enabled: rule.Enabled, Target: target})
			}
		}
	}
	return refs
}

func readDomainGeodata(s *Server, cfg configstore.Config) (map[string]any, error) {
	inventory := map[string]geoassets.Metadata{}
	blobs := []domainGeodataBlob{}
	available := s.stateStore != nil
	if available {
		manager, err := geoassets.New(s.stateStore)
		if err != nil {
			return nil, domainFailure{code: "geodata.inventory_unavailable", err: err}
		}
		ctx, cancel := context.WithTimeout(s.ctx, domainRuntimeReadTimeout)
		defer cancel()
		list, err := manager.List(ctx)
		if err != nil {
			return nil, domainFailure{code: "geodata.inventory_unavailable", err: err}
		}
		for _, meta := range list {
			inventory[meta.Digest] = meta
		}
	}
	names := make([]string, 0, len(cfg.GeoData))
	for name := range cfg.GeoData {
		names = append(names, name)
	}
	sort.Strings(names)
	bindings := make([]domainGeodataBinding, 0, len(names))
	boundBy := map[string][]string{}
	for _, name := range names {
		digest := cfg.GeoData[name]
		binding := domainGeodataBinding{Name: name, Digest: digest, References: geodataReferences(cfg, name)}
		if meta, ok := inventory[digest]; ok {
			binding.Available, binding.Kind, binding.Bytes, binding.Entries = true, meta.Kind, meta.Bytes, meta.Entries
		}
		boundBy[digest] = append(boundBy[digest], name)
		bindings = append(bindings, binding)
	}
	digests := make([]string, 0, len(inventory))
	for digest := range inventory {
		digests = append(digests, digest)
	}
	sort.Strings(digests)
	for _, digest := range digests {
		meta := inventory[digest]
		bound := boundBy[digest]
		if bound == nil {
			bound = []string{}
		}
		blobs = append(blobs, domainGeodataBlob{Digest: digest, Kind: meta.Kind, Bytes: meta.Bytes, Entries: meta.Entries, Names: bound})
	}
	return map[string]any{
		"ok":                  true,
		"revision":            cfg.Revision,
		"inventory_available": available,
		"bindings":            bindings,
		"blobs":               blobs,
		"limits": map[string]int{
			"max_bindings":    16,
			"max_blobs":       geoassets.MaxBlobs,
			"max_blob_bytes":  geoassets.MaxBlobBytes,
			"max_total_bytes": geoassets.MaxTotalBytes,
		},
	}, nil
}

func (s *Server) geodataUnbindMutation(request controlapi.GeodataUnbindRequest) domainMutation {
	return s.trafficConfigMutation(func(cfg configstore.Config) (configstore.Config, error) {
		if _, ok := cfg.GeoData[request.Name]; !ok {
			return configstore.Config{}, domainFailure{code: "config.geodata_unknown", err: errors.New("the geodata name is not bound")}
		}
		if refs := geodataReferences(cfg, request.Name); len(refs) != 0 {
			return configstore.Config{}, domainFailure{code: "config.geodata_in_use", err: errors.New("routing rules still reference the geodata name")}
		}
		next := cfg
		next.GeoData = maps.Clone(cfg.GeoData)
		delete(next.GeoData, request.Name)
		return next, nil
	}, func(configstore.Config) map[string]any {
		return map[string]any{"action": "geodata-unbind", "unbound": request.Name}
	})
}
