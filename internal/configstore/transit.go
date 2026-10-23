package configstore

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/FrankoonG/x-tier/internal/forwarding"
)

// TransitConfig is the node-local transit setting (13 §5.9). It is not
// synchronised with any realm; a node with full control may change it
// remotely like any other setting. Absent, the defaults apply: serve
// transit, offer port mapping on ephemeral ports, userspace forwarding.
type TransitConfig struct {
	// Serve offers this node as a transit node, including as the outer end
	// of protocol nesting. Off, its card says so and planners skip it.
	Serve       bool                   `json:"serve"`
	PortMapping TransitPortMapping     `json:"port_mapping"`
	Kernel      *forwarding.KernelSpec `json:"kernel"`
}

// TransitPortMapping offers port mapping. Off, the node only nests.
type TransitPortMapping struct {
	Enabled bool `json:"enabled"`
	// PortRange is where mapping ports are allocated; nil takes ephemeral
	// ports. Operators open it in their firewall (13 §5.8).
	PortRange *forwarding.PortRange `json:"port_range"`
}

// DefaultTransit is the setting of a node that configured none.
func DefaultTransit() TransitConfig {
	return TransitConfig{Serve: true, PortMapping: TransitPortMapping{Enabled: true}}
}

// EffectiveTransit returns cfg's transit setting, or the default.
func EffectiveTransit(cfg Config) TransitConfig {
	if cfg.Transit == nil {
		return DefaultTransit()
	}
	out := *cfg.Transit
	if out.PortMapping.PortRange != nil {
		r := *out.PortMapping.PortRange
		out.PortMapping.PortRange = &r
	}
	if out.Kernel != nil {
		k := *out.Kernel
		out.Kernel = &k
	}
	return out
}

// maxTransitJSON bounds a transit setting document.
const maxTransitJSON = 4 << 10

// DecodeTransitConfig reads a whole transit setting (13 §5.9) as the
// settings route and `xtierctl local transit set` take it: one JSON object
// with the fields serve, port_mapping and kernel, nothing else; it replaces
// the setting, so an absent field is its zero value, not the current one.
// The result still goes through Validate when it is saved.
func DecodeTransitConfig(raw []byte) (TransitConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxTransitJSON || trimmed[0] != '{' {
		return TransitConfig{}, configErrorf("config.transit_invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var out TransitConfig
	if err := decoder.Decode(&out); err != nil {
		return TransitConfig{}, configErrorf("config.transit_invalid")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return TransitConfig{}, configErrorf("config.transit_invalid")
	}
	return out, nil
}

// minMappingPort keeps mapping ports out of the privileged range.
const minMappingPort = 1024

func validateTransit(cfg Config) error {
	t := cfg.Transit
	if t == nil {
		return nil
	}
	if r := t.PortMapping.PortRange; r != nil && (r.First < minMappingPort || r.Last < r.First) {
		return configErrorf("config.transit_port_range_invalid")
	}
	if t.Kernel != nil {
		if forwarding.ValidateKernelSpec(*t.Kernel) != nil {
			return configErrorf("config.transit_kernel_invalid")
		}
		if r := t.PortMapping.PortRange; r != nil && r.First <= t.Kernel.EgressPorts.Last && t.Kernel.EgressPorts.First <= r.Last {
			return configErrorf("config.transit_kernel_ports_overlap")
		}
	}
	return nil
}
