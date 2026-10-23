package configstore

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/settings"
)

// MaxRoutePaths is route.MaxPaths: one route holds at most 16 paths (13 §9.2).
const MaxRoutePaths = route.MaxPaths

// RouteHop names one node of a path. How the hop is reached (inbound,
// address, direct, mapped or nested) is derived at runtime, never configured.
type RouteHop struct {
	NodeID string `json:"node_id"`
}

// RoutePath is an ordered node sequence that ends at the route's terminal.
type RoutePath struct {
	ID   string     `json:"id"`
	Hops []RouteHop `json:"hops"`
}

const RouteIntentDisabledInboundCause = "disabled because route intent is disabled"
const RouteIntentUnboundInboundCause = "disabled after route intent was unbound; select an exit before enabling"

// RouteIntent selects a remote exit: one or more node sequences to its
// terminal node and the strategy that combines them. It carries no observed
// runtime identity, locator or per-hop inbound.
type RouteIntent struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Enabled        bool           `json:"enabled"`
	TerminalNodeID string         `json:"terminal_node_id"`
	Networks       []string       `json:"networks"`
	Strategy       route.Strategy `json:"strategy"`
	Paths          []RoutePath    `json:"paths"`
}

// RouteStrategies are the strategies a route intent may use.
var RouteStrategies = []route.Strategy{route.StrategySelector, route.StrategyRace, route.StrategyBond}

func cloneRoutePaths(paths []RoutePath) []RoutePath {
	copy := slices.Clone(paths)
	for i := range copy {
		copy[i].Hops = slices.Clone(copy[i].Hops)
	}
	return copy
}

func validRouteName(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > 128 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validateRouteIntent checks one intent against the local identity and the
// configured path hop limit.
func validateRouteIntent(cfg Config, intent RouteIntent) error {
	if !ValidInboundID(intent.ID) {
		return configErrorf("config.route_intent_invalid")
	}
	if !validRouteName(intent.Name) {
		return configErrorf("config.route_name_invalid")
	}
	if !slices.Contains(RouteStrategies, intent.Strategy) {
		return configErrorf("config.route_strategy_unsupported")
	}
	if len(intent.Networks) < 1 || len(intent.Networks) > 2 {
		return configErrorf("config.route_networks_invalid")
	}
	previous := ""
	for _, network := range intent.Networks {
		if network != "tcp" && network != "udp" || network <= previous {
			return configErrorf("config.route_networks_invalid")
		}
		previous = network
	}
	if _, err := identity.ParseNodeID(cfg.Node.NodeID); err != nil || validateNodeIdentity(cfg.Node) != nil {
		return configErrorf("config.route_local_identity_required")
	}
	if _, err := identity.ParseNodeID(intent.TerminalNodeID); err != nil || intent.TerminalNodeID == cfg.Node.NodeID {
		return configErrorf("config.route_terminal_invalid")
	}
	if len(intent.Paths) < 1 {
		return configErrorf("config.route_paths_invalid")
	}
	if len(intent.Paths) > MaxRoutePaths {
		return routeErrorf(route.CodeTooManyPaths, "a route holds at most %d paths", MaxRoutePaths)
	}
	maxHops := settingsMaxPathHops(cfg)
	ids := map[string]bool{}
	for _, path := range intent.Paths {
		if !ValidInboundID(path.ID) || ids[path.ID] || len(path.Hops) < 1 {
			return configErrorf("config.route_paths_invalid")
		}
		if len(path.Hops) > maxHops {
			return routeErrorf(route.CodePathTooLong, "path %s has %d hops, at most %d", path.ID, len(path.Hops), maxHops)
		}
		ids[path.ID] = true
		seen := map[string]bool{cfg.Node.NodeID: true}
		for _, hop := range path.Hops {
			if _, err := identity.ParseNodeID(hop.NodeID); err != nil {
				return configErrorf("config.route_paths_invalid")
			}
			if seen[hop.NodeID] {
				return routeErrorf(route.CodePathCycle, "path %s passes a node twice or this node", path.ID)
			}
			seen[hop.NodeID] = true
		}
		if path.Hops[len(path.Hops)-1].NodeID != intent.TerminalNodeID {
			return configErrorf("config.route_paths_invalid")
		}
	}
	return nil
}

// routeErrorf is a refusal of a route intent with one of the route
// planner's own public codes (13 §7.3): a path too long, a cycle or too many
// paths read the same whether the configuration or the compile finds them.
func routeErrorf(code, format string, args ...any) error {
	return codedConfigError{code: code, err: fmt.Errorf("configstore: "+format, args...)}
}

func settingsMaxPathHops(cfg Config) int {
	return settings.ApplyDefaults(cfg.System).MaxPathHops
}

func resolveRouteIntent(cfg Config, id string) (RouteIntent, error) {
	intent, ok := cfg.RouteIntents[id]
	if !ok || intent.ID != id {
		return RouteIntent{}, configErrorf("config.route_intent_unknown")
	}
	if err := validateRouteIntent(cfg, intent); err != nil {
		return RouteIntent{}, err
	}
	if !intent.Enabled {
		return RouteIntent{}, configErrorf("config.route_intent_disabled")
	}
	return intent, nil
}

// ResolveRouteIntent returns a detached copy of one enabled, valid intent.
// Which inbound and address each hop uses is decided at runtime.
func ResolveRouteIntent(cfg Config, id string) (RouteIntent, error) {
	intent, err := resolveRouteIntent(cfg, id)
	if err != nil {
		return RouteIntent{}, err
	}
	intent.Networks = slices.Clone(intent.Networks)
	intent.Paths = cloneRoutePaths(intent.Paths)
	return intent, nil
}

func validateRouteIntents(cfg Config) error {
	for id, intent := range cfg.RouteIntents {
		if id != intent.ID {
			return configErrorf("config.route_intent_id_mismatch")
		}
		if err := validateRouteIntent(cfg, intent); err != nil {
			return err
		}
	}
	for _, in := range cfg.Inbounds {
		if in.RouteIntentID == "" {
			continue
		}
		if in.Purpose != "user" && in.Purpose != "both" {
			return configErrorf("config.inbound_route_conflict")
		}
		if !ValidInboundID(in.RouteIntentID) {
			return configErrorf("config.route_intent_invalid")
		}
		if _, ok := cfg.RouteIntents[in.RouteIntentID]; !ok {
			return configErrorf("config.route_intent_unknown")
		}
		if in.Enabled {
			if _, err := resolveRouteIntent(cfg, in.RouteIntentID); err != nil {
				return err
			}
		}
	}
	return nil
}

// Every mutation returns a fully detached candidate and never changes revision.
// JSON preserves the existing private configuration fields; the temporary
// serialized copy is cleared and is never returned, logged or persisted here.
func cloneRouteConfig(source Config) (Config, error) {
	raw, err := json.Marshal(source)
	if err != nil {
		return Config{}, configErrorf("config.route_config_invalid")
	}
	defer clear(raw)
	var cloned Config
	if json.Unmarshal(raw, &cloned) != nil {
		return Config{}, configErrorf("config.route_config_invalid")
	}
	return cloned, nil
}
func routeCandidate(candidate Config) (Config, error) {
	if err := Validate(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}

func PutRouteIntent(source Config, intent RouteIntent) (Config, error) {
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	old, exists := candidate.RouteIntents[intent.ID]
	if candidate.RouteIntents == nil {
		candidate.RouteIntents = map[string]RouteIntent{}
	}
	intent.Networks = slices.Clone(intent.Networks)
	intent.Paths = cloneRoutePaths(intent.Paths)
	candidate.RouteIntents[intent.ID] = intent
	if exists && old.Enabled != intent.Enabled {
		if err := setRouteEnabled(&candidate, intent.ID, intent.Enabled); err != nil {
			return Config{}, err
		}
	}
	return routeCandidate(candidate)
}
func RemoveRouteIntent(source Config, id string) (Config, error) {
	if _, ok := source.RouteIntents[id]; !ok {
		return Config{}, configErrorf("config.route_intent_unknown")
	}
	for _, in := range source.Inbounds {
		if in.RouteIntentID == id {
			return Config{}, configErrorf("config.route_intent_in_use")
		}
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	delete(candidate.RouteIntents, id)
	return routeCandidate(candidate)
}
func setRouteEnabled(cfg *Config, id string, enabled bool) error {
	intent, ok := cfg.RouteIntents[id]
	if !ok {
		return configErrorf("config.route_intent_unknown")
	}
	intent.Enabled = enabled
	cfg.RouteIntents[id] = intent
	if enabled {
		if _, err := resolveRouteIntent(*cfg, id); err != nil {
			return err
		}
	}
	for index := range cfg.Inbounds {
		in := &cfg.Inbounds[index]
		if in.RouteIntentID != id {
			continue
		}
		if enabled {
			if !in.Enabled && in.DisabledCause == RouteIntentDisabledInboundCause {
				in.Enabled = true
				in.DisabledCause = ""
			}
		} else if in.Enabled {
			in.Enabled = false
			in.DisabledCause = RouteIntentDisabledInboundCause
		}
	}
	return nil
}
func SetRouteIntentEnabled(source Config, id string, enabled bool) (Config, error) {
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	if err := setRouteEnabled(&candidate, id, enabled); err != nil {
		return Config{}, err
	}
	return routeCandidate(candidate)
}
func BindRouteIntent(source Config, inboundID, routeID string) (Config, error) {
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	in, index, ok := FindInbound(candidate.Inbounds, inboundID)
	if !ok {
		return Config{}, configErrorf("config.inbound_unknown")
	}
	if in.Purpose != "user" && in.Purpose != "both" {
		return Config{}, configErrorf("config.inbound_route_conflict")
	}
	if routeID == "" {
		if in.RouteIntentID != "" {
			in.RouteIntentID = ""
			in.Enabled = false
			in.DisabledCause = RouteIntentUnboundInboundCause
		}
	} else {
		if _, ok := candidate.RouteIntents[routeID]; !ok {
			return Config{}, configErrorf("config.route_intent_unknown")
		}
		in.RouteIntentID = routeID
	}
	candidate.Inbounds[index] = in
	return routeCandidate(candidate)
}
