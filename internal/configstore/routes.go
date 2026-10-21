package configstore

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
)

const RouteIntentVersion uint32 = 1
const RouteIntentPathsVersion uint32 = 2
const MaxRoutePaths = 16
const MaxRouteHops = 8

type RouteHop struct {
	NodeID    string `json:"node_id"`
	InboundID string `json:"inbound_id"`
	Locator   string `json:"locator"`
	SourceIP  string `json:"source_ip,omitempty"`
}
type RoutePath struct {
	ID              string     `json:"id"`
	Hops            []RouteHop `json:"hops"`
	ExpectedRuntime string     `json:"expected_runtime_instance_id"`
}

const RouteIntentDisabledInboundCause = "disabled because route intent is disabled"
const RouteIntentUnboundInboundCause = "disabled after route intent was unbound; select an exit before enabling"

// RouteIntent v1 is one explicitly addressed direct path. It contains no
// observed Runtime ID, discovered child path, or implicit network fallback.
type RouteIntent struct {
	Version        uint32         `json:"version"`
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Enabled        bool           `json:"enabled"`
	TerminalNodeID string         `json:"terminal_node_id"`
	Locator        string         `json:"locator"`
	SourceIP       string         `json:"source_ip,omitempty"`
	Networks       []string       `json:"networks"`
	Strategy       route.Strategy `json:"strategy"`
	Paths          []RoutePath    `json:"paths,omitempty"`
	PeakTargets    []string       `json:"peak_targets,omitempty"`
}

func routeIntentPeer(cfg Config, intent RouteIntent) (PeerConfig, error) {
	if intent.Version == RouteIntentPathsVersion {
		return routePathsPeer(cfg, intent)
	}
	if len(intent.Paths) != 0 || len(intent.PeakTargets) != 0 {
		return PeerConfig{}, configErrorf("config.route_version_fields_invalid")
	}
	if intent.Version != RouteIntentVersion || !ValidInboundID(intent.ID) {
		return PeerConfig{}, configErrorf("config.route_intent_invalid")
	}
	if intent.Name == "" || !utf8.ValidString(intent.Name) || strings.TrimSpace(intent.Name) != intent.Name || utf8.RuneCountInString(intent.Name) > 128 {
		return PeerConfig{}, configErrorf("config.route_name_invalid")
	}
	for _, r := range intent.Name {
		if unicode.IsControl(r) {
			return PeerConfig{}, configErrorf("config.route_name_invalid")
		}
	}
	if intent.Strategy != route.StrategySelector {
		return PeerConfig{}, configErrorf("config.route_strategy_unsupported")
	}
	if len(intent.Networks) < 1 || len(intent.Networks) > 2 {
		return PeerConfig{}, configErrorf("config.route_networks_invalid")
	}
	previous := ""
	for _, network := range intent.Networks {
		if network != "tcp" && network != "udp" || network <= previous {
			return PeerConfig{}, configErrorf("config.route_networks_invalid")
		}
		previous = network
	}
	if _, err := identity.ParseNodeID(cfg.Node.NodeID); err != nil || validateNodeIdentity(cfg.Node) != nil {
		return PeerConfig{}, configErrorf("config.route_local_identity_required")
	}
	if _, err := identity.ParseNodeID(intent.TerminalNodeID); err != nil || intent.TerminalNodeID == cfg.Node.NodeID {
		return PeerConfig{}, configErrorf("config.route_terminal_invalid")
	}
	locator, err := netip.ParseAddrPort(intent.Locator)
	if err != nil || locator.Port() == 0 || locator.String() != intent.Locator || !routeLiteral(locator.Addr()) {
		return PeerConfig{}, configErrorf("config.route_locator_invalid")
	}
	if intent.SourceIP != "" {
		source, err := netip.ParseAddr(intent.SourceIP)
		if err != nil || source.String() != intent.SourceIP || !routeLiteral(source) || source.Is4() != locator.Addr().Is4() {
			return PeerConfig{}, configErrorf("config.route_source_invalid")
		}
	}
	var found PeerConfig
	count := 0
	for _, peer := range cfg.Peers {
		if peer.NodeID == intent.TerminalNodeID {
			found = peer
			count++
		}
	}
	if count != 1 {
		return PeerConfig{}, configErrorf("config.route_terminal_peer_required")
	}
	if !found.Direction.CanDialOutbound() {
		return PeerConfig{}, configErrorf("config.route_peer_outbound_required")
	}
	return found, nil
}
func routeLiteral(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func resolveRouteIntent(cfg Config, id string) (RouteIntent, PeerConfig, error) {
	intent, ok := cfg.RouteIntents[id]
	if !ok || intent.ID != id {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_intent_unknown")
	}
	peer, err := routeIntentPeer(cfg, intent)
	if err != nil {
		return RouteIntent{}, PeerConfig{}, err
	}
	if !intent.Enabled {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_intent_disabled")
	}
	if !peer.Enabled || IsPeerCredentialQuarantined(peer) {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_peer_unavailable")
	}
	profile, ok := cfg.XrayProfiles[peer.XrayProfileID]
	if !ok || profile.Kind != "vless" || profile.VLESS == nil || validateXrayProfile(profile) != nil || IsVLESSCredentialQuarantined(cfg, profile.VLESS.UUID) {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_profile_unavailable")
	}
	if profile.VLESS.Security == "none" {
		if intent.Version == RouteIntentVersion && ValidateIsolatedPlaintextEndpoint(intent.Locator) != nil {
			return RouteIntent{}, PeerConfig{}, configErrorf("config.route_plaintext_scope_invalid")
		}
	}
	if intent.Version == RouteIntentPathsVersion {
		for _, path := range intent.Paths {
			first := path.Hops[0]
			p, _, ok := FindPeer(cfg.Peers, first.NodeID)
			if !ok || !p.Enabled || IsPeerCredentialQuarantined(p) {
				return RouteIntent{}, PeerConfig{}, configErrorf("config.route_peer_unavailable")
			}
			profile, ok := cfg.XrayProfiles[p.XrayProfileID]
			if !ok || profile.VLESS == nil || validateXrayProfile(profile) != nil {
				return RouteIntent{}, PeerConfig{}, configErrorf("config.route_profile_unavailable")
			}
			if profile.VLESS.Security == "none" && ValidateIsolatedPlaintextEndpoint(first.Locator) != nil {
				return RouteIntent{}, PeerConfig{}, configErrorf("config.route_plaintext_scope_invalid")
			}
		}
	}
	return intent, peer, nil
}

// ResolveRouteIntent accepts only a unique top-level outbound peer and returns
// detached values. Source IP ownership is checked by the compiler/runtime.
func ResolveRouteIntent(cfg Config, id string) (RouteIntent, PeerConfig, error) {
	intent, peer, err := resolveRouteIntent(cfg, id)
	if err != nil {
		return RouteIntent{}, PeerConfig{}, err
	}
	intent.Networks = slices.Clone(intent.Networks)
	intent.Paths = cloneRoutePaths(intent.Paths)
	intent.PeakTargets = slices.Clone(intent.PeakTargets)
	raw, err := json.Marshal(peer)
	if err != nil {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_peer_invalid")
	}
	var detached PeerConfig
	if json.Unmarshal(raw, &detached) != nil {
		return RouteIntent{}, PeerConfig{}, configErrorf("config.route_peer_invalid")
	}
	return intent, detached, nil
}

func validateRouteIntents(cfg Config) error {
	for id, intent := range cfg.RouteIntents {
		if id != intent.ID {
			return configErrorf("config.route_intent_id_mismatch")
		}
		if _, err := routeIntentPeer(cfg, intent); err != nil {
			return err
		}
	}
	for _, in := range cfg.NodeInbound {
		if in.RouteIntentID == "" {
			continue
		}
		if in.Purpose != "user" || in.ExitPeer != "" {
			return configErrorf("config.inbound_route_conflict")
		}
		if !ValidInboundID(in.RouteIntentID) {
			return configErrorf("config.route_intent_invalid")
		}
		if _, ok := cfg.RouteIntents[in.RouteIntentID]; !ok {
			return configErrorf("config.route_intent_unknown")
		}
		if in.Enabled {
			if _, _, err := resolveRouteIntent(cfg, in.RouteIntentID); err != nil {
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
	// omitempty drops empty maps in the round trip. DefaultConfig and
	// normalize guarantee these maps are non-nil, and callers mutate them in
	// place, so a clone must not hand back a nil map the source did not have.
	if source.XrayProfiles != nil && cloned.XrayProfiles == nil {
		cloned.XrayProfiles = map[string]XrayProfile{}
	}
	if source.PeerTrust != nil && cloned.PeerTrust == nil {
		cloned.PeerTrust = map[string]PeerTrustGrant{}
	}
	if source.NodeEgressGrants != nil && cloned.NodeEgressGrants == nil {
		cloned.NodeEgressGrants = map[string]NodeEgressGrant{}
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
	intent.PeakTargets = slices.Clone(intent.PeakTargets)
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
	for _, in := range source.NodeInbound {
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
		if _, _, err := resolveRouteIntent(*cfg, id); err != nil {
			return err
		}
	}
	for index := range cfg.NodeInbound {
		in := &cfg.NodeInbound[index]
		if in.RouteIntentID != id {
			continue
		}
		if enabled {
			if !in.Enabled && in.DisabledCause == RouteIntentDisabledInboundCause {
				in.Enabled = true
				in.DisabledCause = ""
			}
		} else if in.Enabled || in.DisabledCause == ExitPeerDisabledInboundCause {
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
	in, index, ok := FindInbound(candidate.NodeInbound, inboundID)
	if !ok {
		return Config{}, configErrorf("config.inbound_unknown")
	}
	if in.Purpose != "user" {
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
		in.ExitPeer = ""
	}
	candidate.NodeInbound[index] = in
	return routeCandidate(candidate)
}
