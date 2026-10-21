package configstore

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
)

func cloneRoutePaths(paths []RoutePath) []RoutePath {
	copy := slices.Clone(paths)
	for i := range copy {
		copy[i].Hops = slices.Clone(copy[i].Hops)
	}
	return copy
}

func routePathsPeer(cfg Config, intent RouteIntent) (PeerConfig, error) {
	bad := func() (PeerConfig, error) { return PeerConfig{}, configErrorf("config.route_paths_invalid") }
	if !ValidInboundID(intent.ID) || intent.Locator != "" || intent.SourceIP != "" || len(intent.Paths) < 1 || len(intent.Paths) > MaxRoutePaths || intent.Name == "" || !utf8.ValidString(intent.Name) || strings.TrimSpace(intent.Name) != intent.Name || utf8.RuneCountInString(intent.Name) > 128 {
		return bad()
	}
	for _, r := range intent.Name {
		if unicode.IsControl(r) {
			return bad()
		}
	}
	if _, err := identity.ParseNodeID(cfg.Node.NodeID); err != nil {
		return bad()
	}
	if _, err := identity.ParseNodeID(intent.TerminalNodeID); err != nil || intent.TerminalNodeID == cfg.Node.NodeID {
		return bad()
	}
	switch intent.Strategy {
	case route.StrategySelector, route.StrategyRace, route.StrategyBond, route.StrategyPeak:
	default:
		return bad()
	}
	if len(intent.Networks) < 1 || len(intent.Networks) > 2 {
		return bad()
	}
	previous := ""
	for _, n := range intent.Networks {
		if n != "tcp" && n != "udp" || n <= previous {
			return bad()
		}
		previous = n
	}
	ids := map[string]bool{}
	expected := ""
	book := ""
	var firstPeer PeerConfig
	for index, path := range intent.Paths {
		if !ValidInboundID(path.ID) || ids[path.ID] || len(path.Hops) < 1 || len(path.Hops) > MaxRouteHops {
			return bad()
		}
		ids[path.ID] = true
		runtime, err := hex.DecodeString(path.ExpectedRuntime)
		if err != nil || len(runtime) != 16 || hex.EncodeToString(runtime) != path.ExpectedRuntime || path.ExpectedRuntime == strings.Repeat("0", 32) {
			return bad()
		}
		if expected == "" {
			expected = path.ExpectedRuntime
		}
		if expected != path.ExpectedRuntime {
			return bad()
		}
		seen := map[string]bool{cfg.Node.NodeID: true}
		for _, hop := range path.Hops {
			if _, err := identity.ParseNodeID(hop.NodeID); err != nil || seen[hop.NodeID] || !ValidInboundID(hop.InboundID) {
				return bad()
			}
			seen[hop.NodeID] = true
			locator, err := netip.ParseAddrPort(hop.Locator)
			if err != nil || locator.Port() == 0 || !routeLiteral(locator.Addr()) || locator.String() != hop.Locator {
				return bad()
			}
			if hop.SourceIP != "" {
				source, err := netip.ParseAddr(hop.SourceIP)
				if err != nil || !routeLiteral(source) || source.String() != hop.SourceIP || source.Is4() != locator.Addr().Is4() {
					return bad()
				}
			}
		}
		if path.Hops[len(path.Hops)-1].NodeID != intent.TerminalNodeID {
			return bad()
		}
		peer, _, ok := FindPeer(cfg.Peers, path.Hops[0].NodeID)
		if !ok || !peer.Direction.CanDialOutbound() {
			return bad()
		}
		// A path's first hop is an explicit local relation; later relations are
		// resolved by their actual owner from signed book state, never a subtree.
		count := 0
		for _, p := range cfg.Peers {
			if p.NodeID == peer.NodeID {
				count++
			}
		}
		if count != 1 {
			return bad()
		}
		var security *NodeSecurityBinding
		for _, b := range cfg.NodeSecurity {
			if b.PeerName == peer.Name {
				copy := b
				security = &copy
			}
		}
		if security == nil || security.RemoteInboundID != path.Hops[0].InboundID {
			return bad()
		}
		if book == "" {
			book = security.BookID
		}
		if book != security.BookID {
			return bad()
		}
		if len(path.Hops) == 1 && security.ExpectedRuntimeInstanceID != path.ExpectedRuntime {
			return bad()
		}
		if index == 0 {
			firstPeer = peer
		}
	}
	if intent.Strategy != route.StrategyPeak && len(intent.PeakTargets) != 0 {
		return bad()
	}
	peaks := map[string]bool{}
	for _, id := range intent.PeakTargets {
		if !ids[id] || peaks[id] {
			return bad()
		}
		peaks[id] = true
	}
	return firstPeer, nil
}
