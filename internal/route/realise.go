package route

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// ShapeNone is the realisation of a target that nothing reaches: no direct
// address and no transit node worked (13 §4.2, 15 transit/no-path).
const ShapeNone Shape = "none"

// Realisation is how this node reaches the terminal of an automatic path
// (13 §2 "走法"): directly, through a port mapping on a transit node, or
// nested inside a stream to a transit node. It holds no secret; every
// credential is derived from the realm state when the outbound is built.
type Realisation struct {
	Shape Shape `json:"shape"`
	// Relay is the transit node of a mapped or nested realisation.
	Relay NodeID `json:"relay,omitempty"`
	// Listen is the port Relay maps for this node, host:port (mapped).
	Listen string `json:"listen,omitempty"`
	// RelayInbound and RelayAddress are the relay inbound this node dials
	// directly (nested).
	RelayInbound string `json:"relay_inbound,omitempty"`
	RelayAddress string `json:"relay_address,omitempty"`
	// Inbound and Address are the terminal's inbound this node speaks to
	// and its published address: the one dialled (direct), the one the
	// relay forwards to (mapped) or the one the relay dials (nested).
	Inbound string `json:"inbound,omitempty"`
	Address string `json:"address,omitempty"`
	// Reason is, for ShapeNone, the code a transit node refused the
	// terminal with (transit.target_unverified ...), empty when none did.
	Reason string `json:"reason,omitempty"`
	// Fallback is, for ShapeNested, why the relay's port mapping, which
	// 13 §4.2 prefers, is not used: FallbackMapping*; empty when the relay
	// offers none.
	Fallback string `json:"fallback,omitempty"`
}

// Fallbacks of a nested realisation through a relay that offers port
// mapping (13 §4.4).
const (
	// FallbackMappingUnreachable: the relay mapped a port this node could
	// not reach (a firewall), so the relay is only nested for a while.
	FallbackMappingUnreachable = "mapping_unreachable"
	// FallbackMappingRefused: the relay refused the mapping.
	FallbackMappingRefused = "mapping_refused"
)

// MappingTarget is the hop a port mapping forwards to: one published
// inbound address of a node.
type MappingTarget struct {
	Node    NodeID
	Inbound string
	Address string
}

// LaneObserver hears what happens to the carriers of one compiled lane:
// rendradapter reports every carrier it dialled, every carrier that closed
// and every dial that failed (13 §4.4).
type LaneObserver interface {
	LaneOpened()
	LaneClosed()
	LaneFailed(error)
}

// LaneExpiry is a LaneObserver whose lane can end for good. Expired, nil
// when the lane cannot, ends once nothing can carry through the lane any
// more: the transit node granted this node another port for the mapping
// the lane dials, so the port the lane was compiled with is gone (13 §5.5:
// a lease revoked when the realm rotated). A session pinned to the lane
// (13 §4.1, §9.7) would otherwise redial the dead port until Rendr's
// NoPathGrace runs out (15 load/rotate-under-load).
type LaneExpiry interface {
	Expired() context.Context
}

// ErrRealisationPending reports a route with an automatic path whose
// terminal the planner has not decided how to reach yet (13 §4.1: the way
// is decided before a session is built). The route carries nothing until
// it is decided: a session pinned to a guessed lane would keep that lane
// for its whole life (13 §9.7).
var ErrRealisationPending = errors.New("route: the transit planner has not decided how a terminal is reached yet")

// Realiser is the transit planner as route compilation sees it (13 §4.1).
// It answers from what it already decided and never blocks on the network:
// a target it has not decided yet makes the route wait (ErrRealisationPending),
// and the question itself tells the planner the target is in use.
type Realiser interface {
	// Realise returns the realisation of target in tree, false while there
	// is none yet.
	Realise(tree realm.TreeID, target NodeID) (Realisation, bool)
	// Mapping returns the port relay maps for this node towards next, and
	// the address of next's node it maps to: next itself, or another
	// published inbound address of the same node the relay verified when it
	// refused next's (13 §5.4, §7.2: the relay verifies the hop after it).
	// False while there is none: the first intermediate hop of a
	// hand-written path is then nested instead (13 §7.2).
	Mapping(tree realm.TreeID, relay NodeID, next MappingTarget) (string, MappingTarget, bool)
	// Stale says a realisation Realise returned no longer fits the
	// directory, so it was not used.
	Stale(tree realm.TreeID, target NodeID)
	// Observe returns the observer of a compiled path's lane, nil for none.
	Observe(tree realm.TreeID, path PathPlan) LaneObserver
}

// Realise applies r's choices to plan, which PlanRoute derived from t
// (13 §4, §7.2), and returns the observer of each path's lane. An automatic
// path takes the realisation of its terminal: its one hop becomes direct,
// or a relay hop followed by the terminal mapped or nested. A hand-written
// path keeps its node sequence exactly; only its first intermediate node
// may become a port mapping to the hop after it, the others stay nested.
// A choice that no longer fits t (the relay left the directory or stopped
// offering transit, the inbound or address is gone) is not used and r is
// told it is stale. An automatic path whose terminal is undecided, or
// whose choice was stale, stays as planned and the whole route is
// ErrRealisationPending once every path was looked at (so the planner hears
// about every target at once). A terminal nothing reaches fails the route
// with route.no_path. A hand-off path is realised up to its rendr terminal
// only, which is the node this node reaches (13 §8.1: the segment to the
// hand-off node may be direct or through transit); the nodes after it are
// the hand-off node's to realise, and its Exit is left as it is.
func Realise(t Topology, plan *Plan, r Realiser, accept func(Candidate) bool) ([]LaneObserver, error) {
	observers := make([]LaneObserver, len(plan.Paths))
	if r == nil {
		return observers, nil
	}
	pending := false
	for index := range plan.Paths {
		path := &plan.Paths[index]
		if len(path.Hops) == 0 {
			continue
		}
		if path.Automatic && len(path.Hops) == 1 {
			target := path.Hops[0].Node
			choice, ok := r.Realise(path.Tree, target)
			switch {
			case !ok:
				pending = true
			case choice.Shape == ShapeNone:
				return nil, &CompileError{Code: CodeNoPath, Path: path.ID, Node: target, Reason: choice.Reason,
					Details: "no direct address or transit node reaches the node"}
			default:
				hops, fits := realiseAutomatic(t, path.Tree, path.Hops[0], choice, accept)
				if !fits {
					r.Stale(path.Tree, target)
					pending = true
					break
				}
				path.Hops = hops
				if choice.Shape == ShapeNested {
					path.Fallback = choice.Fallback
				}
			}
		} else if len(path.Hops) >= 2 && path.Hops[1].Shape != ShapeMapped {
			next := path.Hops[1]
			relay, _ := t.Node(path.Hops[0].Node)
			listen, target, ok := r.Mapping(path.Tree, path.Hops[0].Node, MappingTarget{Node: next.Node, Inbound: next.InboundID, Address: next.Address})
			if ok && target.Node == next.Node && RelayListens(membershipIn(relay, path.Tree), listen) {
				if target.Inbound != next.InboundID || target.Address != next.Address {
					// The relay maps to another published address of the
					// same node: the hop speaks to that inbound there.
					if c, found := candidateFor(t, path.Tree, next.Node, target.Inbound, target.Address, accept); found {
						path.Hops[1] = c.hop(next.Online)
					} else {
						ok = false
					}
				}
				if ok {
					path.Hops[0] = relayHop(path.Hops[0], listen)
					path.Hops[1].Shape = ShapeMapped
				}
			}
		}
		observers[index] = r.Observe(path.Tree, *path)
	}
	if pending {
		return observers, ErrRealisationPending
	}
	return observers, nil
}

// relayHop is hop as the relay of a port mapping on listen.
func relayHop(hop HopPlan, listen string) HopPlan {
	return HopPlan{Node: hop.Node, Realm: hop.Realm, Decision: hop.Decision, Address: listen, Shape: ShapeRelay, Online: hop.Online}
}

// realiseAutomatic turns choice into the hops of an automatic path whose
// one hop PlanRoute derived as base.
func realiseAutomatic(t Topology, tree realm.TreeID, base HopPlan, choice Realisation, accept func(Candidate) bool) ([]HopPlan, bool) {
	terminal, ok := candidateFor(t, tree, base.Node, choice.Inbound, choice.Address, accept)
	if !ok {
		return nil, false
	}
	switch choice.Shape {
	case ShapeDirect:
		hop := terminal.hop(base.Online)
		hop.Shape = ShapeDirect
		return []HopPlan{hop}, true
	case ShapeMapped, ShapeNested:
	default:
		return nil, false
	}
	relay := choice.Relay
	if relay == "" || relay == base.Node || relay == t.Local {
		return nil, false
	}
	node, ok := t.Node(relay)
	if !ok {
		return nil, false
	}
	m := membershipIn(node, tree)
	if m.Tree != tree || !usableTier(m.Decision) || !m.Relay || m.Behind {
		return nil, false
	}
	// The relay must still reach the terminal itself (14 WP5.2): a choice
	// made before a tree change that cut it off is stale.
	if !usableTier(t.SegmentTier(tree, m.Realm, base.Realm)) {
		return nil, false
	}
	last := terminal.hop(base.Online)
	if choice.Shape == ShapeMapped {
		if !RelayListens(m, choice.Listen) {
			return nil, false
		}
		last.Shape = ShapeMapped
		first := relayHop(HopPlan{Node: relay, Realm: m.Realm, Decision: m.Decision, Online: m.Online}, choice.Listen)
		return []HopPlan{first, last}, true
	}
	entry, ok := candidateFor(t, tree, relay, choice.RelayInbound, choice.RelayAddress, accept)
	if !ok {
		return nil, false
	}
	first := entry.hop(m.Online)
	first.Shape = ShapeDirect
	last.Shape = ShapeNested
	return []HopPlan{first, last}, true
}

// candidateFor finds the published (inbound, address) of node in tree that
// this node may dial.
func candidateFor(t Topology, tree realm.TreeID, node NodeID, inbound, address string, accept func(Candidate) bool) (Candidate, bool) {
	n, ok := t.Node(node)
	if !ok || inbound == "" || address == "" {
		return Candidate{}, false
	}
	m := membershipIn(n, tree)
	if m.Tree != tree {
		return Candidate{}, false
	}
	for _, c := range Candidates(tree, node, m, accept) {
		if c.Inbound.ID == inbound && c.Address == address {
			return c, true
		}
	}
	return Candidate{}, false
}

// RelayListens reports whether listen, the address a transit node answered
// a mapping with, is one this node may dial: a port on an IP address the
// node itself published for one of its inbounds in the tree, as a transit
// node only maps on those (13 §5.8). A node that answers anything else
// does not get this node to dial another host for it.
func RelayListens(m Membership, listen string) bool {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if value, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || value == 0 {
		return false
	}
	ip = ip.Unmap()
	for _, inbound := range m.Inbounds {
		for _, address := range inbound.Addresses {
			published, err := netip.ParseAddrPort(address)
			if err == nil && published.Addr().Unmap() == ip {
				return true
			}
		}
	}
	return false
}
