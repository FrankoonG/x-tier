package route

import (
	"net"
	"net/netip"
	"slices"
	"sort"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// Intent is the route to plan: a terminal, the strategy and the node
// sequences that reach it (13 §7.1). The local node is never a hop.
type Intent struct {
	Terminal NodeID
	Strategy Strategy
	Paths    []PathIntent
}

// PathIntent is one configured node sequence. A single hop (the terminal)
// is automatic; two or more are hand-written and followed exactly.
type PathIntent struct {
	ID   string
	Hops []NodeID
}

// Options bounds and filters planning.
type Options struct {
	// MaxHops is system.max_path_hops. A value below 1 refuses every path.
	MaxHops int
	// Accept reports whether this node can use one inbound address of a
	// hop: a protocol and security it can dial and a credential it holds.
	// Nil accepts every candidate; callers that compile must supply it.
	Accept func(Candidate) bool
	// Tree, when set, plans every path in that tree only. A hand-off node
	// sets it to the tree of the principal that handed the flow over: what
	// came in through one tree never leaves through another (10 §3.6).
	Tree realm.TreeID
	// Unreachable reports a node this node's last reachability sample did
	// not reach. It only orders the members an automatic hand-off may pick
	// from (planAutomaticHandoff); nil treats every node as reachable.
	Unreachable func(NodeID) bool
}

// Candidate is one (inbound, address) of a hop offered to Options.Accept.
type Candidate struct {
	Tree     realm.TreeID
	Node     NodeID
	Realm    realm.RealmID
	Decision realm.Decision
	Inbound  Inbound
	Address  string
}

// Shape is how a hop is reached (13 §1).
type Shape string

const (
	// ShapeDirect: this node dials the hop's inbound itself.
	ShapeDirect Shape = "direct"
	// ShapeNested: this node speaks the hop's protocol inside the stream of
	// the hop before it, which only carries the bytes (13 §6).
	ShapeNested Shape = "nested"
	// ShapeRelay: the hop is a transit node that maps one of its ports to
	// the next hop (13 §5); Address is that port, and this node speaks no
	// protocol of the relay's on it.
	ShapeRelay Shape = "relay"
	// ShapeMapped: this node speaks the hop's protocol to the port the
	// relay hop before it maps to the hop's Address (13 §5.1).
	ShapeMapped Shape = "mapped"
)

// Plan is the derived form of one route: per path, each hop's inbound and
// address, and the rendr terminal all paths share (13 §9.3).
type Plan struct {
	Strategy      Strategy   `json:"strategy"`
	RendrTerminal NodeID     `json:"rendr_terminal"`
	Paths         []PathPlan `json:"paths"`
}

// PathPlan is one derived path.
type PathPlan struct {
	ID string `json:"id"`
	// Automatic marks a path that names only the terminal.
	Automatic bool         `json:"automatic"`
	Tree      realm.TreeID `json:"tree"`
	// Hops are the hops this node derives, ending at the rendr terminal.
	Hops          []HopPlan `json:"hops"`
	RendrTerminal NodeID    `json:"rendr_terminal"`
	// Exit lists the hops after a via-forward hand-off (13 §8). The rendr
	// terminal compiles them with its own tier; this node does not.
	Exit []NodeID `json:"exit,omitempty"`
	// FateGroup names the paths that share an intermediate node (13 §9.4);
	// empty for a path this node reaches directly.
	FateGroup string `json:"fate_group,omitempty"`
	// Segments say, segment by segment, whether this node dials directly,
	// a transit node maps a port, the next hop is nested or the rendr
	// terminal hands off (13 §12.3). They are derived from Hops and Exit
	// for route explain (DescribeSegments) and never decide anything.
	Segments []Segment `json:"segments,omitempty"`
	// Error is set on an explained path that cannot be used, never on a
	// path a route carries traffic on.
	Error *PathError `json:"error,omitempty"`
	// Fallback says why an automatic path nests through a relay that
	// offers port mapping (Realisation.Fallback).
	Fallback string `json:"fallback,omitempty"`
	// Warnings are public codes about how the route uses the path, such as
	// WarningFateGroupShared.
	Warnings []string `json:"warnings,omitempty"`
}

// Transit reports a path whose intermediate hops need port mapping or
// protocol nesting (13 §5, §6).
func (p PathPlan) Transit() bool { return len(p.Hops) > 1 }

// Handoff reports a path handed off at its rendr terminal (13 §8).
func (p PathPlan) Handoff() bool { return len(p.Exit) > 0 }

// HopPlan is one derived hop. It holds no secret: the credential is
// computed from the hop's realm key or grant only when the outbound is built.
type HopPlan struct {
	Node      NodeID         `json:"node_id"`
	Realm     realm.RealmID  `json:"realm"`
	Decision  realm.Decision `json:"tier"`
	InboundID string         `json:"inbound_id"`
	Protocol  string         `json:"protocol"`
	Address   string         `json:"address"`
	Shape     Shape          `json:"shape,omitempty"`
	Online    bool           `json:"online"`
}

// PlanRoute checks a route against the topology and derives every path
// (13 §7.2, §7.3). Any failure refuses the whole route; the error is a
// *CompileError naming the path and, where one is at fault, the hop.
func PlanRoute(t Topology, intent Intent, opts Options) (Plan, error) {
	if t.Local == "" {
		return Plan{}, errf(CodePathInvalid, "", "", "the local node is unknown")
	}
	if len(intent.Paths) == 0 {
		return Plan{}, errf(CodePathsEmpty, "", "", "at least one path is required")
	}
	if len(intent.Paths) > MaxPaths {
		return Plan{}, errf(CodeTooManyPaths, "", "", "a route holds at most %d paths", MaxPaths)
	}
	if !intent.Strategy.Valid() {
		return Plan{}, errf(CodeStrategyInvalid, "", "", "strategy must be selector, race or bond")
	}
	out := Plan{Strategy: intent.Strategy, Paths: make([]PathPlan, 0, len(intent.Paths))}
	ids := map[string]bool{}
	for _, path := range intent.Paths {
		if path.ID == "" || ids[path.ID] {
			return Plan{}, errf(CodePathInvalid, path.ID, "", "path IDs must be present and unique")
		}
		ids[path.ID] = true
		planned, err := planPath(t, intent.Terminal, path, opts)
		if err != nil {
			return Plan{}, err
		}
		if len(out.Paths) > 0 && planned.RendrTerminal != out.RendrTerminal {
			return Plan{}, errf(CodePathsTerminalMismatch, path.ID, planned.RendrTerminal,
				"every path of a route must end its rendr session on the same node")
		}
		// A route's paths share one rendr session, whose OPEN carries one
		// hand-off sequence (13 §8.2): its terminal cannot carry the
		// session on along two.
		if len(out.Paths) > 0 && !slices.Equal(planned.Exit, out.Paths[0].Exit) {
			return Plan{}, errf(CodePathsTerminalMismatch, path.ID, planned.RendrTerminal,
				"every path of a route must hand off along the same nodes")
		}
		out.RendrTerminal = planned.RendrTerminal
		out.Paths = append(out.Paths, planned)
	}
	return out, nil
}

func planPath(t Topology, terminal NodeID, path PathIntent, opts Options) (PathPlan, error) {
	hops := path.Hops
	if len(hops) == 0 || terminal == "" || hops[len(hops)-1] != terminal {
		return PathPlan{}, errf(CodePathInvalid, path.ID, "", "a path ends at the route's terminal")
	}
	if opts.MaxHops < 1 || len(hops) > opts.MaxHops {
		return PathPlan{}, errf(CodePathTooLong, path.ID, "", "a path has at most %d hops", max(opts.MaxHops, 0))
	}
	seen := map[NodeID]bool{t.Local: true}
	for _, hop := range hops {
		if hop == "" {
			return PathPlan{}, errf(CodePathInvalid, path.ID, "", "a hop names no node")
		}
		if seen[hop] {
			return PathPlan{}, errf(CodePathCycle, path.ID, hop, "a node appears twice or is this node")
		}
		seen[hop] = true
	}
	var trees []realm.TreeID
	for index, hop := range hops {
		node, ok := t.Node(hop)
		if !ok || len(node.Memberships) == 0 {
			return PathPlan{}, errf(CodeHopUnknown, path.ID, hop, "the node is not in this node's directory")
		}
		own := make([]realm.TreeID, 0, len(node.Memberships))
		for _, m := range node.Memberships {
			own = append(own, m.Tree)
		}
		if index == 0 {
			trees = own
			slices.Sort(trees)
			trees = slices.Compact(trees)
		} else {
			trees = slices.DeleteFunc(trees, func(tree realm.TreeID) bool { return !slices.Contains(own, tree) })
		}
	}
	if opts.Tree != "" {
		trees = slices.DeleteFunc(trees, func(tree realm.TreeID) bool { return tree != opts.Tree })
	}
	if len(trees) == 0 {
		return PathPlan{}, errf(CodePathCrossesTrees, path.ID, "", "every hop of a path must be in one realm tree")
	}
	var first error
	for _, tree := range trees {
		planned, err := planInTree(t, tree, path, opts)
		if err == nil {
			return planned, nil
		}
		if first == nil {
			first = err
		}
	}
	return PathPlan{}, first
}

func membershipIn(n Node, tree realm.TreeID) Membership {
	for _, m := range n.Memberships {
		if m.Tree == tree {
			return m
		}
	}
	return Membership{}
}

func usableTier(d realm.Decision) bool {
	return d.Tier == realm.TierFullControl || d.Tier == realm.TierDirectForward
}

func planInTree(t Topology, tree realm.TreeID, path PathIntent, opts Options) (PathPlan, error) {
	hops := path.Hops
	members := make([]Membership, len(hops))
	for i, hop := range hops {
		members[i] = membershipIn(t.Nodes[hop], tree)
	}
	if len(hops) == 1 && members[0].Decision.Tier == realm.TierViaForward {
		return planAutomaticHandoff(t, tree, path, members[0], opts)
	}
	// The first via-forward hop is handed off by the hop right before it,
	// which must be a member of the nearest last-layer realm (13 §8.1).
	local := len(hops)
	for i, m := range members {
		if m.Decision.Tier != realm.TierViaForward {
			continue
		}
		if i == 0 || m.Decision.FirstHopRealm == "" || members[i-1].Realm != m.Decision.FirstHopRealm {
			return PathPlan{}, errf(CodeHandoffInvalid, path.ID, hops[i],
				"a via-forward hop must follow a member of the realm that hands it off")
		}
		local = i
		break
	}
	// Every node after the hand-off is carried on by the hand-off node with
	// its own tier, so each must be one that node hands off for this node:
	// via-forward through the same last-layer realm. Anything else (a
	// realm under the last layer this node cannot use, say) would borrow
	// the hand-off node's tier for a node this node has no right to, and
	// the hand-off node refuses it (CheckHandoff).
	for i := local + 1; i < len(hops); i++ {
		if d := members[i].Decision; d.Tier != realm.TierViaForward || d.FirstHopRealm != members[local].Decision.FirstHopRealm {
			return PathPlan{}, errf(CodeHandoffInvalid, path.ID, hops[i],
				"every node after a hand-off must be one the same last-layer realm hands off")
		}
	}
	last := len(hops) - 1
	for i := 0; i < local; i++ {
		if !usableTier(members[i].Decision) {
			code := CodeHopTierDenied
			if i == last {
				code = CodeTerminalTierDenied
			}
			return PathPlan{}, errf(code, path.ID, hops[i], "this node may not use the node directly")
		}
		if i < local-1 && !members[i].Relay {
			return PathPlan{}, errf(CodeHopRelayDisabled, path.ID, hops[i], "the node does not offer transit")
		}
	}
	if err := checkRelaySegments(t, tree, path, members, local-1); err != nil {
		return PathPlan{}, err
	}
	if !t.Nodes[hops[local-1]].RendrCapable {
		return PathPlan{}, errf(CodeTerminalNotRendr, path.ID, hops[local-1], "the node does not run rendr")
	}
	out := PathPlan{ID: path.ID, Automatic: len(hops) == 1, Tree: tree, Hops: make([]HopPlan, 0, local), RendrTerminal: hops[local-1]}
	for i := 0; i < local; i++ {
		hop, ok := deriveHop(tree, hops[i], members[i], opts.Accept)
		if !ok {
			return PathPlan{}, errf(CodeHopNoUsableInbound, path.ID, hops[i], "the node publishes no inbound this node can use")
		}
		if i == 0 {
			hop.Shape = ShapeDirect
		}
		out.Hops = append(out.Hops, hop)
	}
	if local < len(hops) {
		out.Exit = slices.Clone(hops[local:])
	}
	return out, nil
}

// planAutomaticHandoff plans an automatic path whose terminal this node may
// use only via-forward (13 §8.1): the path becomes one hop to a member of
// the nearest last-layer realm, its rendr terminal, which hands the flow
// off to the terminal. The member is the first by NodeID that this node may
// use directly, that runs rendr and that publishes an inbound this node can
// dial, so every compile picks the same one; the transit planner may still
// reach it through a relay (Realise). Presence does not choose (12 §6.1);
// a member the last reachability sample did not reach (Options.Unreachable)
// is passed over while another one is left, so a new session moves to
// another member when the one handing off has gone (13 §8.1).
func planAutomaticHandoff(t Topology, tree realm.TreeID, path PathIntent, terminal Membership, opts Options) (PathPlan, error) {
	target := path.Hops[0]
	via := terminal.Decision.FirstHopRealm
	if via == "" {
		return PathPlan{}, errf(CodeHandoffInvalid, path.ID, target, "no last-layer realm hands the node off")
	}
	ids := make([]NodeID, 0, len(t.Nodes))
	for id := range t.Nodes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var chosen *HopPlan
	for _, id := range ids {
		node := t.Nodes[id]
		m := membershipIn(node, tree)
		if id == t.Local || id == target || m.Tree != tree || m.Realm != via || !usableTier(m.Decision) || !node.RendrCapable {
			continue
		}
		hop, ok := deriveHop(tree, id, m, opts.Accept)
		if !ok {
			continue
		}
		hop.Shape = ShapeDirect
		if opts.Unreachable != nil && opts.Unreachable(id) {
			if chosen == nil {
				chosen = &hop
			}
			continue
		}
		chosen = &hop
		break
	}
	if chosen == nil {
		return PathPlan{}, errf(CodeNoPath, path.ID, target, "no member of the last-layer realm that hands the node off can be used")
	}
	return PathPlan{ID: path.ID, Automatic: true, Tree: tree, Hops: []HopPlan{*chosen}, RendrTerminal: chosen.Node, Exit: []NodeID{target}}, nil
}

// Candidates lists the (inbound, address) pairs of node in tree that this
// node may dial, in the order a hop is derived (13 §7.2, §4.2): inbounds
// that carry streams and that accept allows, public addresses before
// private ones, then by inbound ID, then in published order. A member that
// is behind publishes nothing usable.
func Candidates(tree realm.TreeID, node NodeID, m Membership, accept func(Candidate) bool) []Candidate {
	if m.Behind {
		return nil
	}
	var out []Candidate
	for _, inbound := range m.Inbounds {
		if !inbound.Stream || inbound.ID == "" {
			continue
		}
		for _, address := range inbound.Addresses {
			candidate := Candidate{Tree: tree, Node: node, Realm: m.Realm, Decision: m.Decision, Inbound: inbound, Address: address}
			if accept != nil && !accept(candidate) {
				continue
			}
			out = append(out, candidate)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := PublicAddress(out[i].Address), PublicAddress(out[j].Address)
		if pi != pj {
			return pi
		}
		return out[i].Inbound.ID < out[j].Inbound.ID
	})
	return out
}

// deriveHop picks the hop's inbound and address: the first of Candidates.
func deriveHop(tree realm.TreeID, node NodeID, m Membership, accept func(Candidate) bool) (HopPlan, bool) {
	choices := Candidates(tree, node, m, accept)
	if len(choices) == 0 {
		return HopPlan{}, false
	}
	return choices[0].hop(m.Online), true
}

// hop is the derived hop that dials c.
func (c Candidate) hop(online bool) HopPlan {
	return HopPlan{Node: c.Node, Realm: c.Realm, Decision: c.Decision, InboundID: c.Inbound.ID,
		Protocol: c.Inbound.Protocol, Address: c.Address, Online: online}
}

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// PublicAddress reports whether a host:port address counts as public
// (13 §3): a global unicast IP outside RFC 1918, CGNAT 100.64/10 and ULA, or
// any DNS name.
func PublicAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierGradeNAT.Contains(ip)
}
