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

// Shape is how a hop is reached (13 §1). Only the first hop is reached
// directly from this node; mapping and nesting are chosen by the transit
// planner (M4), so later hops carry no shape yet.
type Shape string

const (
	ShapeDirect Shape = "direct"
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

type addressChoice struct {
	inbound Inbound
	address string
	public  bool
}

// deriveHop picks the hop's inbound and address (13 §7.2, §4.2): inbounds
// that carry streams and that accept allows, public addresses before
// private ones, then by inbound ID, then in published order.
func deriveHop(tree realm.TreeID, node NodeID, m Membership, accept func(Candidate) bool) (HopPlan, bool) {
	if m.Behind {
		return HopPlan{}, false
	}
	var choices []addressChoice
	for _, inbound := range m.Inbounds {
		if !inbound.Stream || inbound.ID == "" {
			continue
		}
		for _, address := range inbound.Addresses {
			candidate := Candidate{Tree: tree, Node: node, Realm: m.Realm, Decision: m.Decision, Inbound: inbound, Address: address}
			if accept != nil && !accept(candidate) {
				continue
			}
			choices = append(choices, addressChoice{inbound: inbound, address: address, public: PublicAddress(address)})
		}
	}
	if len(choices) == 0 {
		return HopPlan{}, false
	}
	sort.SliceStable(choices, func(i, j int) bool {
		if choices[i].public != choices[j].public {
			return choices[i].public
		}
		return choices[i].inbound.ID < choices[j].inbound.ID
	})
	chosen := choices[0]
	return HopPlan{Node: node, Realm: m.Realm, Decision: m.Decision, InboundID: chosen.inbound.ID,
		Protocol: chosen.inbound.Protocol, Address: chosen.address, Online: m.Online}, true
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
