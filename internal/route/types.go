// Package route plans user routes over this node's realm directories
// (13 §7): which inbound and address each hop of a path uses, and whether
// the path is allowed at all. It never decides a tier itself; every node
// carries the realm.Decision the single evaluator returned for it.
package route

import (
	"strings"

	"github.com/FrankoonG/x-tier/internal/realm"
)

type NodeID string

func (id NodeID) String() string {
	return string(id)
}

type Strategy string

const (
	StrategySelector Strategy = "selector"
	StrategyRace     Strategy = "race"
	StrategyBond     Strategy = "bond"
)

// Valid reports whether s is one of the three strategies (13 §9.2).
func (s Strategy) Valid() bool {
	return s == StrategySelector || s == StrategyRace || s == StrategyBond
}

// MaxPaths bounds the paths of one route: a rendr group holds at most 16
// leaves, and the passive side accepts as many carriers per session
// (13 §9.2).
const MaxPaths = 16

type Node struct {
	ID            NodeID `json:"id"`
	DisplayName   string `json:"display_name,omitempty"`
	RendrCapable  bool   `json:"rendr_capable"`
	Disabled      bool   `json:"disabled,omitempty"`
	DisabledCause string `json:"disabled_cause,omitempty"`
	// Memberships lists the trees in which this node sees the target, one
	// entry per tree, sorted by tree. A node outside every tree has none
	// and cannot be part of a path.
	Memberships []Membership `json:"memberships,omitempty"`
}

// Membership is what this node knows about a target in one tree (13 §3):
// the target's realm, the tier this node holds over it and the inbounds
// the target published there.
type Membership struct {
	Tree  realm.TreeID  `json:"tree"`
	Realm realm.RealmID `json:"realm"`
	// Decision is realm.Evaluate(this node's realm, Realm) in Tree.
	Decision realm.Decision `json:"tier"`
	// Online reports a fresh presence heartbeat. It is shown, never used to
	// choose: presence does not recompile routes (12 §6.1).
	Online bool `json:"online"`
	// Behind marks a member whose records are not at its realm's current
	// epoch; it publishes no usable inbound.
	Behind bool `json:"behind,omitempty"`
	// Relay is the target's transit.serve offer (13 §5.9).
	Relay    bool      `json:"relay"`
	Inbounds []Inbound `json:"inbounds,omitempty"`
}

// Inbound is the part of a published inbound locator that route planning
// reads: its stable ID, protocol, whether it carries streams, and its
// dialable addresses in published order.
type Inbound struct {
	ID        string   `json:"id"`
	Protocol  string   `json:"protocol"`
	Stream    bool     `json:"stream"`
	Addresses []string `json:"addresses"`
}

// Edge is one hop a node can dial: From reaches To.
type Edge struct {
	From          NodeID `json:"from"`
	To            NodeID `json:"to"`
	Enabled       bool   `json:"enabled"`
	DisabledCause string `json:"disabled_cause,omitempty"`
}

type Topology struct {
	Local NodeID          `json:"local"`
	Nodes map[NodeID]Node `json:"nodes"`
	Edges []Edge          `json:"edges"`
	// Trees evaluates this node's view of each tree, for the tier of one
	// hop over another (SegmentTier, AddTree).
	Trees map[realm.TreeID]*realm.Evaluator `json:"-"`
}

func (t *Topology) AddNode(n Node) {
	if t.Nodes == nil {
		t.Nodes = map[NodeID]Node{}
	}
	t.Nodes[n.ID] = n
}

func (t *Topology) AddEdge(e Edge) {
	t.Edges = append(t.Edges, e)
}

func (t Topology) Node(id NodeID) (Node, bool) {
	n, ok := t.Nodes[id]
	return n, ok
}

func (t Topology) Edge(from, to NodeID) (Edge, bool) {
	for _, e := range t.Edges {
		if e.From == from && e.To == to {
			return e, true
		}
	}
	return Edge{}, false
}

// SplitPath parses the CLI path form "B/C/T" (13 §7.1) into node IDs.
// Empty segments are dropped; IDs are not resolved or checked here.
func SplitPath(expr string) []NodeID {
	raw := strings.FieldsFunc(expr, func(r rune) bool { return r == '/' || r == '\\' })
	out := make([]NodeID, 0, len(raw))
	for _, part := range raw {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, NodeID(part))
		}
	}
	return out
}
