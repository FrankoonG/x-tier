// Package localview builds the topology this node can describe from its
// realm directories (12 §4, 13 §3): every node in view, in each tree, with
// the tier this node holds over it. Tiers come from realm.Evaluate on the
// tree the directory built; this package never decides one itself.
package localview

import (
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
)

// ErrInvalid reports a directory view that does not contain this node.
var ErrInvalid = errors.New("localview: invalid directory view")

// Node is one node in view in one tree.
type Node struct {
	ID          identity.NodeID `json:"id"`
	Tree        realm.TreeID    `json:"tree"`
	Realm       realm.RealmID   `json:"realm"`
	DisplayName string          `json:"display_name,omitempty"`
	// Decision is this node's tier over the target; it serializes as the
	// API tier word ("member" for the same realm).
	Decision realm.Decision `json:"tier"`
	// Online reports a fresh presence heartbeat.
	Online bool `json:"online"`
	// Behind reports a member whose profile is not at its realm's current
	// epoch; nothing is compiled towards it.
	Behind       bool                      `json:"behind,omitempty"`
	RendrCapable bool                      `json:"rendr_capable"`
	Transit      realmdir.TransitOffer     `json:"transit"`
	Inbounds     []realmdir.InboundLocator `json:"inbounds,omitempty"`
}

// Usable reports whether this node may use the target directly as egress or
// transit: full control or direct forward (10 §4.3).
func (n Node) Usable() bool {
	return n.Decision.Tier == realm.TierFullControl || n.Decision.Tier == realm.TierDirectForward
}

// View is this node's topology across all of its trees.
type View struct {
	Self  identity.NodeID `json:"self"`
	Nodes []Node          `json:"nodes"`
}

// Standalone is the view of a node in no realm: itself alone.
func Standalone(self identity.NodeID, displayName string) View {
	return View{Self: self, Nodes: []Node{{ID: self, DisplayName: displayName, RendrCapable: true,
		Decision: realm.Decision{Tier: realm.TierFullControl, SameRealm: true}}}}
}

// Build combines the views of every tree this node belongs to. A member
// with an expired profile is left out: expired records do not enter the
// topology (12 §16).
func Build(self identity.NodeID, trees ...realmdir.View) (View, error) {
	return build(realm.Evaluate, self, trees...)
}

func build(evaluate realmdir.Evaluator, self identity.NodeID, trees ...realmdir.View) (View, error) {
	out := View{Self: self, Nodes: []Node{}}
	for _, tree := range trees {
		home, ok := tree.Realm(tree.Self)
		if !ok || !slices.ContainsFunc(home.Members, func(m realmdir.Member) bool { return m.Node == self }) {
			return View{}, ErrInvalid
		}
		for _, r := range tree.Realms {
			decision := evaluate(tree.Self, r.ID, tree.Tree)
			if !decision.Tier.Valid() || decision.Tier == realm.TierInvisible {
				continue
			}
			for _, m := range r.Members {
				if m.Profile == nil || m.ProfileExpired {
					continue
				}
				node := Node{ID: m.Node, Tree: tree.Tree.Tree, Realm: r.ID, DisplayName: m.Profile.DisplayName,
					Decision: decision, Online: m.Presence != nil, Behind: m.Behind,
					RendrCapable: m.Profile.Software.Rendr != "", Transit: m.Profile.Transit}
				for _, inbound := range m.Inbounds {
					inbound.Locators = slices.DeleteFunc(slices.Clone(inbound.Locators), func(l realmdir.Locator) bool { return !l.Dialable() })
					if len(inbound.Locators) > 0 {
						node.Inbounds = append(node.Inbounds, inbound)
					}
				}
				out.Nodes = append(out.Nodes, node)
			}
		}
	}
	return out, nil
}

// Topology returns the route topology: every node in view, once, and an
// edge from this node to each node it may use directly that is online, not
// behind and has a dialable inbound. Paths through further hops are the
// route planner's (13 §7); edges between other nodes are not invented here.
func (v View) Topology() route.Topology {
	t := route.Topology{Local: route.NodeID(v.Self)}
	t.AddNode(route.Node{ID: route.NodeID(v.Self), RendrCapable: true})
	reach := map[route.NodeID]route.Edge{}
	for _, n := range v.Nodes {
		id := route.NodeID(n.ID)
		if n.ID == v.Self {
			t.AddNode(route.Node{ID: id, DisplayName: n.DisplayName, RendrCapable: true})
			continue
		}
		if existing, ok := t.Node(id); !ok || existing.DisplayName == "" {
			t.AddNode(route.Node{ID: id, DisplayName: n.DisplayName, RendrCapable: n.RendrCapable})
		}
		if !n.Usable() {
			continue
		}
		edge := route.Edge{From: t.Local, To: id, Enabled: n.Online && !n.Behind && len(n.Inbounds) > 0}
		switch {
		case n.Behind:
			edge.DisabledCause = "realm.member_behind"
		case len(n.Inbounds) == 0:
			edge.DisabledCause = "realm.no_inbound"
		case !n.Online:
			edge.DisabledCause = "realm.offline"
		}
		if previous, ok := reach[id]; !ok || !previous.Enabled && edge.Enabled {
			reach[id] = edge
		}
	}
	ids := make([]route.NodeID, 0, len(reach))
	for id := range reach {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		t.AddEdge(reach[id])
	}
	return t
}
