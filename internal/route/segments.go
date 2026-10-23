package route

// Method is how one segment of a derived path carries the bytes, in the
// words route explain shows the operator (13 §12.3): A → R1 (port mapping
// 198.51.100.4:41234) → T, A → R1 (nesting) → T, D → C1 ⇒ P1.
type Method string

const (
	// MethodDirect: the segment's From dials To itself. Only the first
	// segment, from this node, is direct; it reaches either an inbound of
	// To or a port To maps for this node.
	MethodDirect Method = "direct"
	// MethodMapping: From forwards a port it maps for this node to To's
	// inbound, untouched (13 §5).
	MethodMapping Method = "mapping"
	// MethodNesting: this node speaks To's protocol inside its stream to
	// From, which dials To once for it (13 §6).
	MethodNesting Method = "nesting"
	// MethodHandoff: From, the rendr terminal, ends this node's session and
	// starts its own towards To (13 §8).
	MethodHandoff Method = "handoff"
	// MethodOnward: a segment after a hand-off, which the hand-off node
	// derives with its own tier and directory; this node knows only the
	// node sequence.
	MethodOnward Method = "onward"
)

// Segment is one step of a derived path, from one node to the next.
type Segment struct {
	From   NodeID `json:"from"`
	To     NodeID `json:"to"`
	Method Method `json:"method"`
	// InboundID and Protocol name the inbound of To this node speaks to.
	// Both are empty for a port mapped for this node, which speaks no
	// protocol of the transit node's, and after a hand-off.
	InboundID string `json:"inbound_id,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	// Address is where From sends the bytes: To's published address, or,
	// on a direct segment to a transit node that maps a port, that port.
	Address string `json:"address,omitempty"`
	// Listen is the port From maps for this node (mapping).
	Listen string `json:"listen,omitempty"`
}

// SegmentsFrom describes the path as this node (local) realises it: one
// segment per hop, then one per node after a hand-off. It reads the hops'
// shapes only and holds no credential.
func (p PathPlan) SegmentsFrom(local NodeID) []Segment {
	out := make([]Segment, 0, len(p.Hops)+len(p.Exit))
	from := local
	for index, hop := range p.Hops {
		segment := Segment{From: from, To: hop.Node, Method: MethodDirect, InboundID: hop.InboundID, Protocol: hop.Protocol, Address: hop.Address}
		switch {
		case index == 0:
		case hop.Shape == ShapeMapped:
			segment.Method, segment.Listen = MethodMapping, p.Hops[index-1].Address
		default:
			// Every later hop of a path is nested unless the hop before it
			// maps a port to it (13 §7.2).
			segment.Method = MethodNesting
		}
		out = append(out, segment)
		from = hop.Node
	}
	for index, node := range p.Exit {
		method := MethodOnward
		if index == 0 {
			method = MethodHandoff
		}
		out = append(out, Segment{From: from, To: node, Method: method})
		from = node
	}
	return out
}

// DescribeSegments sets the Segments of every path of plan, as local
// realises it. Call it on the plan route explain shows, after the transit
// planner's choices were applied.
func DescribeSegments(plan *Plan, local NodeID) {
	if plan == nil {
		return
	}
	for index := range plan.Paths {
		plan.Paths[index].Segments = plan.Paths[index].SegmentsFrom(local)
	}
}
