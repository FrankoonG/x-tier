package xrayconfig

import (
	"slices"
	"sort"
	"strconv"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
	"github.com/xtls/xray-core/core"
)

// ShapeNested marks a hop reached by protocol nesting (13 §6): this node
// speaks the hop's own protocol with its own credential for the hop, inside
// the stream of the hop before it, which only carries the bytes.
const ShapeNested = route.ShapeNested

// chainHopTag names the outbound of hop index of a chained path; the last
// hop keeps the path's own tag, which the lane dials.
func chainHopTag(tag string, index int) string {
	return tag + ".h" + strconv.Itoa(index)
}

// chainOutbounds builds the outbounds of one planned path (13 §6.1): the
// first hop dialled directly, every later hop nested inside the hop before
// it through sockopt.dialerProxy, never proxySettings. The last outbound,
// tagged tag, reaches the path's rendr terminal; the lane dials it and Xray
// dials the others underneath. Each hop is authenticated with this node's
// own credential for that hop, so every intermediate node relays the next
// hop's TLS or REALITY without reading it.
//
// The first hop may instead be a relay that maps a port (13 §5, §6.1 "映射
// 和嵌套可以混用"): it gets no outbound, and the hop after it, shaped
// mapped, is dialled directly at the relay's port with that hop's own
// protocol and credential. Only the first hop may be such a relay
// (13 §7.2).
//
// A nested hop must be pinned TLS or REALITY over a TCP-based transport
// (13 §6.3): a relay that shares the realm derives the same inner
// credential, so only the pinned server key keeps it from reading the
// stream, and inner QUIC needs UDP through the relay, which the first
// milestone does not carry. When the planner picked another inbound for
// such a hop, the hop moves to the hop's best inbound that qualifies,
// ordered as the planner orders (public addresses first, then by inbound
// ID); without one the path fails with route.hop_no_usable_inbound.
//
// path's hops are updated with the inbound each hop uses and its shape.
// Credentials and locators are returned for the route's security digest,
// one per hop that has an outbound.
func (d *routeDirectory) chainOutbounds(tag string, path *route.PathPlan) ([]*core.OutboundHandlerConfig, []routeCredential, []realmdir.InboundLocator, *RouteError) {
	outbounds := make([]*core.OutboundHandlerConfig, 0, len(path.Hops))
	credentials := make([]routeCredential, 0, len(path.Hops))
	locators := make([]realmdir.InboundLocator, 0, len(path.Hops))
	last := len(path.Hops) - 1
	// outer is the tag of the outbound the next hop nests in; mappedAt is
	// the relay port the next hop is dialled at.
	outer, mappedAt := "", ""
	for index := range path.Hops {
		hop := &path.Hops[index]
		invalid := &RouteError{Code: RouteCodeOutboundInvalid, PathID: path.ID, NodeID: string(hop.Node)}
		switch {
		case hop.Shape == route.ShapeRelay:
			if index != 0 || index == last || path.Hops[index+1].Shape != route.ShapeMapped || hop.Address == "" {
				return nil, nil, nil, invalid
			}
			mappedAt = hop.Address
			continue
		case hop.Shape == route.ShapeMapped:
			if mappedAt == "" {
				return nil, nil, nil, invalid
			}
		case index > 0:
			nested, ok := d.nestedHop(path.Tree, *hop)
			if !ok {
				return nil, nil, nil, &RouteError{Code: route.CodeHopNoUsableInbound, PathID: path.ID, NodeID: string(hop.Node)}
			}
			*hop = nested
			hop.Shape = ShapeNested
		}
		hopTag := tag
		if index < last {
			hopTag = chainHopTag(tag, index)
		}
		outbound, credential, locator, err := d.hopOutbound(hopTag, path.Tree, *hop, mappedAt)
		if err != nil {
			return nil, nil, nil, invalid
		}
		if outer != "" {
			outbound, err = xraycarrierprofile.WithDialerProxy(outbound, outer)
			if err != nil {
				return nil, nil, nil, invalid
			}
		}
		outer, mappedAt = hopTag, ""
		outbounds = append(outbounds, outbound)
		credentials = append(credentials, credential)
		locators = append(locators, locator)
	}
	return outbounds, credentials, locators, nil
}

// nestedHop returns hop on an inbound that can be nested: the planner's
// choice when it qualifies, else the best qualifying inbound address of the
// same node in the same tree that this node can use.
func (d *routeDirectory) nestedHop(tree realm.TreeID, hop route.HopPlan) (route.HopPlan, bool) {
	if locator, ok := d.locators[routeLocatorKey{tree: tree, node: hop.Node, inbound: hop.InboundID}]; ok && nestable(locator) {
		return hop, true
	}
	type choice struct {
		locator realmdir.InboundLocator
		address string
		public  bool
	}
	var choices []choice
	for key, locator := range d.locators {
		if key.tree != tree || key.node != hop.Node || !nestable(locator) {
			continue
		}
		addresses := make([]string, 0, len(locator.Locators))
		for _, l := range locator.Locators {
			addresses = append(addresses, l.Address)
		}
		inbound := route.Inbound{ID: locator.InboundID, Protocol: locator.Protocol, Stream: locator.Network.Stream, Addresses: addresses}
		for _, address := range addresses {
			if d.accept(route.Candidate{Tree: tree, Node: hop.Node, Realm: hop.Realm, Decision: hop.Decision, Inbound: inbound, Address: address}) {
				choices = append(choices, choice{locator: locator, address: address, public: route.PublicAddress(address)})
			}
		}
	}
	if len(choices) == 0 {
		return route.HopPlan{}, false
	}
	sort.SliceStable(choices, func(i, j int) bool {
		if choices[i].public != choices[j].public {
			return choices[i].public
		}
		if choices[i].locator.InboundID != choices[j].locator.InboundID {
			return choices[i].locator.InboundID < choices[j].locator.InboundID
		}
		return slices.IndexFunc(choices[i].locator.Locators, func(l realmdir.Locator) bool { return l.Address == choices[i].address }) <
			slices.IndexFunc(choices[j].locator.Locators, func(l realmdir.Locator) bool { return l.Address == choices[j].address })
	})
	chosen := choices[0]
	hop.InboundID, hop.Protocol, hop.Address = chosen.locator.InboundID, chosen.locator.Protocol, chosen.address
	return hop, true
}

// nestable reports an inbound that may be an inner hop (13 §6.3, 11 §8.4):
// a stream over a TCP-based transport, behind a pinned TLS certificate or
// a REALITY key.
func nestable(locator realmdir.InboundLocator) bool {
	if !locator.Network.Stream || locator.Transport.Type == "quic" || locator.Protocol == "hysteria2" {
		return false
	}
	switch locator.Security.Kind {
	case "tls":
		return len(locator.Security.TLSCertSHA256) == 64
	case "reality":
		return locator.Security.RealityPublicKey != ""
	}
	return false
}
