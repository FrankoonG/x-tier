package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/xtls/xray-core/core"
)

// Handoff is one onward leg of a via-forward hand-off (13 §8.2): the node
// sequence a session's business OPEN asked this node, its rendr terminal,
// to carry the flow through, in the tree of the account that carried it.
// The leg is an ordinary route of this node's own: planned over this
// node's directory with this node's tier, its hops dialled with this
// node's credentials, so the next node sees this node's realm (13 §8.3).
type Handoff struct {
	Tree realm.TreeID
	Exit []identity.NodeID
}

// MaxHandoffs bounds the onward legs one compile builds; the data plane
// keeps no more demand than this (12 §6.2 spirit: every set a peer can
// grow is bounded).
const MaxHandoffs = 64

// handoffNetworks are the networks of every onward leg: a hand-off carries
// whichever session the grantee opened.
var handoffNetworks = []string{"tcp", "udp"}

// Key names the leg: its tree and node sequence. Two hand-offs with the
// same key share one compiled route.
func (h Handoff) Key() string {
	parts := make([]string, 0, len(h.Exit)+1)
	parts = append(parts, string(h.Tree))
	for _, node := range h.Exit {
		parts = append(parts, string(node))
	}
	return strings.Join(parts, "/")
}

// valid reports a leg worth planning: a tree and a non-empty sequence no
// longer than any path may be.
func (h Handoff) valid() bool {
	return h.Tree != "" && len(h.Exit) > 0 && len(h.Exit) <= MaxHandoffHops
}

// MaxHandoffHops bounds a leg's node sequence: it is the tail of a path.
const MaxHandoffHops = 10

func handoffSum(key string) string {
	sum := sha256.Sum256([]byte("xtier/handoff/v1\x00" + key))
	return hex.EncodeToString(sum[:])
}

// handoffRouteID is the binding ID of a leg. The colon keeps it apart from
// every configured route ID, which never contains one.
func handoffRouteID(key string) string { return "handoff:" + handoffSum(key)[:32] }

// handoffRouteTag is the outbound tag of a leg, apart from the route-* and
// lane-* tags of configured routes.
func handoffRouteTag(key string) string { return "handoff-" + handoffSum(key) }

// handoffIntent is the leg as a route intent: its last node is the
// terminal, its sequence the one path. A single node is automatic, so
// the transit planner may realise it, or this node may hand off again at
// a higher last layer (route.PlanRoute); more are followed exactly.
func handoffIntent(key string, h Handoff) configstore.RouteIntent {
	hops := make([]configstore.RouteHop, 0, len(h.Exit))
	for _, node := range h.Exit {
		hops = append(hops, configstore.RouteHop{NodeID: string(node)})
	}
	return configstore.RouteIntent{
		ID: handoffRouteID(key), Name: "hand-off", Enabled: true,
		TerminalNodeID: string(h.Exit[len(h.Exit)-1]), Networks: slices.Clone(handoffNetworks),
		Strategy: route.StrategySelector, Paths: []configstore.RoutePath{{ID: "handoff", Hops: hops}},
	}
}

// compileHandoffs compiles every onward leg realms names, keyed by
// Handoff.Key, at most MaxHandoffs of them in key order. A leg that cannot
// be planned is compiled anyway with its state and error, like a route:
// the data plane refuses the hand-off and route explain-like status can
// say why.
func compileHandoffs(cfg configstore.Config, realms *RouteRealms) (map[string]DirectRouteBinding, []*core.OutboundHandlerConfig, error) {
	bindings := map[string]DirectRouteBinding{}
	if realms == nil || len(realms.Handoffs) == 0 {
		return bindings, nil, nil
	}
	legs := map[string]Handoff{}
	for _, h := range realms.Handoffs {
		if h.valid() {
			legs[h.Key()] = Handoff{Tree: h.Tree, Exit: slices.Clone(h.Exit)}
		}
	}
	keys := make([]string, 0, len(legs))
	for key := range legs {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if len(keys) > MaxHandoffs {
		keys = keys[:MaxHandoffs]
	}
	var outbounds []*core.OutboundHandlerConfig
	for _, key := range keys {
		h := legs[key]
		built, binding, err := compileIntent(cfg, handoffIntent(key, h), handoffRouteTag(key), h.Tree, realms)
		if err != nil {
			return nil, nil, err
		}
		bindings[key] = binding
		outbounds = append(outbounds, built...)
	}
	return bindings, outbounds, nil
}
