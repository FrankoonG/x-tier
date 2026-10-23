package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/settings"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
)

// DirectRouteAssurance names the authentication a route carrier relies on:
// Xray's own authentication of the carrier, and nothing after it.
const DirectRouteAssurance = "xray_bearer"

// Route states. Only a ready route carries traffic; every other state
// compiles an outbound that refuses each session, so traffic selected for a
// remote exit never leaves through this node's own egress instead.
const (
	// RouteStateReady: every path was derived and its outbound built.
	RouteStateReady = "ready"
	// RouteStateWaitingForRealm: this node is in no realm yet.
	RouteStateWaitingForRealm = "waiting_for_realm"
	// RouteStateUnavailable: planning or building failed; Error says where.
	RouteStateUnavailable = "unavailable"
)

// Codes of route failures that are not planning errors (route.Code*).
const (
	// RouteCodeTopologyUnavailable: the realm directories do not describe
	// this node.
	RouteCodeTopologyUnavailable = "route.topology_unavailable"
	// RouteCodeTransitUnavailable: a path needs port mapping or protocol
	// nesting at an intermediate hop, which arrives with transit (M4).
	RouteCodeTransitUnavailable = "route.transit_unavailable"
	// RouteCodeHandoffUnavailable: a path is handed off by a last-layer
	// member, which arrives with via-forward routing (M5).
	RouteCodeHandoffUnavailable = "route.handoff_unavailable"
	// RouteCodeOutboundInvalid: a derived hop could not be turned into an
	// outbound.
	RouteCodeOutboundInvalid = "route.outbound_invalid"
)

// RouteError says why a route is not ready: the public code, and the path
// and hop it concerns when there is one.
type RouteError struct {
	Code   string `json:"code"`
	PathID string `json:"path_id,omitempty"`
	NodeID string `json:"node_id,omitempty"`
}

// DirectRouteBinding describes the configured route and configuration
// revision. Runtime publication must still succeed before it is applied.
// TerminalNodeID is the configured expectation, not an authenticated
// identity. Networks select user TCP/UDP sessions.
type DirectRouteBinding struct {
	ID               string   `json:"id"`
	Revision         int64    `json:"revision"`
	DescriptorDigest string   `json:"descriptor_digest"`
	TerminalNodeID   string   `json:"terminal_node_id"`
	Networks         []string `json:"networks"`
	OutboundTag      string   `json:"outbound_tag"`
	Assurance        string   `json:"assurance"`
	State            string   `json:"state"`
	// Error is set unless State is ready.
	Error *RouteError `json:"error,omitempty"`
	// Plan is the derivation (13 §7.2): per path, every hop's node, tier,
	// inbound, address and shape. It is what routes/explain shows; it holds
	// no credential. A route that failed before planning has none.
	Plan *route.Plan `json:"plan,omitempty"`
	// SecurityDigest is an internal lifetime comparison, never a public proof.
	SecurityDigest string      `json:"-"`
	Strategy       string      `json:"strategy,omitempty"`
	Lanes          []RouteLane `json:"lanes,omitempty"`
}

type RouteLane struct {
	ID               string                `json:"id"`
	OutboundTag      string                `json:"outbound_tag"`
	DescriptorDigest string                `json:"descriptor_digest"`
	EntryNodeID      string                `json:"entry_node_id"`
	Path             configstore.RoutePath `json:"path"`
}

func directRouteTag(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "route-" + hex.EncodeToString(sum[:])
}

// routeLaneTag names the outbound of a route's second and later paths; the
// first path uses the route's own tag, which the user inbound points at.
func routeLaneTag(id, path string) string {
	sum := sha256.Sum256([]byte(id + "\x00" + path))
	return "lane-" + hex.EncodeToString(sum[:])
}

// compileRouteIntent binds one enabled route intent without realm state:
// the route waits for a realm. Callers that hold realm state use
// compileRouteIntentWith.
func compileRouteIntent(cfg configstore.Config, id string, _ CertificateSource) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	return compileRouteIntentWith(cfg, id, nil)
}

// planIntent is the configured route in planning form.
func planIntent(intent configstore.RouteIntent) route.Intent {
	out := route.Intent{Terminal: route.NodeID(intent.TerminalNodeID), Strategy: intent.Strategy, Paths: make([]route.PathIntent, 0, len(intent.Paths))}
	for _, path := range intent.Paths {
		hops := make([]route.NodeID, 0, len(path.Hops))
		for _, hop := range path.Hops {
			hops = append(hops, route.NodeID(hop.NodeID))
		}
		out.Paths = append(out.Paths, route.PathIntent{ID: path.ID, Hops: hops})
	}
	return out
}

// compileRouteIntentWith binds one enabled route intent against realm
// state (13 §7). Each path is planned over the realm directories; a ready
// route gets one outbound per path, dialling the path's first hop with the
// credential derived for it. Until transit (M4) and hand-off (M5) exist, a
// path through intermediate hops or handed off leaves the whole route
// unavailable rather than quietly dropping that path. Errors are returned
// only for an invalid configuration; realm-side failures become the
// binding's state.
func compileRouteIntentWith(cfg configstore.Config, id string, realms *RouteRealms) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	intent, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	binding := DirectRouteBinding{
		ID:             intent.ID,
		Revision:       cfg.Revision,
		TerminalNodeID: intent.TerminalNodeID,
		Networks:       slices.Clone(intent.Networks),
		OutboundTag:    directRouteTag(intent.ID),
		Assurance:      DirectRouteAssurance,
		Strategy:       string(intent.Strategy),
	}
	refuse := func(state string, failure *RouteError, plan *route.Plan) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
		binding.State, binding.Error, binding.Plan, binding.Lanes = state, failure, plan, nil
		outbound := &core.OutboundHandlerConfig{Tag: binding.OutboundTag, ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}
		if err := sealRouteBinding(&binding, intent, nil, nil); err != nil {
			return nil, DirectRouteBinding{}, err
		}
		return []*core.OutboundHandlerConfig{outbound}, binding, nil
	}
	if realms == nil || len(realms.Trees) == 0 {
		return refuse(RouteStateWaitingForRealm, nil, nil)
	}
	directory, topology, err := newRouteDirectory(realms)
	if err != nil {
		return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeTopologyUnavailable}, nil)
	}
	plan, err := route.PlanRoute(topology, planIntent(intent), route.Options{
		MaxHops: settings.ApplyDefaults(cfg.System).MaxPathHops,
		Accept:  directory.accept,
	})
	if err != nil {
		var compile *route.CompileError
		if !errors.As(err, &compile) {
			return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeTopologyUnavailable}, nil)
		}
		return refuse(RouteStateUnavailable, &RouteError{Code: compile.Code, PathID: compile.Path, NodeID: string(compile.Node)}, nil)
	}
	for _, path := range plan.Paths {
		switch {
		case path.Handoff():
			return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeHandoffUnavailable, PathID: path.ID, NodeID: string(path.RendrTerminal)}, &plan)
		case path.Transit():
			return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeTransitUnavailable, PathID: path.ID, NodeID: string(path.Hops[0].Node)}, &plan)
		}
	}
	outbounds := make([]*core.OutboundHandlerConfig, 0, len(plan.Paths))
	credentials := make([]routeCredential, 0, len(plan.Paths))
	locators := make([]realmdir.InboundLocator, 0, len(plan.Paths))
	lanes := make([]RouteLane, 0, len(plan.Paths))
	for index, path := range plan.Paths {
		tag := binding.OutboundTag
		if index > 0 {
			tag = routeLaneTag(intent.ID, path.ID)
		}
		hop := path.Hops[0]
		outbound, credential, locator, err := directory.hopOutbound(tag, path.Tree, hop)
		if err != nil {
			return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeOutboundInvalid, PathID: path.ID, NodeID: string(hop.Node)}, &plan)
		}
		outbounds = append(outbounds, outbound)
		credentials = append(credentials, credential)
		locators = append(locators, locator)
		configured := configstore.RoutePath{ID: path.ID, Hops: slices.Clone(intent.Paths[index].Hops)}
		lanes = append(lanes, RouteLane{ID: path.ID, OutboundTag: tag, EntryNodeID: string(hop.Node), Path: configured})
	}
	binding.State, binding.Plan, binding.Lanes = RouteStateReady, &plan, lanes
	if err := sealRouteBinding(&binding, intent, credentials, locators); err != nil {
		return nil, DirectRouteBinding{}, err
	}
	return outbounds, binding, nil
}

// sealRouteBinding computes the binding's digests. The security digest
// binds the configured intent, the state and derivation, the pinned server
// descriptions and the (non-secret) credential epochs and key fingerprints:
// any change to what a session authenticates against retires the route's
// sessions. It binds the effective lanes only (securityPlan,
// securityLocators), so a recompile that changes nothing a lane dials keeps
// them. The descriptor digest is its public counterpart.
func sealRouteBinding(binding *DirectRouteBinding, intent configstore.RouteIntent, credentials []routeCredential, locators []realmdir.InboundLocator) error {
	security, err := json.Marshal(struct {
		Intent      configstore.RouteIntent
		State       string
		Error       *RouteError
		Plan        *route.Plan
		Credentials []routeCredential
		Locators    []realmdir.InboundLocator
	}{intent, binding.State, binding.Error, securityPlan(binding.Plan), credentials, securityLocators(locators)})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append([]byte("xtier/route-security/v5\x00"), security...))
	binding.SecurityDigest = hex.EncodeToString(sum[:])
	for index := range binding.Lanes {
		lane := &binding.Lanes[index]
		lane.DescriptorDigest = ""
		encoded, err := json.Marshal(struct {
			Lane     RouteLane
			Security string
		}{*lane, binding.SecurityDigest})
		if err != nil {
			return err
		}
		sum := sha256.Sum256(append([]byte("xtier/route-lane/v1\x00"), encoded...))
		lane.DescriptorDigest = hex.EncodeToString(sum[:])
	}
	// The descriptor binds the configured paths through the security digest,
	// which the public encoding omits.
	binding.DescriptorDigest = ""
	descriptor, err := json.Marshal(struct {
		Binding  DirectRouteBinding
		Security string
	}{*binding, binding.SecurityDigest})
	if err != nil {
		return err
	}
	sum = sha256.Sum256(append([]byte("xtier/route-descriptor/v4\x00"), descriptor...))
	binding.DescriptorDigest = hex.EncodeToString(sum[:])
	return nil
}

// securityPlan is the part of a plan a route's sessions depend on: every
// path's hops with the node, realm, tier, inbound, protocol, shape and the
// address each dials. Presence (shown, never used to choose: 12 §6.1) and
// the reasons behind a tier are left out, so a member's heartbeat or a
// recompile for an unrelated directory change does not cut the sessions of
// a route whose lanes did not change (fault/kick-mid-session).
func securityPlan(plan *route.Plan) *route.Plan {
	if plan == nil {
		return nil
	}
	out := *plan
	out.Paths = make([]route.PathPlan, len(plan.Paths))
	for index, path := range plan.Paths {
		path.Hops = slices.Clone(path.Hops)
		for hop := range path.Hops {
			path.Hops[hop].Online = false
			path.Hops[hop].Decision.Reasons = nil
		}
		path.Exit = slices.Clone(path.Exit)
		out.Paths[index] = path
	}
	return &out
}

// securityLocators are the inbounds the lanes dial without their address
// lists: the address a lane dials is in its plan, and the others a member
// publishes (or stops publishing) do not change what it authenticates
// against. Protocol, transport, flow and the pinned server stay.
func securityLocators(locators []realmdir.InboundLocator) []realmdir.InboundLocator {
	out := make([]realmdir.InboundLocator, len(locators))
	for index, locator := range locators {
		locator.Locators = nil
		out[index] = locator
	}
	return out
}
