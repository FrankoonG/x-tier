package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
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
	// RouteStateWaitingForTransit: the transit planner has not decided yet
	// how an automatic path reaches its terminal (13 §4.1); the route is
	// compiled again as soon as it has.
	RouteStateWaitingForTransit = "waiting_for_transit"
	// RouteStateUnavailable: planning or building failed; Error says where.
	RouteStateUnavailable = "unavailable"
)

// Codes of route failures that are not planning errors (route.Code*).
const (
	// RouteCodeTopologyUnavailable: the realm directories do not describe
	// this node.
	RouteCodeTopologyUnavailable = "route.topology_unavailable"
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
	// Reason is the code a transit node refused the hop with, when one did
	// (route.CompileError.Reason).
	Reason string `json:"reason,omitempty"`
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
	// Exit is the hand-off sequence of a ready route whose paths end at a
	// last-layer member that hands them off (13 §8.2): every session of
	// the route names it in its business OPEN. All paths share it
	// (route.PlanRoute). Plan shows it; the security digest binds it.
	Exit []identity.NodeID `json:"-"`
}

type RouteLane struct {
	ID               string                `json:"id"`
	OutboundTag      string                `json:"outbound_tag"`
	DescriptorDigest string                `json:"descriptor_digest"`
	EntryNodeID      string                `json:"entry_node_id"`
	Path             configstore.RoutePath `json:"path"`
	// FateGroup names the lanes that share an intermediate node (13 §9.4).
	FateGroup string `json:"fate_group,omitempty"`
	// Observer hears the lane's carriers open, close and fail (13 §4.4);
	// nil without a transit planner.
	Observer route.LaneObserver `json:"-"`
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
// route gets one outbound chain per path that reaches the path's terminal:
// its only hop dialled directly, or every hop nested inside the one before
// it (13 §6.1), each with the credential derived for that hop. The transit
// planner (realms.Transit) then decides how automatic paths reach their
// terminal and whether a hand-written path's first relay maps a port
// (13 §4, §7.2); the binding shows the realised paths and their fate
// groups (13 §9.4).
//
// The route's security digest binds the paths as planned before the
// planner's choices: a new realisation publishes new outbounds for new
// sessions only, and sessions already open keep the lanes they pinned
// (13 §4.1). A change of tier, credential or pinned server still retires
// them. A handed-off path (13 §8) ends at the last-layer member that hands
// it off; its Exit rides in the business OPEN of the route's sessions
// (DirectRouteBinding.Exit). Errors are returned only for an invalid
// configuration; realm-side failures become the binding's state.
func compileRouteIntentWith(cfg configstore.Config, id string, realms *RouteRealms) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	intent, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	return compileIntent(cfg, intent, directRouteTag(intent.ID), "", realms)
}

// compileIntent binds intent with outbound tag tag (compileRouteIntentWith).
// A non-empty tree plans every path in that tree only (route.Options.Tree).
func compileIntent(cfg configstore.Config, intent configstore.RouteIntent, tag string, tree realm.TreeID, realms *RouteRealms) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	binding := DirectRouteBinding{
		ID:             intent.ID,
		Revision:       cfg.Revision,
		TerminalNodeID: intent.TerminalNodeID,
		Networks:       slices.Clone(intent.Networks),
		OutboundTag:    tag,
		Assurance:      DirectRouteAssurance,
		Strategy:       string(intent.Strategy),
	}
	refuse := func(state string, failure *RouteError, plan *route.Plan) ([]*core.OutboundHandlerConfig, DirectRouteBinding, error) {
		binding.State, binding.Error, binding.Plan, binding.Lanes = state, failure, explained(plan, realms, failure), nil
		outbound := &core.OutboundHandlerConfig{Tag: binding.OutboundTag, ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}
		if err := sealRouteBinding(&binding, intent, plan, nil, nil, nil); err != nil {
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
		MaxHops:     settings.ApplyDefaults(cfg.System).MaxPathHops,
		Accept:      directory.accept,
		Tree:        tree,
		Unreachable: realms.unreachable,
	})
	if err != nil {
		var compile *route.CompileError
		if !errors.As(err, &compile) {
			return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeTopologyUnavailable}, nil)
		}
		return refuse(RouteStateUnavailable, &RouteError{Code: compile.Code, PathID: compile.Path, NodeID: string(compile.Node)}, nil)
	}
	tags := make([]string, len(plan.Paths))
	planned := make([]pathChain, len(plan.Paths))
	for index := range plan.Paths {
		tags[index] = binding.OutboundTag
		if index > 0 {
			tags[index] = routeLaneTag(intent.ID, plan.Paths[index].ID)
		}
		planned[index] = directory.buildChain(tags[index], &plan.Paths[index])
	}
	realised := clonePlan(plan)
	observers := make([]route.LaneObserver, len(plan.Paths))
	if realms.Transit != nil {
		observers, err = route.Realise(topology, &realised, realms.Transit, directory.accept)
		if errors.Is(err, route.ErrRealisationPending) {
			return refuse(RouteStateWaitingForTransit, nil, &plan)
		}
		if err != nil {
			var compile *route.CompileError
			if !errors.As(err, &compile) {
				return refuse(RouteStateUnavailable, &RouteError{Code: RouteCodeTopologyUnavailable}, &plan)
			}
			return refuse(RouteStateUnavailable, &RouteError{Code: compile.Code, PathID: compile.Path, NodeID: string(compile.Node), Reason: compile.Reason}, &plan)
		}
	}
	security := clonePlan(plan)
	chains := make([]pathChain, len(plan.Paths))
	for index := range plan.Paths {
		chains[index] = planned[index]
		if reflect.DeepEqual(realised.Paths[index].Hops, plan.Paths[index].Hops) {
			continue
		}
		chain := directory.buildChain(tags[index], &realised.Paths[index])
		switch {
		case chain.failure == nil:
			chains[index] = chain
			if planned[index].failure != nil {
				// Only the realisation reaches the terminal (a hop that
				// cannot be nested, mapped instead): it is what sessions
				// authenticate against.
				planned[index] = chain
				security.Paths[index] = clonePath(realised.Paths[index])
			}
		default:
			// The planner's choice does not build; keep the path as planned.
			base := plan.Paths[index]
			realised.Paths[index] = clonePath(base)
			if base.Automatic && len(base.Hops) == 1 {
				realms.Transit.Stale(base.Tree, base.Hops[0].Node)
			}
			observers[index] = realms.Transit.Observe(base.Tree, base)
		}
	}
	route.AssignFateGroups(&realised)
	route.DescribeSegments(&realised, topology.Local)
	outbounds := make([]*core.OutboundHandlerConfig, 0, len(plan.Paths))
	credentials := make([]routeCredential, 0, len(plan.Paths))
	locators := make([]realmdir.InboundLocator, 0, len(plan.Paths))
	lanes := make([]RouteLane, 0, len(plan.Paths))
	for index, path := range realised.Paths {
		if chains[index].failure != nil {
			return refuse(RouteStateUnavailable, chains[index].failure, &realised)
		}
		outbounds = append(outbounds, chains[index].outbounds...)
		credentials = append(credentials, planned[index].credentials...)
		locators = append(locators, planned[index].locators...)
		configured := configstore.RoutePath{ID: path.ID, Hops: slices.Clone(intent.Paths[index].Hops)}
		lanes = append(lanes, RouteLane{ID: path.ID, OutboundTag: tags[index], EntryNodeID: string(path.Hops[0].Node), Path: configured,
			FateGroup: path.FateGroup, Observer: observers[index]})
	}
	binding.State, binding.Plan, binding.Lanes = RouteStateReady, &realised, lanes
	if len(realised.Paths) > 0 {
		for _, node := range realised.Paths[0].Exit {
			binding.Exit = append(binding.Exit, identity.NodeID(node))
		}
	}
	var removed []realm.TreeID
	for _, path := range realised.Paths {
		if slices.Contains(realms.Removed, path.Tree) && !slices.Contains(removed, path.Tree) {
			removed = append(removed, path.Tree)
		}
	}
	slices.Sort(removed)
	if err := sealRouteBinding(&binding, intent, &security, credentials, locators, removed); err != nil {
		return nil, DirectRouteBinding{}, err
	}
	return outbounds, binding, nil
}

// CheckRouteIntent plans route intent id of cfg against realms as a compile
// does and returns the refusal only another node sequence fixes: a hand-off
// that does not follow a member of the realm handing it off
// (route.handoff_invalid, 13 §8.1). It is checked when a route is saved, so
// the CLI and the panel's editor get it at once (16 §6.2). Everything else a
// plan can find depends on what the directory says at the moment and is
// the compiled route's state. Nil without realm state or for an intent the
// configuration itself refuses.
func CheckRouteIntent(cfg configstore.Config, id string, realms *RouteRealms) error {
	var compile *route.CompileError
	if err := PlanRouteIntent(cfg, id, realms); errors.As(err, &compile) && compile.Code == route.CodeHandoffInvalid {
		return compile
	}
	return nil
}

// PlanRouteIntent plans route intent id of cfg against realms as a compile
// does (13 §7.3) and returns its refusal, a *route.CompileError naming the
// path and hop, or nil. Route explain reports it for every route, including
// one no user or rule chooses, which is never compiled (15 path/refuse-hop).
// Nil without realm state or for an intent the configuration itself refuses.
func PlanRouteIntent(cfg configstore.Config, id string, realms *RouteRealms) error {
	if realms == nil || len(realms.Trees) == 0 {
		return nil
	}
	intent, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil
	}
	directory, topology, err := newRouteDirectory(realms)
	if err != nil {
		return nil
	}
	_, err = route.PlanRoute(topology, planIntent(intent), route.Options{
		MaxHops:     settings.ApplyDefaults(cfg.System).MaxPathHops,
		Unreachable: realms.unreachable,
		Accept:      directory.accept,
	})
	var compile *route.CompileError
	if errors.As(err, &compile) {
		return compile
	}
	return nil
}

// pathChain is the outbound chain of one path, or why it cannot be built.
type pathChain struct {
	outbounds   []*core.OutboundHandlerConfig
	credentials []routeCredential
	locators    []realmdir.InboundLocator
	failure     *RouteError
}

func (d *routeDirectory) buildChain(tag string, path *route.PathPlan) pathChain {
	outbounds, credentials, locators, failure := d.chainOutbounds(tag, path)
	return pathChain{outbounds: outbounds, credentials: credentials, locators: locators, failure: failure}
}

func clonePath(path route.PathPlan) route.PathPlan {
	path.Hops = slices.Clone(path.Hops)
	path.Exit = slices.Clone(path.Exit)
	path.Segments = slices.Clone(path.Segments)
	path.Warnings = slices.Clone(path.Warnings)
	return path
}

// explained is a refused route's plan as route explain shows it: a copy
// with every path's segments (13 §12.3), so a hand-off or a failed hop
// still reads as D → C1 ⇒ P1, and the failure on the path it concerns
// (13 §7.2: which hop, and why). The plan the binding is sealed with stays
// as it was.
func explained(plan *route.Plan, realms *RouteRealms, failure *RouteError) *route.Plan {
	if plan == nil || realms == nil {
		return plan
	}
	out := clonePlan(*plan)
	route.DescribeSegments(&out, route.NodeID(realms.Self))
	if failure != nil && failure.PathID != "" {
		for index := range out.Paths {
			if out.Paths[index].ID == failure.PathID {
				out.Paths[index].Error = &route.PathError{Code: failure.Code, Node: route.NodeID(failure.NodeID), Reason: failure.Reason}
			}
		}
	}
	return &out
}

func clonePlan(plan route.Plan) route.Plan {
	plan.Paths = slices.Clone(plan.Paths)
	for index := range plan.Paths {
		plan.Paths[index] = clonePath(plan.Paths[index])
	}
	return plan
}

// sealRouteBinding computes the binding's digests. The security digest
// binds the configured intent, the state and derivation, the pinned server
// descriptions and the (non-secret) credential epochs and key fingerprints:
// any change to what a session authenticates against retires the route's
// sessions. It binds the effective lanes only (securityPlan,
// securityLocators), so a recompile that changes nothing a lane dials keeps
// them. The descriptor digest is its public counterpart.
//
// removed names the trees of the route's paths this node was removed from:
// the binding's authority changes with a removal, so the sessions it
// carried end (RouteRealms.Removed).
func sealRouteBinding(binding *DirectRouteBinding, intent configstore.RouteIntent, plan *route.Plan, credentials []routeCredential, locators []realmdir.InboundLocator, removed []realm.TreeID) error {
	security, err := json.Marshal(struct {
		Intent      configstore.RouteIntent
		State       string
		Error       *RouteError
		Plan        *route.Plan
		Credentials []routeCredential
		Locators    []realmdir.InboundLocator
		Removed     []realm.TreeID `json:",omitempty"`
	}{intent, binding.State, binding.Error, securityPlan(plan), credentials, securityLocators(locators), removed})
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
		// Segments only restate the hops for route explain.
		path.Segments = nil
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
