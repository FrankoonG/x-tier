package xrayconfig

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/trojan"
)

// stubRealiser is a transit planner with fixed answers.
type stubRealiser struct {
	realisations map[route.NodeID]route.Realisation
	mappings     map[route.NodeID]string
	stale        []route.NodeID
	observed     []route.PathPlan
}

type stubObserver struct{ path string }

func (stubObserver) LaneOpened()      {}
func (stubObserver) LaneClosed()      {}
func (stubObserver) LaneFailed(error) {}

func (s *stubRealiser) Realise(_ realm.TreeID, target route.NodeID) (route.Realisation, bool) {
	r, ok := s.realisations[target]
	return r, ok
}

func (s *stubRealiser) Mapping(_ realm.TreeID, relay route.NodeID, next route.MappingTarget) (string, route.MappingTarget, bool) {
	listen, ok := s.mappings[relay]
	return listen, next, ok
}

func (s *stubRealiser) Stale(_ realm.TreeID, target route.NodeID) { s.stale = append(s.stale, target) }

func (s *stubRealiser) Observe(_ realm.TreeID, path route.PathPlan) route.LaneObserver {
	s.observed = append(s.observed, path)
	return &stubObserver{path: path.ID}
}

func (f *routeFixture) compileWith(t *testing.T, transit route.Realiser) ([]*core.OutboundHandlerConfig, DirectRouteBinding) {
	t.Helper()
	realms := f.realms()
	realms.Transit = transit
	outbounds, binding, err := compileRouteIntentWith(f.cfg, "via-b", realms)
	if err != nil {
		t.Fatal(err)
	}
	return outbounds, binding
}

func trojanPassword(t *testing.T, outbound *core.OutboundHandlerConfig) (string, uint32, string) {
	t.Helper()
	message, err := outbound.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config := message.(*trojan.ClientConfig)
	account, err := config.Server.User.Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return config.Server.Address.AsAddress().String(), config.Server.Port, account.(*trojan.Account).Password
}

// An automatic path through a port mapping dials the relay's port with the
// terminal's own protocol and credential; nothing of the relay's is used,
// and the sessions keep the security digest of the path as planned
// (13 §4.1, §5.1).
func TestAutomaticPathThroughAPortMapping(t *testing.T) {
	f := newRouteFixture(t)
	_, direct := f.compile(t)
	transit := &stubRealiser{realisations: map[route.NodeID]route.Realisation{route.NodeID(f.b): {
		Shape: route.ShapeMapped, Relay: route.NodeID(f.c), Listen: "198.51.100.3:41234", Inbound: "node-main", Address: "10.0.0.7:443"}}}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateReady || len(outbounds) != 1 || len(binding.Lanes) != 1 {
		t.Fatalf("binding=%+v outbounds=%d", binding, len(outbounds))
	}
	address, port, id := vlessUser(t, outbounds[0])
	if outbounds[0].Tag != binding.OutboundTag || address != "198.51.100.3" || port != 41234 ||
		id != expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.b, InboundID: "node-main", Protocol: realmkey.ProtocolVLESS}) {
		t.Fatalf("mapped outbound dials %s:%d with another account", address, port)
	}
	if xraycarrierprofile.DialerProxy(outbounds[0]) != "" {
		t.Fatal("a mapped hop is not nested")
	}
	hops := binding.Plan.Paths[0].Hops
	if len(hops) != 2 || hops[0].Node != route.NodeID(f.c) || hops[0].Shape != route.ShapeRelay || hops[0].Address != "198.51.100.3:41234" ||
		hops[1].Node != route.NodeID(f.b) || hops[1].Shape != route.ShapeMapped || hops[1].Address != "10.0.0.7:443" {
		t.Fatalf("hops=%+v", hops)
	}
	lane := binding.Lanes[0]
	if lane.EntryNodeID != f.c.String() || lane.FateGroup != route.FateGroupName(route.NodeID(f.c)) || lane.Observer == nil ||
		binding.Plan.Paths[0].FateGroup != lane.FateGroup || binding.Plan.RendrTerminal != route.NodeID(f.b) {
		t.Fatalf("lane=%+v", lane)
	}
	if binding.SecurityDigest != direct.SecurityDigest {
		t.Fatal("a new realisation retired the route's sessions")
	}
	// Explain says the relay maps its port to the terminal (13 §12.3).
	segments := binding.Plan.Paths[0].Segments
	if len(segments) != 2 || segments[0].From != route.NodeID(f.a) || segments[0].To != route.NodeID(f.c) || segments[0].Method != route.MethodDirect ||
		segments[0].Address != "198.51.100.3:41234" || segments[1].Method != route.MethodMapping || segments[1].Listen != "198.51.100.3:41234" ||
		segments[1].InboundID != "node-main" || segments[1].Address != "10.0.0.7:443" {
		t.Fatalf("segments=%+v", segments)
	}
	encoded, err := json.Marshal(binding)
	if err != nil || !bytes.Contains(encoded, []byte(`"shape":"relay"`)) || !bytes.Contains(encoded, []byte(`"fate_group":"r:`)) ||
		!bytes.Contains(encoded, []byte(`"method":"mapping"`)) || bytes.Contains(encoded, []byte("Observer")) {
		t.Fatalf("explain: %s", encoded)
	}
}

func TestAutomaticPathNestedThroughARelay(t *testing.T) {
	f := newRouteFixture(t)
	_, direct := f.compile(t)
	transit := &stubRealiser{realisations: map[route.NodeID]route.Realisation{route.NodeID(f.b): {
		Shape: route.ShapeNested, Relay: route.NodeID(f.c), RelayInbound: "edge", RelayAddress: "198.51.100.3:8443",
		Inbound: "node-main", Address: "203.0.113.7:443"}}}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateReady || len(outbounds) != 2 {
		t.Fatalf("binding=%+v", binding)
	}
	outer, inner := outbounds[0], outbounds[1]
	if inner.Tag != binding.OutboundTag || xraycarrierprofile.DialerProxy(inner) != outer.Tag {
		t.Fatalf("inner %q nests in %q", inner.Tag, xraycarrierprofile.DialerProxy(inner))
	}
	address, port, password := trojanPassword(t, outer)
	if address != "198.51.100.3" || port != 8443 ||
		password != expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.c, InboundID: "edge", Protocol: realmkey.ProtocolTrojan}) {
		t.Fatal("the relay is not dialled with this node's account for it")
	}
	if address, port, _ := vlessUser(t, inner); address != "203.0.113.7" || port != 443 {
		t.Fatalf("inner dials %s:%d", address, port)
	}
	hops := binding.Plan.Paths[0].Hops
	if hops[0].Shape != route.ShapeDirect || hops[1].Shape != route.ShapeNested || binding.SecurityDigest != direct.SecurityDigest {
		t.Fatalf("hops=%+v", hops)
	}
	if segments := binding.Plan.Paths[0].Segments; len(segments) != 2 || segments[0].Method != route.MethodDirect || segments[0].InboundID != "edge" ||
		segments[1].From != route.NodeID(f.c) || segments[1].Method != route.MethodNesting || segments[1].Address != "203.0.113.7:443" {
		t.Fatalf("segments=%+v", segments)
	}
}

// A hand-written path keeps its sequence; its first relay may map a port to
// the next hop, and the hops after it stay nested (13 §6.1, §7.2).
func TestHandWrittenPathMixesMappingAndNesting(t *testing.T) {
	f := newRouteFixture(t)
	d := routeNode(t, 34)
	f.members = append(f.members, routeMember(d, f.realm, f.epoch, true, trojanLocator(d, "edge-d", "198.51.100.5:8443")))
	f.setPaths([]identity.NodeID{f.c, d, f.b})
	_, nested := f.compile(t)
	transit := &stubRealiser{mappings: map[route.NodeID]string{route.NodeID(f.c): "198.51.100.3:40000"}}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateReady || len(outbounds) != 2 {
		t.Fatalf("binding=%+v outbounds=%d", binding, len(outbounds))
	}
	mapped, inner := outbounds[0], outbounds[1]
	address, port, password := trojanPassword(t, mapped)
	if address != "198.51.100.3" || port != 40000 ||
		password != expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: d, InboundID: "edge-d", Protocol: realmkey.ProtocolTrojan}) {
		t.Fatal("the mapped hop does not speak D's protocol at C's port")
	}
	if xraycarrierprofile.DialerProxy(mapped) != "" || xraycarrierprofile.DialerProxy(inner) != mapped.Tag || inner.Tag != binding.OutboundTag {
		t.Fatal("the terminal is not nested in the mapped hop")
	}
	hops := binding.Plan.Paths[0].Hops
	if len(hops) != 3 || hops[0].Shape != route.ShapeRelay || hops[1].Shape != route.ShapeMapped || hops[2].Shape != route.ShapeNested ||
		binding.SecurityDigest != nested.SecurityDigest {
		t.Fatalf("hops=%+v", hops)
	}
	methods := []route.Method{}
	for _, segment := range binding.Plan.Paths[0].Segments {
		methods = append(methods, segment.Method)
	}
	if !slices.Equal(methods, []route.Method{route.MethodDirect, route.MethodMapping, route.MethodNesting}) {
		t.Fatalf("segments=%+v", binding.Plan.Paths[0].Segments)
	}
}

func TestAutomaticPathWithNoRealisationIsRefusedAtOnce(t *testing.T) {
	f := newRouteFixture(t)
	transit := &stubRealiser{realisations: map[route.NodeID]route.Realisation{route.NodeID(f.b): {Shape: route.ShapeNone, Reason: "transit.target_unverified"}}}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateUnavailable || binding.Error == nil || binding.Error.Code != route.CodeNoPath ||
		binding.Error.NodeID != f.b.String() || binding.Error.Reason != "transit.target_unverified" || len(outbounds) != 1 || len(binding.Lanes) != 0 {
		t.Fatalf("binding=%+v", binding)
	}
	// A refused route still explains the path as planned, with the failure
	// and the relays' reason on the path it concerns (13 §7.2).
	if binding.Plan == nil || len(binding.Plan.Paths[0].Segments) != 1 || binding.Plan.Paths[0].Segments[0].Method != route.MethodDirect {
		t.Fatalf("plan=%+v", binding.Plan)
	}
	if e := binding.Plan.Paths[0].Error; e == nil || e.Code != route.CodeNoPath || e.Node != route.NodeID(f.b) || e.Reason != "transit.target_unverified" {
		t.Fatalf("path error=%+v", e)
	}
	message, err := outbounds[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := message.(*blackhole.Config); !ok {
		t.Fatalf("a route nothing reaches compiles %T", message)
	}
}

// A route whose automatic path the planner has not decided carries
// nothing yet: a session would pin a lane the planner never chose for its
// whole life (13 §4.1, §9.7). It waits, explained as planned, and its
// target is in use for the planner.
func TestUndecidedRealisationHoldsTheRoute(t *testing.T) {
	f := newRouteFixture(t)
	transit := &stubRealiser{}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateWaitingForTransit || binding.Error != nil || len(outbounds) != 1 || len(binding.Lanes) != 0 {
		t.Fatalf("binding=%+v", binding)
	}
	if binding.Plan == nil || len(binding.Plan.Paths) != 1 || binding.Plan.Paths[0].Hops[0].Node != route.NodeID(f.b) {
		t.Fatalf("plan=%+v", binding.Plan)
	}
	message, err := outbounds[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := message.(*blackhole.Config); !ok {
		t.Fatalf("a route waiting for the planner compiles %T", message)
	}
}

// A choice the directory no longer supports is not used: the planner hears
// it is stale and the route waits for its next choice.
func TestStaleRealisationWaitsForTheNextChoice(t *testing.T) {
	f := newRouteFixture(t)
	stranger := routeNode(t, 40)
	transit := &stubRealiser{realisations: map[route.NodeID]route.Realisation{route.NodeID(f.b): {
		Shape: route.ShapeMapped, Relay: route.NodeID(stranger), Listen: "198.51.100.4:41234", Inbound: "node-main", Address: "10.0.0.7:443"}}}
	outbounds, binding := f.compileWith(t, transit)
	if binding.State != RouteStateWaitingForTransit || len(outbounds) != 1 || len(transit.stale) != 1 || transit.stale[0] != route.NodeID(f.b) ||
		len(binding.Lanes) != 0 {
		t.Fatalf("binding=%+v stale=%v", binding, transit.stale)
	}
}

func TestRoutePlanningBuildsWhatTheCompileBuilds(t *testing.T) {
	f := newRouteFixture(t)
	planning, err := NewRoutePlanning(f.realms())
	if err != nil {
		t.Fatal(err)
	}
	node, ok := planning.Topology().Node(route.NodeID(f.b))
	if !ok || len(node.Memberships) != 1 {
		t.Fatalf("topology lacks the exit: %+v", node)
	}
	tree := node.Memberships[0].Tree
	if !planning.Nestable(tree, route.NodeID(f.b), "node-main") || planning.Nestable(tree, route.NodeID(f.b), "missing") {
		t.Fatal("nestable")
	}
	candidates := route.Candidates(tree, route.NodeID(f.b), node.Memberships[0], planning.Accept)
	if len(candidates) != 2 || candidates[0].Address != "203.0.113.7:443" {
		t.Fatalf("candidates=%+v", candidates)
	}
	hops := []route.HopPlan{
		{Node: route.NodeID(f.c), Realm: f.realm, Decision: node.Memberships[0].Decision, Shape: route.ShapeRelay, Address: "198.51.100.3:40000"},
		{Node: route.NodeID(f.b), Realm: f.realm, Decision: node.Memberships[0].Decision, InboundID: "node-main", Address: "10.0.0.7:443", Shape: route.ShapeMapped},
	}
	outbounds, err := planning.Outbounds("trial", tree, hops)
	if err != nil || len(outbounds) != 1 || outbounds[0].Tag != "trial" {
		t.Fatalf("outbounds=%v err=%v", outbounds, err)
	}
	if address, port, _ := vlessUser(t, outbounds[0]); address != "198.51.100.3" || port != 40000 {
		t.Fatalf("trial dials %s:%d", address, port)
	}
	// A relay that is not the first hop is refused.
	if _, err := planning.Outbounds("trial", tree, []route.HopPlan{hops[1], hops[0]}); err == nil {
		t.Fatal("a misplaced relay hop was built")
	}
}

// A QUIC outbound under a carrier idles longer than rendr retains a
// session (13 §9.5); one without that setting is refused.
func TestQUICOutboundIdlesBeyondTheRendrRetain(t *testing.T) {
	f := newRouteFixture(t)
	locator := trojanLocator(f.b, "quic", "203.0.113.7:443")
	locator.Protocol, locator.Transport = "hysteria2", realmdir.LocatorTransport{Type: "quic"}
	outbound, err := buildRouteOutbound("quic", locator, "203.0.113.7:443", "", placeholderPassword)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := sender.(*proxyman.SenderConfig).StreamSettings
	if stream.QuicParams == nil || stream.QuicParams.MaxIdleTimeout != int64(QUICIdleTimeout.Seconds()) || QUICIdleTimeout < MinCarrierIdle {
		t.Fatalf("quic params %+v", stream.QuicParams)
	}
	if !quicIdleOK(outbound) || !carrierIdleOK() {
		t.Fatal("the built outbound fails its own check")
	}
	stream.QuicParams.MaxIdleTimeout = 30
	outbound.SenderSettings = serial.ToTypedMessage(sender)
	if quicIdleOK(outbound) {
		t.Fatal("a 30 s QUIC idle timeout passed")
	}
	stream.QuicParams = nil
	outbound.SenderSettings = serial.ToTypedMessage(sender)
	if quicIdleOK(outbound) {
		t.Fatal("Xray's default QUIC idle timeout passed")
	}
}
