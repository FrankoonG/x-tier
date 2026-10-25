package xrayconfig

import (
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"

	// Client handlers a route outbound may use; the native builders only
	// register the inbound halves of VLESS and VMess.
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// RouteRealms is the realm state routes compile against (13 §3): this
// node's NodeID, the directory view of every tree it belongs to and its
// keyring. Routes read the keyring only to derive the credential of each
// hop; nothing derived is kept in the binding.
type RouteRealms struct {
	Self  identity.NodeID
	Trees []realmdir.View
	// Removed lists the trees in which this node was removed from its
	// realm (kicked). Their routes still compile with what it holds, so a
	// new connection reaches the exit and is refused there, but a route
	// through one of them is a new authority: the sessions it carried end
	// with the removal (11 §10.7, 15 fault/kick-mid-session).
	Removed []realm.TreeID
	Keys    *realmkey.KeyRing
	// Transit is the transit planner (13 §4): how automatic paths reach
	// their terminal and whether a hand-written path's first relay maps a
	// port. Nil compiles every automatic path direct and every later hop of
	// a hand-written one nested.
	Transit route.Realiser
	// Handoffs are the onward legs this node compiles as the hand-off node
	// of via-forward sessions (13 §8.2), each in its own tree. Only the
	// data plane names them, and only after route.CheckHandoff passed.
	Handoffs []Handoff
	// Unreachable names the members this node's last reachability sample
	// did not reach (the daemon's link samples). An automatic hand-off
	// passes over them while another member of the last-layer realm is left
	// (13 §8.1); nothing else reads it.
	Unreachable map[identity.NodeID]bool
}

// Idle timeouts of a carrier's tunnel (13 §9.5). Rendr keeps a passive
// session for NoPathGrace + PingIdle + DeadMax + 5 s (59 s with X-Tier's
// 40 s NoPathGrace, rendradapter.runtimeConfig) while it waits for a
// carrier; a tunnel that times out first ends the session it should have
// carried through the outage.
const (
	// MinCarrierIdle is the least idle timeout any tunnel under a carrier
	// may have: Xray's connIdle and a QUIC connection's idle timeout.
	MinCarrierIdle = 60 * time.Second
	// QUICIdleTimeout is the QUIC idle timeout of a route's Hysteria 2
	// outbound; Xray's own default is 30 s.
	QUICIdleTimeout = 120 * time.Second
)

// carrierIdleOK reports whether the Xray policy routes run under keeps an
// idle connection at least MinCarrierIdle. X-Tier sets no policy, so this
// is Xray's default connIdle (300 s); should that default ever drop below
// the rendr retain time, every route outbound fails closed.
var carrierIdleOK = sync.OnceValue(func() bool {
	return policy.SessionDefault().Timeouts.ConnectionIdle >= MinCarrierIdle
})

// errRouteOutbound reports a hop whose outbound could not be built. It
// never carries the builder's message, which may quote the account.
var errRouteOutbound = errors.New("xrayconfig: route outbound is invalid")

// placeholderAccounts have the shape of real accounts and are used only to
// check that a published inbound yields a buildable outbound before any
// credential is derived.
const (
	placeholderUUID     = "00000000-0000-8000-8000-000000000000"
	placeholderPassword = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// routeCredential is the non-secret description of the credential a hop
// uses. It enters the route's security digest so a new epoch or key
// retires the route's sessions with it.
type routeCredential struct {
	Class        realm.PrincipalClass `json:"class"`
	Realm        realm.RealmID        `json:"realm"`
	Epoch        realm.Epoch          `json:"epoch"`
	Grantee      realm.RealmID        `json:"grantee,omitempty"`
	GranteeEpoch realm.Epoch          `json:"grantee_epoch,omitempty"`
	Fingerprint  string               `json:"fingerprint,omitempty"`
}

// routeDirectory indexes the realm state one compilation reads.
type routeDirectory struct {
	keys     *realmkey.KeyRing
	self     map[realm.TreeID]realm.RealmID
	epochs   map[realm.TreeID]map[realm.RealmID]realm.Epoch
	locators map[routeLocatorKey]realmdir.InboundLocator
	buildOK  map[routeAddressKey]bool
}

type routeLocatorKey struct {
	tree    realm.TreeID
	node    route.NodeID
	inbound string
}

type routeAddressKey struct {
	routeLocatorKey
	address string
}

// newRouteDirectory builds the topology and indexes from realms. Tiers come
// from localview, which asks realm.Evaluate.
func newRouteDirectory(realms *RouteRealms) (*routeDirectory, route.Topology, error) {
	view, err := localview.Build(realms.Self, realms.Trees...)
	if err != nil {
		return nil, route.Topology{}, err
	}
	d := &routeDirectory{keys: realms.Keys, self: map[realm.TreeID]realm.RealmID{},
		epochs: map[realm.TreeID]map[realm.RealmID]realm.Epoch{}, locators: map[routeLocatorKey]realmdir.InboundLocator{},
		buildOK: map[routeAddressKey]bool{}}
	for _, tree := range realms.Trees {
		id := tree.Tree.Tree
		d.self[id] = tree.Self
		epochs := map[realm.RealmID]realm.Epoch{}
		for _, r := range tree.Tree.Realms {
			epochs[r.ID] = r.Epoch
		}
		d.epochs[id] = epochs
	}
	topology := route.Topology{Local: route.NodeID(view.Self), Nodes: map[route.NodeID]route.Node{}}
	for _, tree := range realms.Trees {
		topology.AddTree(tree.Tree)
	}
	for _, n := range view.Nodes {
		id := route.NodeID(n.ID)
		if n.ID == view.Self {
			continue
		}
		node := topology.Nodes[id]
		node.ID = id
		if node.DisplayName == "" {
			node.DisplayName = n.DisplayName
		}
		node.RendrCapable = node.RendrCapable || n.RendrCapable
		membership := route.Membership{Tree: n.Tree, Realm: n.Realm, Decision: n.Decision, Online: n.Online, Behind: n.Behind, Relay: n.Transit.Serve}
		for _, inbound := range n.Inbounds {
			addresses := make([]string, 0, len(inbound.Locators))
			for _, locator := range inbound.Locators {
				addresses = append(addresses, locator.Address)
			}
			membership.Inbounds = append(membership.Inbounds, route.Inbound{ID: inbound.InboundID, Protocol: inbound.Protocol,
				Stream: inbound.Network.Stream, Addresses: addresses})
			d.locators[routeLocatorKey{tree: n.Tree, node: id, inbound: inbound.InboundID}] = inbound
		}
		node.Memberships = append(node.Memberships, membership)
		slices.SortFunc(node.Memberships, func(a, b route.Membership) int {
			if a.Tree < b.Tree {
				return -1
			}
			if a.Tree > b.Tree {
				return 1
			}
			return 0
		})
		topology.Nodes[id] = node
	}
	return d, topology, nil
}

// source returns what this node derives a hop's credential from (12 §9.1):
// the target realm's key for full control (same realm or a recognised
// descendant), or the ancestor's forward grant for direct forward. Only the
// epochs the directory currently names are used: a node that is behind, or
// holds a grant for superseded epochs, has no usable credential.
func (d *routeDirectory) source(tree realm.TreeID, target realm.RealmID, decision realm.Decision) (realmkey.CredentialSource, routeCredential, bool) {
	if d.keys == nil {
		return nil, routeCredential{}, false
	}
	epochs := d.epochs[tree]
	current, known := epochs[target]
	if !known {
		return nil, routeCredential{}, false
	}
	switch decision.Tier {
	case realm.TierFullControl:
		held, ok := d.keys.Current(target)
		if !ok || held.Epoch != current {
			return nil, routeCredential{}, false
		}
		root, err := realmkey.DeriveRoot(held.Key, target, held.Epoch)
		if err != nil {
			return nil, routeCredential{}, false
		}
		fingerprint, err := root.Fingerprint()
		if err != nil {
			return nil, routeCredential{}, false
		}
		return root, routeCredential{Class: realm.ClassRealm, Realm: target, Epoch: held.Epoch, Fingerprint: fingerprint.String()}, true
	case realm.TierDirectForward:
		self, ok := d.self[tree]
		if !ok {
			return nil, routeCredential{}, false
		}
		grant, ok := d.keys.Grant(target, self)
		if !ok || grant.AncestorEpoch() != current || grant.GranteeEpoch() != epochs[self] {
			return nil, routeCredential{}, false
		}
		return grant, routeCredential{Class: realm.ClassGrant, Realm: target, Epoch: grant.AncestorEpoch(),
			Grantee: self, GranteeEpoch: grant.GranteeEpoch()}, true
	}
	return nil, routeCredential{}, false
}

// accept is route.Options.Accept: the inbound must yield an outbound this
// node can build, and this node must hold the credential it needs.
func (d *routeDirectory) accept(c route.Candidate) bool {
	key := routeLocatorKey{tree: c.Tree, node: c.Node, inbound: c.Inbound.ID}
	locator, ok := d.locators[key]
	if !ok {
		return false
	}
	if _, _, ok := d.source(c.Tree, c.Realm, c.Decision); !ok {
		return false
	}
	addressKey := routeAddressKey{routeLocatorKey: key, address: c.Address}
	if built, cached := d.buildOK[addressKey]; cached {
		return built
	}
	account := placeholderPassword
	if realmkey.Protocol(locator.Protocol) == realmkey.ProtocolVLESS || realmkey.Protocol(locator.Protocol) == realmkey.ProtocolVMess {
		account = placeholderUUID
	}
	_, err := buildRouteOutbound("route-check", locator, c.Address, "", account)
	d.buildOK[addressKey] = err == nil
	return err == nil
}

// hopOutbound derives the hop's credential and builds the outbound that
// dials it: at the hop's published address, or at dial when a relay maps a
// port to that address (13 §5.1). The account text exists only while the
// outbound is built.
func (d *routeDirectory) hopOutbound(tag string, tree realm.TreeID, hop route.HopPlan, dial string) (*core.OutboundHandlerConfig, routeCredential, realmdir.InboundLocator, error) {
	locator, ok := d.locators[routeLocatorKey{tree: tree, node: hop.Node, inbound: hop.InboundID}]
	if !ok {
		return nil, routeCredential{}, realmdir.InboundLocator{}, errRouteOutbound
	}
	source, fact, ok := d.source(tree, hop.Realm, hop.Decision)
	if !ok {
		return nil, routeCredential{}, realmdir.InboundLocator{}, errRouteOutbound
	}
	credential, err := realmkey.DeriveInboundCredential(source, realmkey.InboundTarget{Node: identity.NodeID(hop.Node),
		InboundID: hop.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
	if err != nil {
		return nil, routeCredential{}, realmdir.InboundLocator{}, errRouteOutbound
	}
	var outbound *core.OutboundHandlerConfig
	if credential.WithAccount(func(account string) error {
		built, err := buildRouteOutbound(tag, locator, hop.Address, dial, account)
		outbound = built
		return err
	}) != nil || outbound == nil {
		return nil, routeCredential{}, realmdir.InboundLocator{}, errRouteOutbound
	}
	return outbound, fact, locator, nil
}

// buildRouteOutbound builds the Xray client of one published inbound
// (12 §2.2, 11 §8.3): the inbound's protocol with account, its transport,
// and the server pinned by the certificate hash or REALITY key the target
// signed. published must be one of the inbound's addresses; the client
// dials it, or dial when that is set (a relay's port mapped to published).
// Plaintext is accepted only towards an isolated test endpoint, as on the
// server side (12 §8). A QUIC transport idles for QUICIdleTimeout
// (13 §9.5). Errors never carry the builder's text.
func buildRouteOutbound(tag string, locator realmdir.InboundLocator, published, dial, account string) (*core.OutboundHandlerConfig, error) {
	if !slices.ContainsFunc(locator.Locators, func(l realmdir.Locator) bool { return l.Address == published }) || !carrierIdleOK() {
		return nil, errRouteOutbound
	}
	address := published
	if dial != "" {
		address = dial
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errRouteOutbound
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errRouteOutbound
	}
	settings := map[string]any{"address": host, "port": port}
	stream := map[string]any{}
	protocol := locator.Protocol
	switch realmkey.Protocol(locator.Protocol) {
	case realmkey.ProtocolVLESS:
		settings["id"], settings["encryption"] = account, "none"
		if locator.Flow != "" {
			settings["flow"] = locator.Flow
		}
	case realmkey.ProtocolVMess:
		settings["id"], settings["security"] = account, "auto"
	case realmkey.ProtocolTrojan:
		settings["password"] = account
	case realmkey.ProtocolHysteria2:
		// Hysteria2 is Xray's "hysteria" handler at version 2 over its own
		// QUIC transport, which always carries TLS.
		protocol = "hysteria"
		settings["version"] = 2
		if locator.Transport.Type != "quic" || locator.Security.Kind != "tls" {
			return nil, errRouteOutbound
		}
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = map[string]any{"version": 2, "auth": account}
		stream["finalmask"] = map[string]any{"quicParams": map[string]any{"maxIdleTimeout": int64(QUICIdleTimeout / time.Second)}}
	default:
		return nil, errRouteOutbound
	}
	if protocol != "hysteria" {
		switch locator.Transport.Type {
		case "tcp":
			stream["network"] = "tcp"
		case "ws":
			stream["network"] = "ws"
			stream["wsSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "httpupgrade":
			stream["network"] = "httpupgrade"
			stream["httpupgradeSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "xhttp":
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "grpc":
			stream["network"] = "grpc"
			stream["grpcSettings"] = map[string]any{"serviceName": locator.Transport.ServiceName}
		default:
			return nil, errRouteOutbound
		}
	}
	security := locator.Security
	switch security.Kind {
	case "tls":
		if len(security.TLSCertSHA256) != 64 {
			return nil, errRouteOutbound
		}
		tls := map[string]any{"pinnedPeerCertSha256": security.TLSCertSHA256, "minVersion": "1.3"}
		if security.TLSServerName != "" {
			tls["serverName"] = security.TLSServerName
		}
		if security.Fingerprint != "" {
			tls["fingerprint"] = security.Fingerprint
		}
		stream["security"], stream["tlsSettings"] = "tls", tls
	case "reality":
		fingerprint := security.Fingerprint
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{"serverName": security.RealityServerName, "publicKey": security.RealityPublicKey,
			"shortId": security.RealityShortID, "fingerprint": fingerprint, "spiderX": "/"}
	case "none":
		if configstore.ValidateIsolatedPlaintextEndpoint(published) != nil || configstore.ValidateIsolatedPlaintextEndpoint(address) != nil {
			return nil, errRouteOutbound
		}
		stream["security"] = "none"
	default:
		return nil, errRouteOutbound
	}
	raw, err := json.Marshal(map[string]any{"tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream})
	if err != nil {
		return nil, errRouteOutbound
	}
	defer clear(raw)
	var detour conf.OutboundDetourConfig
	if json.Unmarshal(raw, &detour) != nil {
		return nil, errRouteOutbound
	}
	defer func() {
		if detour.Settings != nil {
			clear(*detour.Settings)
		}
	}()
	built, err := buildDetour(&detour)
	if err != nil || !quicIdleOK(built) {
		return nil, errRouteOutbound
	}
	return built, nil
}

// quicIdleOK asserts 13 §9.5 on a built outbound: a QUIC transport must not
// idle out before MinCarrierIdle. Other transports idle under connIdle.
func quicIdleOK(built *core.OutboundHandlerConfig) bool {
	if built.SenderSettings == nil {
		return true
	}
	sender, err := built.SenderSettings.GetInstance()
	if err != nil {
		return false
	}
	settings, ok := sender.(interface {
		GetStreamSettings() *internet.StreamConfig
	})
	if !ok || settings.GetStreamSettings() == nil || settings.GetStreamSettings().ProtocolName != "hysteria" {
		return true
	}
	params := settings.GetStreamSettings().QuicParams
	return params != nil && time.Duration(params.MaxIdleTimeout)*time.Second >= MinCarrierIdle
}

// buildDetour runs Xray's builder, which may panic on malformed input.
func buildDetour(detour *conf.OutboundDetourConfig) (result *core.OutboundHandlerConfig, err error) {
	defer func() {
		if recover() != nil {
			result, err = nil, errRouteOutbound
		}
	}()
	return detour.Build()
}

// RoutePlanning is a route compile's view of the realm state, for the
// transit planner (13 §4): the same topology, the same check of what this
// node can dial and the same outbound builder, so a trial dials exactly what
// a compiled lane would. It is safe for concurrent use.
type RoutePlanning struct {
	mu        sync.Mutex
	directory *routeDirectory
	topology  route.Topology
}

// NewRoutePlanning indexes realms the way a route compile does.
func NewRoutePlanning(realms *RouteRealms) (*RoutePlanning, error) {
	if realms == nil {
		return nil, errRouteOutbound
	}
	directory, topology, err := newRouteDirectory(realms)
	if err != nil {
		return nil, err
	}
	return &RoutePlanning{directory: directory, topology: topology}, nil
}

// Topology is every node in view with this node's tier over it. The caller
// must not modify it.
func (p *RoutePlanning) Topology() route.Topology { return p.topology }

// Accept reports whether this node can dial one inbound address: it holds
// the credential and the inbound yields an outbound (route.Options.Accept).
func (p *RoutePlanning) Accept(c route.Candidate) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.directory.accept(c)
}

// Nestable reports whether an inbound may be an inner hop (13 §6.3).
func (p *RoutePlanning) Nestable(tree realm.TreeID, node route.NodeID, inbound string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	locator, ok := p.directory.locators[routeLocatorKey{tree: tree, node: node, inbound: inbound}]
	return ok && nestable(locator)
}

// Outbounds builds the outbound chain of hops in tree as a compiled lane
// would (13 §6.1): the last outbound is tagged tag and reaches the last hop.
// Credentials stay inside the outbounds.
func (p *RoutePlanning) Outbounds(tag string, tree realm.TreeID, hops []route.HopPlan) ([]*core.OutboundHandlerConfig, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := route.PathPlan{ID: "trial", Tree: tree, Hops: slices.Clone(hops)}
	outbounds, _, _, failure := p.directory.chainOutbounds(tag, &path)
	if failure != nil {
		return nil, errRouteOutbound
	}
	return outbounds, nil
}

// unreachable reports whether the last sample did not reach node.
func (r *RouteRealms) unreachable(node route.NodeID) bool {
	return r != nil && r.Unreachable[identity.NodeID(node)]
}
