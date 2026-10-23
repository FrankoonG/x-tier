package xrayconfig

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func routeNode(t *testing.T, tag byte) identity.NodeID {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{tag}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.NodeID()
}

func realityLocator(t *testing.T, node identity.NodeID, inbound string, addresses ...string) realmdir.InboundLocator {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	locator := realmdir.InboundLocator{NodeID: node, InboundID: inbound, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true, Packet: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Security: realmdir.LocatorSecurity{Kind: "reality", RealityPublicKey: base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes()),
			RealityShortID: "0123abcd", RealityServerName: "www.example.com"},
		Flow: "xtls-rprx-vision"}
	for _, address := range addresses {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
	}
	return locator
}

func trojanLocator(node identity.NodeID, inbound string, addresses ...string) realmdir.InboundLocator {
	locator := realmdir.InboundLocator{NodeID: node, InboundID: inbound, Purpose: "both", Protocol: "trojan",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "ws", Path: "/carrier", Host: "node.example"},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32), TLSServerName: "node.example"}}
	for _, address := range addresses {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
	}
	return locator
}

func routeMember(node identity.NodeID, home realm.RealmID, epoch realm.Epoch, relay bool, inbounds ...realmdir.InboundLocator) realmdir.Member {
	return realmdir.Member{Node: node, Realm: home, ProfileEpoch: epoch,
		Profile: &realmdir.MemberProfile{NodeID: node, DisplayName: string(node)[:12], Software: realmdir.Software{Rendr: "2.0.0"},
			Transit: realmdir.TransitOffer{Serve: relay}},
		Presence: &realmdir.MemberPresence{NodeID: node}, Inbounds: inbounds}
}

// routeFixture is one realm R holding this node A, the exit B and a relay C.
type routeFixture struct {
	cfg     configstore.Config
	realm   realm.RealmID
	a, b, c identity.NodeID
	keys    *realmkey.KeyRing
	key     realmkey.Key
	epoch   realm.Epoch
	members []realmdir.Member
}

func newRouteFixture(t *testing.T) *routeFixture {
	t.Helper()
	f := &routeFixture{a: routeNode(t, 31), b: routeNode(t, 32), c: routeNode(t, 33), keys: realmkey.NewKeyRing(), epoch: realm.FirstEpoch}
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	f.realm = id
	f.key, err = realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.keys.Install(id, f.epoch, f.key, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.members = []realmdir.Member{
		routeMember(f.a, id, f.epoch, true),
		routeMember(f.b, id, f.epoch, true, realityLocator(t, f.b, "node-main", "10.0.0.7:443", "203.0.113.7:443")),
		routeMember(f.c, id, f.epoch, true, trojanLocator(f.c, "edge", "198.51.100.3:8443")),
	}
	f.cfg = directRouteConfig(t)
	f.cfg.Node.NodeID = f.a.String()
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{31}, 32))
	local, _ := identity.FromSeed(seed)
	f.cfg.Node.PublicKey = local.Public().PublicKey
	f.cfg.RouteIntents = map[string]configstore.RouteIntent{"via-b": {ID: "via-b", Name: "Exit B", Enabled: true,
		TerminalNodeID: f.b.String(), Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector,
		Paths: []configstore.RoutePath{{ID: "auto", Hops: []configstore.RouteHop{{NodeID: f.b.String()}}}}}}
	f.cfg.Inbounds[0].RouteIntentID = "via-b"
	f.cfg.Inbounds = f.cfg.Inbounds[:1]
	if err := configstore.Validate(f.cfg); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *routeFixture) realms() *RouteRealms {
	nodes := make([]identity.NodeID, 0, len(f.members))
	for _, m := range f.members {
		nodes = append(nodes, m.Node)
	}
	view := realmdir.View{Self: f.realm,
		Tree:   realm.TreeSnapshot{Tree: realm.TreeOf(f.realm), Realms: []realm.TreeRealm{{ID: f.realm, Epoch: f.epoch, Members: nodes}}},
		Realms: []realmdir.RealmView{{ID: f.realm, Epoch: f.epoch, Held: true, Members: f.members}}}
	return &RouteRealms{Self: f.a, Trees: []realmdir.View{view}, Keys: f.keys}
}

func (f *routeFixture) setPaths(paths ...[]identity.NodeID) {
	intent := f.cfg.RouteIntents["via-b"]
	intent.Paths = nil
	for index, hops := range paths {
		path := configstore.RoutePath{ID: string(rune('a' + index))}
		for _, hop := range hops {
			path.Hops = append(path.Hops, configstore.RouteHop{NodeID: hop.String()})
		}
		intent.Paths = append(intent.Paths, path)
	}
	intent.TerminalNodeID = paths[0][len(paths[0])-1].String()
	f.cfg.RouteIntents["via-b"] = intent
}

func (f *routeFixture) compile(t *testing.T) ([]*core.OutboundHandlerConfig, DirectRouteBinding) {
	t.Helper()
	outbounds, binding, err := compileRouteIntentWith(f.cfg, "via-b", f.realms())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xrayrt.NewGenerationConfig(outbounds); err != nil {
		t.Fatalf("route outbounds do not form a generation: %v", err)
	}
	return outbounds, binding
}

func expectedAccount(t *testing.T, key realmkey.Key, id realm.RealmID, epoch realm.Epoch, target realmkey.InboundTarget) string {
	t.Helper()
	root, err := realmkey.DeriveRoot(key, id, epoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, target)
	if err != nil {
		t.Fatal(err)
	}
	var account string
	if err := credential.WithAccount(func(text string) error { account = text; return nil }); err != nil {
		t.Fatal(err)
	}
	return account
}

func vlessUser(t *testing.T, outbound *core.OutboundHandlerConfig) (string, uint32, string) {
	t.Helper()
	message, err := outbound.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := message.(*vlessoutbound.Config)
	if !ok {
		t.Fatalf("outbound is %T, want VLESS", message)
	}
	account, err := config.Vnext.User.Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return config.Vnext.Address.AsAddress().String(), config.Vnext.Port, account.(*vless.Account).Id
}

func securitySettings(t *testing.T, outbound *core.OutboundHandlerConfig) any {
	t.Helper()
	sender, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := sender.(*proxyman.SenderConfig).GetStreamSettings()
	if len(stream.GetSecuritySettings()) != 1 {
		t.Fatalf("security settings = %d", len(stream.GetSecuritySettings()))
	}
	settings, err := stream.GetSecuritySettings()[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return settings
}

// A user route to B exits through B: the outbound dials B's published
// inbound with the account B's own inbound holds for realm R, pinned to the
// REALITY key B signed.
func TestRealmRouteDialsTheTerminalWithItsDerivedAccount(t *testing.T) {
	f := newRouteFixture(t)
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || binding.Error != nil || len(outbounds) != 1 || len(binding.Lanes) != 1 {
		t.Fatalf("binding=%+v outbounds=%d", binding, len(outbounds))
	}
	lane := binding.Lanes[0]
	if lane.OutboundTag != binding.OutboundTag || outbounds[0].Tag != binding.OutboundTag || lane.EntryNodeID != f.b.String() || lane.DescriptorDigest == "" {
		t.Fatalf("lane=%+v", lane)
	}
	hop := binding.Plan.Paths[0].Hops[0]
	if hop.InboundID != "node-main" || hop.Address != "203.0.113.7:443" || hop.Shape != route.ShapeDirect || hop.Decision.DisplayTier() != realm.DisplayMember {
		t.Fatalf("public address must be chosen before the private one: %+v", hop)
	}
	address, port, id := vlessUser(t, outbounds[0])
	want := expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.b, InboundID: "node-main", Protocol: realmkey.ProtocolVLESS})
	if address != "203.0.113.7" || port != 443 || id != want {
		t.Fatalf("outbound dials %s:%d with a different account", address, port)
	}
	pin, ok := securitySettings(t, outbounds[0]).(*reality.Config)
	published := f.members[1].Inbounds[0].Security
	if !ok || base64.RawURLEncoding.EncodeToString(pin.PublicKey) != published.RealityPublicKey || pin.ServerName != published.RealityServerName ||
		hex.EncodeToString(pin.ShortId[:4]) != published.RealityShortID {
		t.Fatalf("REALITY pin = %+v", pin)
	}

	// The public binding never carries the account, and reads "member".
	encoded, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(want)) || bytes.Contains(encoded, []byte(binding.SecurityDigest)) || !bytes.Contains(encoded, []byte(`"tier":"member"`)) {
		t.Fatalf("binding encoding = %s", encoded)
	}
}

func TestRealmRouteTrojanOverTLSPinsTheLeafCertificate(t *testing.T) {
	f := newRouteFixture(t)
	f.setPaths([]identity.NodeID{f.c})
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || len(outbounds) != 1 {
		t.Fatalf("binding=%+v", binding)
	}
	message, err := outbounds[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := message.(*trojan.ClientConfig)
	if !ok {
		t.Fatalf("outbound is %T, want Trojan", message)
	}
	account, err := config.Server.User.Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	want := expectedAccount(t, f.key, f.realm, f.epoch, realmkey.InboundTarget{Node: f.c, InboundID: "edge", Protocol: realmkey.ProtocolTrojan})
	if account.(*trojan.Account).Password != want {
		t.Fatal("trojan outbound uses a different password")
	}
	tls, ok := securitySettings(t, outbounds[0]).(*xtls.Config)
	if !ok || len(tls.PinnedPeerCertSha256) != 1 || hex.EncodeToString(tls.PinnedPeerCertSha256[0]) != strings.Repeat("ab", 32) ||
		tls.ServerName != "node.example" || tls.MinVersion != "1.3" || tls.AllowInsecure {
		t.Fatalf("TLS pin = %+v", tls)
	}
}

func TestRealmRouteSeveralPathsGetOneOutboundEach(t *testing.T) {
	f := newRouteFixture(t)
	f.members[1].Inbounds = append(f.members[1].Inbounds, trojanLocator(f.b, "z-second", "203.0.113.8:443"))
	f.setPaths([]identity.NodeID{f.b}, []identity.NodeID{f.b})
	outbounds, binding := f.compile(t)
	if binding.State != RouteStateReady || len(outbounds) != 2 || len(binding.Lanes) != 2 {
		t.Fatalf("binding=%+v", binding)
	}
	if binding.Lanes[0].OutboundTag != binding.OutboundTag || binding.Lanes[1].OutboundTag == binding.OutboundTag ||
		outbounds[1].Tag != binding.Lanes[1].OutboundTag || binding.Lanes[0].DescriptorDigest == binding.Lanes[1].DescriptorDigest {
		t.Fatalf("lanes=%+v", binding.Lanes)
	}
}

// A rotation changes the account and retires the route's sessions; a node
// whose key lags the directory has no credential and refuses traffic.
func TestRealmRouteFollowsTheRealmEpoch(t *testing.T) {
	f := newRouteFixture(t)
	_, first := f.compile(t)
	next, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f.epoch = 2
	for i := range f.members {
		f.members[i].ProfileEpoch = 2
	}
	outbounds, behind := f.compile(t)
	if behind.State != RouteStateUnavailable || behind.Error == nil || behind.Error.Code != route.CodeHopNoUsableInbound || behind.Error.NodeID != f.b.String() {
		t.Fatalf("a node behind its realm built a route: %+v", behind)
	}
	if message, _ := outbounds[0].ProxySettings.GetInstance(); message == nil {
		t.Fatal("no outbound")
	} else if _, refuses := message.(*blackhole.Config); !refuses {
		t.Fatalf("unavailable route outbound is %T", message)
	}
	if err := f.keys.Install(f.realm, 2, next, time.Now()); err != nil {
		t.Fatal(err)
	}
	outbounds, rotated := f.compile(t)
	if rotated.State != RouteStateReady || rotated.SecurityDigest == first.SecurityDigest || rotated.DescriptorDigest == first.DescriptorDigest {
		t.Fatalf("rotation kept the route identity: %+v", rotated)
	}
	_, _, id := vlessUser(t, outbounds[0])
	if id != expectedAccount(t, next, f.realm, 2, realmkey.InboundTarget{Node: f.b, InboundID: "node-main", Protocol: realmkey.ProtocolVLESS}) {
		t.Fatal("rotated route does not use the new epoch's account")
	}
	_, again := f.compile(t)
	if again.SecurityDigest != rotated.SecurityDigest || again.DescriptorDigest != rotated.DescriptorDigest {
		t.Fatal("an unchanged route changed its digests")
	}
}

// A recompile that changes nothing a lane dials keeps the route's sessions:
// the exit's presence and an address it publishes but the lane does not
// dial stay out of the security digest (fault/kick-mid-session: a second
// rebuild after the kick must not cut n1's session again). What the lane
// authenticates against still retires them.
func TestRealmRouteKeepsItsSessionsWhenNoLaneChanges(t *testing.T) {
	f := newRouteFixture(t)
	_, first := f.compile(t)
	if first.State != RouteStateReady || first.Plan == nil || len(first.Plan.Paths) != 1 {
		t.Fatalf("binding=%+v", first)
	}
	hop := first.Plan.Paths[0].Hops[0]
	if !hop.Online {
		t.Fatal("the fixture's exit is not online")
	}
	f.members[1].Presence = nil
	f.members[1].Inbounds[0].Locators = append(f.members[1].Inbounds[0].Locators, realmdir.Locator{Address: "198.51.100.9:443"})
	_, again := f.compile(t)
	if again.State != RouteStateReady || again.Plan.Paths[0].Hops[0].Online || again.Plan.Paths[0].Hops[0].Address != hop.Address {
		t.Fatalf("the recompile changed more than presence and an unused address: %+v", again.Plan.Paths[0].Hops[0])
	}
	if again.SecurityDigest != first.SecurityDigest || again.Lanes[0].DescriptorDigest != first.Lanes[0].DescriptorDigest {
		t.Fatal("presence or an address the lane does not dial retires the route's sessions")
	}
	locator := realityLocator(t, f.b, "node-main", "10.0.0.7:443", "203.0.113.7:443", "198.51.100.9:443")
	f.members[1].Inbounds[0] = locator
	_, repinned := f.compile(t)
	if repinned.State != RouteStateReady || repinned.SecurityDigest == first.SecurityDigest {
		t.Fatal("a new server pin kept the route's sessions")
	}
	f.members[1].Inbounds[0].Locators = locator.Locators[2:]
	_, moved := f.compile(t)
	if moved.State != RouteStateReady || moved.Plan.Paths[0].Hops[0].Address == hop.Address || moved.SecurityDigest == repinned.SecurityDigest {
		t.Fatal("a lane that dials another address kept the route's sessions")
	}
}

func TestRealmRouteRefusesWhatItCannotUse(t *testing.T) {
	t.Run("multi-hop waits for transit", func(t *testing.T) {
		f := newRouteFixture(t)
		f.setPaths([]identity.NodeID{f.c, f.b})
		outbounds, binding := f.compile(t)
		if binding.State != RouteStateUnavailable || binding.Error.Code != RouteCodeTransitUnavailable || binding.Error.PathID != "a" ||
			binding.Plan == nil || len(binding.Plan.Paths[0].Hops) != 2 || binding.Plan.Paths[0].Hops[1].InboundID != "node-main" || len(outbounds) != 1 {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("relay that does not serve", func(t *testing.T) {
		f := newRouteFixture(t)
		f.members[2].Profile.Transit.Serve = false
		f.setPaths([]identity.NodeID{f.c, f.b})
		_, binding := f.compile(t)
		if binding.Error == nil || binding.Error.Code != route.CodeHopRelayDisabled || binding.Error.NodeID != f.c.String() || binding.Plan != nil {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("node outside the directory", func(t *testing.T) {
		f := newRouteFixture(t)
		stranger := routeNode(t, 40)
		f.setPaths([]identity.NodeID{stranger})
		_, binding := f.compile(t)
		if binding.Error == nil || binding.Error.Code != route.CodeHopUnknown || binding.Error.NodeID != stranger.String() {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("plaintext on a public address", func(t *testing.T) {
		f := newRouteFixture(t)
		plain := trojanLocator(f.c, "edge", "198.51.100.3:8443")
		plain.Security = realmdir.LocatorSecurity{Kind: "none"}
		f.members[2].Inbounds = []realmdir.InboundLocator{plain}
		f.setPaths([]identity.NodeID{f.c})
		_, binding := f.compile(t)
		if binding.Error == nil || binding.Error.Code != route.CodeHopNoUsableInbound {
			t.Fatalf("binding=%+v", binding)
		}
		// The same inbound on an isolated private test endpoint is usable,
		// as on the server side.
		plain.Locators = []realmdir.Locator{{Address: "10.20.0.3:8443"}}
		f.members[2].Inbounds = []realmdir.InboundLocator{plain}
		_, binding = f.compile(t)
		if binding.State != RouteStateReady {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("no key at all", func(t *testing.T) {
		f := newRouteFixture(t)
		f.keys = realmkey.NewKeyRing()
		_, binding := f.compile(t)
		if binding.Error == nil || binding.Error.Code != route.CodeHopNoUsableInbound {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("directory without this node", func(t *testing.T) {
		f := newRouteFixture(t)
		f.members = f.members[1:]
		_, binding := f.compile(t)
		if binding.Error == nil || binding.Error.Code != RouteCodeTopologyUnavailable {
			t.Fatalf("binding=%+v", binding)
		}
	})
	t.Run("no realm", func(t *testing.T) {
		f := newRouteFixture(t)
		_, binding, err := compileRouteIntentWith(f.cfg, "via-b", &RouteRealms{Self: f.a, Keys: f.keys})
		if err != nil || binding.State != RouteStateWaitingForRealm || binding.Error != nil {
			t.Fatalf("binding=%+v err=%v", binding, err)
		}
	})
}

func TestRouteOutboundBuildsEveryNodeProtocol(t *testing.T) {
	node := routeNode(t, 50)
	reality := realityLocator(t, node, "r", "203.0.113.50:443")
	tls := trojanLocator(node, "t", "203.0.113.51:443")
	for name, tc := range map[string]struct {
		locator realmdir.InboundLocator
		account string
		ok      bool
	}{
		"vless reality":       {reality, placeholderUUID, true},
		"vmess tls grpc":      {withProtocol(tls, "vmess", realmdir.LocatorTransport{Type: "grpc", ServiceName: "carrier"}), placeholderUUID, true},
		"trojan tls ws":       {tls, placeholderPassword, true},
		"vless tls xhttp":     {withProtocol(tls, "vless", realmdir.LocatorTransport{Type: "xhttp", Path: "/x"}), placeholderUUID, true},
		"trojan httpupgrade":  {withProtocol(tls, "trojan", realmdir.LocatorTransport{Type: "httpupgrade", Path: "/u"}), placeholderPassword, true},
		"hysteria2 quic tls":  {withProtocol(tls, "hysteria2", realmdir.LocatorTransport{Type: "quic"}), placeholderPassword, true},
		"hysteria2 over tcp":  {withProtocol(tls, "hysteria2", realmdir.LocatorTransport{Type: "tcp"}), placeholderPassword, false},
		"shadowsocks":         {withProtocol(tls, "shadowsocks-2022", realmdir.LocatorTransport{Type: "tcp"}), placeholderPassword, false},
		"unknown fingerprint": {withFingerprint(reality, "no-such-browser"), placeholderUUID, false},
		"short tls pin":       {withPin(tls, "abcd"), placeholderPassword, false},
	} {
		t.Run(name, func(t *testing.T) {
			outbound, err := buildRouteOutbound("route-test", tc.locator, tc.locator.Locators[0].Address, tc.account)
			if (err == nil) != tc.ok {
				t.Fatalf("built=%v err=%v", outbound != nil, err)
			}
			if err != nil && err != errRouteOutbound {
				t.Fatalf("builder error leaked: %v", err)
			}
		})
	}
	if _, err := buildRouteOutbound("route-test", tls, "203.0.113.99:443", placeholderPassword); err == nil {
		t.Fatal("an address the inbound did not publish was dialled")
	}
}

func withProtocol(l realmdir.InboundLocator, protocol string, transport realmdir.LocatorTransport) realmdir.InboundLocator {
	l.Protocol, l.Transport = protocol, transport
	return l
}

func withFingerprint(l realmdir.InboundLocator, fingerprint string) realmdir.InboundLocator {
	l.Security.Fingerprint = fingerprint
	return l
}

func withPin(l realmdir.InboundLocator, pin string) realmdir.InboundLocator {
	l.Security.TLSCertSHA256 = pin
	return l
}
