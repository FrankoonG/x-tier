package xraybridge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"

	"github.com/FrankoonG/x-tier/internal/realm"
)

const (
	nodeRealm     realm.RealmID = "realm-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	nodeHandle                  = "r:aaaaaaaaaaaaaaaaaaaaaaaaaa:m:1"
	userHandle                  = "xu.user"
	staleHandle                 = "r:aaaaaaaaaaaaaaaaaaaaaaaaaa:m:0"
	unknownHandle               = "r:aaaaaaaaaaaaaaaaaaaaaaaaaa:m:9"
	grantee       realm.RealmID = "realm-bbbbbbbbbbbbbbbbbbbbbbbbbb"
	grantHandle                 = "r:aaaaaaaaaaaaaaaaaaaaaaaaaa:f:1:bbbbbbbbbbbbbbbbbbbbbbbbbb:1"
)

type realmFunc func(context.Context, RealmRequest, net.Conn) error

func (f realmFunc) ServeRealm(ctx context.Context, request RealmRequest, conn net.Conn) error {
	return f(ctx, request, conn)
}

func testPrincipals(_ string, handle string) (realm.Principal, bool) {
	switch handle {
	case nodeHandle:
		return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(nodeRealm), Realm: nodeRealm, Epoch: 1, Tier: realm.TierFullControl}, true
	case grantHandle:
		return realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(nodeRealm), Realm: nodeRealm, Epoch: 1, Grantee: grantee, GranteeEpoch: 1, Tier: realm.TierDirectForward}, true
	case staleHandle:
		return realm.Principal{Class: realm.ClassStale, Tree: realm.TreeOf(nodeRealm), Realm: nodeRealm, Epoch: 1}, true
	case userHandle:
		return realm.Principal{Class: realm.ClassUser}, true
	}
	return realm.Principal{}, false
}

type nodeCalls struct {
	carrier, realm, user, packet atomic.Int64
	carrierRequests              chan CarrierRequest
	realmRequests                chan RealmRequest
}

func nodeHandler(t *testing.T) (*Handler, *nodeCalls) {
	t.Helper()
	calls := &nodeCalls{carrierRequests: make(chan CarrierRequest, 8), realmRequests: make(chan RealmRequest, 8)}
	handler := mustStartHandler(t, Config{
		Tag:              "bridge",
		Routes:           map[string]RouteKind{"node-in": RouteNode},
		ResolvePrincipal: testPrincipals,
		Carrier: carrierFunc(func(_ context.Context, request CarrierRequest, _ net.Conn) error {
			calls.carrier.Add(1)
			calls.carrierRequests <- request
			return nil
		}),
		Realm: realmFunc(func(_ context.Context, request RealmRequest, _ net.Conn) error {
			calls.realm.Add(1)
			calls.realmRequests <- request
			return nil
		}),
		UserEgress: userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) {
			calls.user.Add(1)
			return nil, errors.New("user egress reached")
		}),
		PacketEgress: packetEgressFunc(func(context.Context, UserRequest) (net.PacketConn, error) {
			calls.packet.Add(1)
			return nil, errors.New("packet egress reached")
		}),
	})
	return handler, calls
}

func nodeRequestContext(handle string, target xnet.Destination, tracker *errorTracker) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:    "node-in",
		User:   &protocol.MemoryUser{Email: handle},
		Source: xnet.TCPDestination(xnet.ParseAddress("192.0.2.7"), 40000),
	})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	return session.TrackedConnectionError(ctx, tracker)
}

func TestRouteNodeRequiresEveryDispatchCallback(t *testing.T) {
	complete := Config{
		Tag:              "bridge",
		Routes:           map[string]RouteKind{"node-in": RouteNode},
		ResolvePrincipal: testPrincipals,
		Carrier:          carrierFunc(func(context.Context, CarrierRequest, net.Conn) error { return nil }),
		Realm:            realmFunc(func(context.Context, RealmRequest, net.Conn) error { return nil }),
		UserEgress:       userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) { return nil, nil }),
	}
	if _, err := New(complete); err != nil {
		t.Fatalf("complete RouteNode config: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"principals":  func(c *Config) { c.ResolvePrincipal = nil },
		"carrier":     func(c *Config) { c.Carrier = nil },
		"realm":       func(c *Config) { c.Realm = nil },
		"user egress": func(c *Config) { c.UserEgress = nil },
	} {
		config := complete
		mutate(&config)
		if _, err := New(config); err == nil {
			t.Fatalf("RouteNode without %s was accepted", name)
		}
	}
}

// A node principal reaches the carrier or the realm channel only through a
// well-formed reserved target, and the source address travels with it.
func TestRouteNodeDispatchesNodePrincipalsByReservedTarget(t *testing.T) {
	handler, calls := nodeHandler(t)
	for _, test := range []struct {
		name    string
		target  xnet.Destination
		service string
	}{
		{name: "carrier", target: tcpTarget("carrier.xtier.invalid", ReservedTargetPort), service: ServiceCarrier},
		{name: "carrier upper case with root dot", target: tcpTarget("CARRIER.xtier.invalid.", ReservedTargetPort), service: ServiceCarrier},
		{name: "control", target: tcpTarget("control.xtier.invalid", ReservedTargetPort), service: ServiceControl},
		{name: "sync", target: tcpTarget("sync.xtier.invalid", ReservedTargetPort), service: ServiceSync},
		{name: "transit", target: tcpTarget("transit.xtier.invalid", ReservedTargetPort), service: ServiceTransit},
		{name: "future service", target: tcpTarget("future.xtier.invalid", ReservedTargetPort), service: "future"},
	} {
		t.Run(test.name, func(t *testing.T) {
			link, client := newLinkPair()
			tracker := new(errorTracker)
			handler.Dispatch(nodeRequestContext(nodeHandle, test.target, tracker), link)
			_ = client.Close()
			if got := tracker.snapshot(); len(got) != 0 {
				t.Fatalf("originator errors = %v", got)
			}
			source := netip.MustParseAddr("192.0.2.7")
			if test.service == ServiceCarrier {
				request := <-calls.carrierRequests
				if request != (CarrierRequest{InboundTag: "node-in", AuthenticatedUser: nodeHandle, Source: source}) {
					t.Fatalf("carrier request = %+v", request)
				}
				return
			}
			request := <-calls.realmRequests
			if request != (RealmRequest{InboundTag: "node-in", AuthenticatedUser: nodeHandle, Service: test.service, Source: source}) {
				t.Fatalf("realm request = %+v", request)
			}
		})
	}
	if calls.user.Load() != 0 || calls.packet.Load() != 0 {
		t.Fatal("a node principal reached the user egress")
	}
}

// Everything else a node account asks for is refused before any callback,
// and the refusal does not tell the peer why.
func TestRouteNodeRefusesWithoutEchoingTheReason(t *testing.T) {
	handler, calls := nodeHandler(t)
	for _, test := range []struct {
		name   string
		handle string
		target xnet.Destination
		want   error
	}{
		{name: "unknown account", handle: unknownHandle, target: tcpTarget("carrier.xtier.invalid", ReservedTargetPort), want: ErrUnknownPrincipal},
		{name: "ordinary host", handle: nodeHandle, target: tcpTarget("example.test", 443), want: ErrTargetRefused},
		{name: "ip literal", handle: nodeHandle, target: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443), want: ErrTargetRefused},
		{name: "former magic target", handle: nodeHandle, target: xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), 1), want: ErrTargetRefused},
		{name: "reserved host wrong port", handle: nodeHandle, target: tcpTarget("carrier.xtier.invalid", 443), want: ErrTargetRefused},
		{name: "nested reserved label", handle: nodeHandle, target: tcpTarget("a.carrier.xtier.invalid", ReservedTargetPort), want: ErrTargetRefused},
		{name: "bare reserved domain", handle: nodeHandle, target: tcpTarget("xtier.invalid", ReservedTargetPort), want: ErrTargetRefused},
		{name: "node UDP", handle: nodeHandle, target: xnet.UDPDestination(xnet.DomainAddress("carrier.xtier.invalid"), ReservedTargetPort), want: ErrUnsupportedUDP},
	} {
		t.Run(test.name, func(t *testing.T) {
			link, client := newLinkPair()
			tracker := new(errorTracker)
			handler.Dispatch(nodeRequestContext(test.handle, test.target, tracker), link)
			assertTrackedError(t, tracker, test.want)
			if got := tracker.snapshot()[0].Error(); got != "xraybridge: request refused" {
				t.Fatalf("refusal text = %q, want a fixed text", got)
			}
			assertConnectionClosed(t, client)
		})
	}
	if calls.carrier.Load()+calls.realm.Load()+calls.user.Load()+calls.packet.Load() != 0 {
		t.Fatal("a refused node request reached a callback")
	}
	counts := map[string]uint64{}
	for _, rejection := range handler.Rejections() {
		if rejection.InboundTag != "node-in" {
			t.Fatalf("rejection counted on %q", rejection.InboundTag)
		}
		counts[rejection.Reason] = rejection.Count
	}
	if counts["unknown_principal"] != 1 || counts["target_refused"] != 6 || counts["udp_unsupported"] != 1 {
		t.Fatalf("rejection counts = %v", counts)
	}
}

// A user principal on a both inbound takes the user egress, TCP and UDP,
// and is refused every reserved target.
func TestRouteNodeUserPrincipalTakesUserEgress(t *testing.T) {
	handler, calls := nodeHandler(t)
	link, client := newLinkPair()
	handler.Dispatch(nodeRequestContext(userHandle, tcpTarget("example.test", 443), new(errorTracker)), link)
	_ = client.Close()

	udp := xnet.UDPDestination(xnet.DomainAddress("example.test"), 53)
	link, client = newLinkPair()
	done := make(chan struct{})
	go func() {
		handler.Dispatch(nodeRequestContext(userHandle, udp, new(errorTracker)), link)
		close(done)
	}()
	packet := buf.FromBytes([]byte("query"))
	packet.UDP = &udp
	if err := client.(buf.Writer).WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, done, "user principal UDP dispatch")
	_ = client.Close()
	if calls.user.Load() != 1 || calls.packet.Load() != 1 {
		t.Fatalf("user egress calls tcp=%d udp=%d", calls.user.Load(), calls.packet.Load())
	}
	for _, target := range []xnet.Destination{
		tcpTarget("carrier.xtier.invalid", ReservedTargetPort),
		tcpTarget("control.xtier.invalid", ReservedTargetPort),
		tcpTarget("anything.XTIER.invalid", 443),
		xnet.UDPDestination(xnet.DomainAddress("sync.xtier.invalid"), ReservedTargetPort),
	} {
		link, client := newLinkPair()
		tracker := new(errorTracker)
		handler.Dispatch(nodeRequestContext(userHandle, target, tracker), link)
		assertTrackedError(t, tracker, ErrReservedTarget)
		assertConnectionClosed(t, client)
	}
	if calls.carrier.Load()+calls.realm.Load() != 0 || calls.user.Load() != 1 || calls.packet.Load() != 1 {
		t.Fatal("a reserved target from a user principal reached a callback")
	}
}

// A stale principal is a node principal: the bridge sends it on by target
// and the service owner refuses it; it never reaches the user egress.
func TestRouteNodeStalePrincipalIsNotAUser(t *testing.T) {
	handler, calls := nodeHandler(t)
	link, client := newLinkPair()
	handler.Dispatch(nodeRequestContext(staleHandle, tcpTarget("example.test", 443), new(errorTracker)), link)
	assertConnectionClosed(t, client)
	if calls.user.Load() != 0 {
		t.Fatal("a stale principal reached the user egress")
	}
}

// Plain user routes refuse reserved targets too, including later UDP
// destinations of one packet association.
func TestUserRoutesRefuseReservedTargets(t *testing.T) {
	var dials atomic.Int64
	handler := mustStartHandler(t, Config{
		Tag:    "bridge",
		Routes: map[string]RouteKind{"user-in": RouteUserEgress},
		UserEgress: userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected dial")
		}),
		PacketEgress: packetEgressFunc(func(context.Context, UserRequest) (net.PacketConn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected dial")
		}),
	})
	for _, target := range []xnet.Destination{
		tcpTarget("carrier.xtier.invalid", ReservedTargetPort),
		xnet.UDPDestination(xnet.DomainAddress("sync.xtier.invalid"), ReservedTargetPort),
	} {
		link, client := newLinkPair()
		tracker := new(errorTracker)
		handler.Dispatch(requestContext(context.Background(), "user-in", "user", target, tracker), link)
		assertTrackedError(t, tracker, ErrReservedTarget)
		assertConnectionClosed(t, client)
	}
	if dials.Load() != 0 {
		t.Fatal("a reserved target reached the user egress")
	}
	if got := reservedTarget(xnet.UDPDestination(xnet.DomainAddress("transit.xtier.invalid"), 9)); !got {
		t.Fatal("packet destinations under the reserved domain are not recognised")
	}
}
