package xraybridge

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

type nestFunc func(context.Context, NestRequest, net.Conn) error

func (f nestFunc) Nest(ctx context.Context, request NestRequest, conn net.Conn) error {
	return f(ctx, request, conn)
}

func nestHandler(t *testing.T, nest nestFunc) (*Handler, *nodeCalls) {
	t.Helper()
	base, calls := nodeHandler(t)
	_ = base.Close()
	handler := mustStartHandler(t, Config{
		Tag: "bridge", Routes: map[string]RouteKind{"node-in": RouteNode}, ResolvePrincipal: testPrincipals,
		Carrier: base.carrier, Realm: base.realm, UserEgress: base.userEgress, PacketEgress: base.packetEgress, Nest: nest,
	})
	return handler, calls
}

// With a Nest callback, a node principal's ordinary TCP target is the inner
// dial of protocol nesting (13 §6.2): it reaches Nest with the host and
// port as sent and the source address, and nothing else.
func TestRouteNodeHandsOrdinaryTargetsToNest(t *testing.T) {
	requests := make(chan NestRequest, 8)
	handler, calls := nestHandler(t, func(_ context.Context, request NestRequest, _ net.Conn) error {
		requests <- request
		return nil
	})
	source := netip.MustParseAddr("192.0.2.7")
	for _, test := range []struct {
		name   string
		handle string
		target xnet.Destination
		host   string
		port   uint16
	}{
		{name: "domain", handle: nodeHandle, target: tcpTarget("t.example", 443), host: "t.example", port: 443},
		{name: "ipv4", handle: nodeHandle, target: xnet.TCPDestination(xnet.ParseAddress("10.1.0.5"), 8443), host: "10.1.0.5", port: 8443},
		{name: "ipv6", handle: nodeHandle, target: xnet.TCPDestination(xnet.ParseAddress("2001:db8::5"), 443), host: "2001:db8::5", port: 443},
		// The class is Nest's to check, as for the carrier and the realm channel.
		{name: "stale", handle: staleHandle, target: tcpTarget("t.example", 443), host: "t.example", port: 443},
	} {
		t.Run(test.name, func(t *testing.T) {
			link, client := newLinkPair()
			tracker := new(errorTracker)
			handler.Dispatch(nodeRequestContext(test.handle, test.target, tracker), link)
			_ = client.Close()
			if got := tracker.snapshot(); len(got) != 0 {
				t.Fatalf("originator errors = %v", got)
			}
			request := <-requests
			want := NestRequest{InboundTag: "node-in", AuthenticatedUser: test.handle, Host: test.host, Port: test.port, Source: source}
			if request != want {
				t.Fatalf("nest request = %+v, want %+v", request, want)
			}
		})
	}
	if calls.carrier.Load()+calls.realm.Load()+calls.user.Load()+calls.packet.Load() != 0 {
		t.Fatal("a nesting request reached another callback")
	}
}

// Malformed reserved targets and UDP never reach Nest, and a refusal from
// Nest is counted and hidden like any other.
func TestRouteNodeNestRefusals(t *testing.T) {
	var reached atomic.Int64
	handler, _ := nestHandler(t, func(context.Context, NestRequest, net.Conn) error {
		reached.Add(1)
		return fmt.Errorf("dataplane: target 10.9.9.9:22 refused: %w", ErrTargetRefused)
	})
	for _, test := range []struct {
		name   string
		target xnet.Destination
		want   error
		nest   bool
	}{
		{name: "reserved host wrong port", target: tcpTarget("carrier.xtier.invalid", 443), want: ErrTargetRefused},
		{name: "nested reserved label", target: tcpTarget("a.carrier.xtier.invalid", ReservedTargetPort), want: ErrTargetRefused},
		{name: "bare reserved domain", target: tcpTarget("xtier.invalid", 443), want: ErrTargetRefused},
		{name: "udp", target: xnet.UDPDestination(xnet.ParseAddress("10.1.0.5"), 443), want: ErrUnsupportedUDP},
		{name: "refused by nest", target: tcpTarget("10.9.9.9", 22), want: ErrTargetRefused, nest: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := reached.Load()
			link, client := newLinkPair()
			tracker := new(errorTracker)
			handler.Dispatch(nodeRequestContext(nodeHandle, test.target, tracker), link)
			assertTrackedError(t, tracker, test.want)
			if got := tracker.snapshot()[0].Error(); got != "xraybridge: request refused" {
				t.Fatalf("refusal text = %q, want a fixed text", got)
			}
			assertConnectionClosed(t, client)
			if (reached.Load() > before) != test.nest {
				t.Fatalf("nest reached = %v, want %v", reached.Load() > before, test.nest)
			}
		})
	}
	counts := map[string]uint64{}
	for _, rejection := range handler.Rejections() {
		counts[rejection.Reason] = rejection.Count
	}
	if counts["target_refused"] != 4 || counts["udp_unsupported"] != 1 {
		t.Fatalf("rejection counts = %v", counts)
	}
}
