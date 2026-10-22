package xraybridge

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

// RouteNode is declared before its dispatch exists; until then it must fail
// closed on every path, including UDP, which would otherwise reach the user
// packet egress.
func TestRouteNodeFailsClosedUntilDispatched(t *testing.T) {
	if _, err := New(Config{Tag: "bridge", Routes: map[string]RouteKind{"node-in": RouteNode}}); !errors.Is(err, ErrInvalidRouteKind) {
		t.Fatalf("New with a static RouteNode = %v, want ErrInvalidRouteKind", err)
	}

	var callbacks atomic.Int64
	handler := mustStartHandler(t, Config{
		Tag: "bridge",
		ResolveRoute: func(tag string) (RouteKind, bool) {
			return RouteNode, tag == "node-in"
		},
		Carrier: carrierFunc(func(context.Context, CarrierRequest, net.Conn) error {
			callbacks.Add(1)
			return nil
		}),
		UserEgress: userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) {
			callbacks.Add(1)
			return nil, errors.New("unexpected user egress")
		}),
		PacketEgress: packetEgressFunc(func(context.Context, UserRequest) (net.PacketConn, error) {
			callbacks.Add(1)
			return nil, errors.New("unexpected packet egress")
		}),
	})

	for _, test := range []struct {
		name   string
		target xnet.Destination
		want   error
	}{
		{name: "carrier target", target: tcpTarget("carrier.xtier.invalid", ReservedTargetPort), want: ErrInvalidRouteKind},
		{name: "ordinary TCP target", target: tcpTarget("example.test", 80), want: ErrInvalidRouteKind},
		{name: "UDP target", target: xnet.UDPDestination(xnet.DomainAddress("example.test"), 53), want: ErrUnsupportedUDP},
	} {
		t.Run(test.name, func(t *testing.T) {
			link, client := newLinkPair()
			tracker := new(errorTracker)
			handler.Dispatch(requestContext(context.Background(), "node-in", "r:handle", test.target, tracker), link)
			assertTrackedError(t, tracker, test.want)
			assertConnectionClosed(t, client)
		})
	}
	if got := callbacks.Load(); got != 0 {
		t.Fatalf("callbacks invoked %d times for RouteNode requests", got)
	}
}
