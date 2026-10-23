package xraybridge

import (
	"net/netip"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

// A forward-grant principal (12 §9.3) is a node principal like a realm
// one: the bridge sends it to the owner of the reserved service it names,
// which alone decides by class (control refuses grants, 12 §10.2), and
// refuses everything else before any callback. It never takes the user
// egress, and an ordinary target is protocol nesting, which is M4's.
func TestRouteNodeGrantPrincipalReachesOnlyServiceOwners(t *testing.T) {
	handler, calls := nodeHandler(t)
	source := netip.MustParseAddr("192.0.2.7")
	for _, service := range []string{ServiceCarrier, ServiceSync, ServiceTransit, ServiceControl} {
		link, client := newLinkPair()
		tracker := new(errorTracker)
		handler.Dispatch(nodeRequestContext(grantHandle, tcpTarget(service+ReservedTargetSuffix, ReservedTargetPort), tracker), link)
		_ = client.Close()
		if got := tracker.snapshot(); len(got) != 0 {
			t.Fatalf("%s: originator errors = %v", service, got)
		}
		if service == ServiceCarrier {
			if request := <-calls.carrierRequests; request != (CarrierRequest{InboundTag: "node-in", AuthenticatedUser: grantHandle, Source: source}) {
				t.Fatalf("carrier request = %+v", request)
			}
			continue
		}
		if request := <-calls.realmRequests; request != (RealmRequest{InboundTag: "node-in", AuthenticatedUser: grantHandle, Service: service, Source: source}) {
			t.Fatalf("%s request = %+v", service, request)
		}
	}
	for _, test := range []struct {
		target xnet.Destination
		want   error
	}{
		{target: tcpTarget("example.test", 443), want: ErrTargetRefused},
		{target: xnet.TCPDestination(xnet.ParseAddress("10.0.0.1"), 22), want: ErrTargetRefused},
		{target: xnet.UDPDestination(xnet.DomainAddress("carrier.xtier.invalid"), ReservedTargetPort), want: ErrUnsupportedUDP},
	} {
		link, client := newLinkPair()
		tracker := new(errorTracker)
		handler.Dispatch(nodeRequestContext(grantHandle, test.target, tracker), link)
		assertTrackedError(t, tracker, test.want)
		assertConnectionClosed(t, client)
	}
	if calls.user.Load()+calls.packet.Load() != 0 {
		t.Fatal("a grant principal reached the user egress")
	}
}
