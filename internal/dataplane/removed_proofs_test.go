package dataplane

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Per-source egress grants are removed and no node carrier is authenticated
// before realm principals exist, so egress requested over an inbound carrier
// is denied before any DNS lookup.
func TestRemoteEgressIsDeniedWithoutNodePrincipals(t *testing.T) {
	cfg := configstore.DefaultConfig()
	cfg.Revision = 1
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	lookups := 0
	plane.egressLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	request := rendradapter.EgressRequest{
		Claim: rendradapter.FlowClaim{
			Origin: rendradapter.OriginClaim{
				Assurance:         rendradapter.OriginAssuranceXrayBearer,
				ClaimedPeerNodeID: "node-0000000000000000000000000000000a",
				InboundTag:        xrayconfig.NodeVLESSTag,
				PrincipalHandle:   "xp.000000000000000000000000",
			},
			FlowID:         [16]byte{1},
			PeerInstanceID: rendradapter.PeerInstanceID{1},
		},
		Destination: rendradapter.Destination{Host: "origin.example", Port: 443},
	}
	if _, allowed := plane.egressPolicyFor(plane.activeEgressAuthorization(), request.Claim.Origin); allowed {
		t.Fatal("remote egress was authorized without a node principal")
	}
	if conn, err := plane.dialEgress(context.Background(), request); err == nil || conn != nil {
		t.Fatalf("remote egress = %v, %v", conn, err)
	}
	if lookups != 0 {
		t.Fatalf("denied egress reached DNS %d times", lookups)
	}
}

// A route lane through intermediate nodes was a relay circuit. Without it
// the lane would end and exit at its first hop, so it is refused before any
// outbound is pinned, and the route's lease is released exactly once.
func TestMultiHopRouteLaneFailsClosed(t *testing.T) {
	binding := xrayconfig.DirectRouteBinding{ID: "route", Strategy: "selector", Lanes: []xrayconfig.RouteLane{
		{ID: "direct", OutboundTag: "lane-direct", Path: configstore.RoutePath{ID: "direct", Hops: []configstore.RouteHop{{NodeID: "node-0000000000000000000000000000000b"}}}},
		{ID: "relayed", OutboundTag: "lane-relayed", Path: configstore.RoutePath{ID: "relayed", Hops: []configstore.RouteHop{
			{NodeID: "node-0000000000000000000000000000000c"},
			{NodeID: "node-0000000000000000000000000000000b"},
		}}},
	}}
	released := 0
	// The plane has no Xray runtime, so reaching a pin fails with another error.
	carrier, err := (&Plane{}).routeCarrierLocked(context.Background(), nil, binding, "tcp", nil, func() error { released++; return nil })
	if !errors.Is(err, errMultiHopLane) || carrier != nil {
		t.Fatalf("multi-hop lane = %v, %v; want errMultiHopLane", carrier, err)
	}
	if released != 1 {
		t.Fatalf("route lease released %d times, want 1", released)
	}
}

// A node listener has no account before realm keys exist: it opens no
// socket and its status says it waits for a realm.
func TestNodeListenerWaitsForRealm(t *testing.T) {
	address := reserveAddress(t)
	plane, err := Start(context.Background(), terminalConfig(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	found := false
	for _, listener := range plane.Status().Listeners {
		if listener.Tag == xrayconfig.NodeVLESSTag {
			found = true
			if listener.State != ListenerWaitingForRealm || listener.Listen != address {
				t.Fatalf("node listener status = %+v", listener)
			}
		}
	}
	if !found {
		t.Fatal("node listener missing from status")
	}
	if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("a node listener without accounts accepted a connection")
	}
}
