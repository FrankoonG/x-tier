package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// A book-scoped egress grant was honoured only for a NodeSession-proven
// book. That proof is removed, so the grant must authorize nothing: a carrier
// the Xray bearer authenticated may not use it, and no DNS lookup happens.
func TestBookScopedEgressGrantAuthorizesNothingWithoutTheRemovedProof(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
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
	request := validEgressRequest(t, cfg, "origin.example", 443)
	if _, allowed := plane.egressPolicyFor(plane.activeEgressAuthorization(), request.Claim.Origin); !allowed {
		t.Fatal("control: the unscoped grant does not authorize the bearer carrier")
	}

	// The same grant scoped to a book, published as the active snapshot.
	scoped := cfg
	scoped.NodeEgressGrants = map[string]configstore.NodeEgressGrant{}
	for key, grant := range cfg.NodeEgressGrants {
		grant.BookID = strings.Repeat("a", 64)
		scoped.NodeEgressGrants[key] = grant
	}
	authorization, err := compileEgressAuthorization(scoped)
	if err != nil {
		t.Fatal(err)
	}
	routes := *plane.routes.Load()
	routes.egressAuthorization = authorization
	plane.routes.Store(&routes)
	if _, allowed := plane.egressPolicyFor(plane.activeEgressAuthorization(), request.Claim.Origin); allowed {
		t.Fatal("a book-scoped grant authorized a bearer carrier")
	}
	if conn, err := plane.dialEgress(context.Background(), request); err == nil || conn != nil {
		t.Fatalf("book-scoped egress = %v, %v", conn, err)
	}
	if lookups != 0 {
		t.Fatalf("book-scoped egress reached DNS %d times", lookups)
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
