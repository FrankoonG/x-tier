package dataplane

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
)

// storedRoutePlanes starts one plane whose user listener can be bound to a
// stored route. No route reaches another node before realm directories exist,
// so there is no terminal plane.
func storedRoutePlanes(t *testing.T) (*Plane, *Plane, configstore.Config) {
	t.Helper()
	a := withTestRouteIdentity(t, entryConfig(reserveAddress(t), ""))
	a.Inbounds = []configstore.InboundConfig{nativeTestInbound("route-user", "socks", a.Inbounds[0].Listen, map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"})}
	entry, err := Start(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, entry) })
	return entry, nil, a
}

func testRouteNode(t *testing.T, n byte) string {
	t.Helper()
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{n}, 32))
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.NodeID().String()
}

// withTestRouteIdentity gives a configuration the local identity routes need.
func withTestRouteIdentity(t *testing.T, cfg configstore.Config) configstore.Config {
	t.Helper()
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{81}, 32))
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	return cfg
}
func bindTestIntent(t *testing.T, cfg configstore.Config, networks []string) configstore.Config {
	t.Helper()
	terminal := testRouteNode(t, 82)
	intent := configstore.RouteIntent{ID: "saved-route", Name: "Saved route", Enabled: true, TerminalNodeID: terminal, Networks: networks, Strategy: route.StrategySelector,
		Paths: []configstore.RoutePath{{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}}}}
	next, err := configstore.PutRouteIntent(cfg, intent)
	if err != nil {
		t.Fatal(err)
	}
	next, err = configstore.BindRouteIntent(next, configstore.EffectiveInboundID(cfg.Inbounds[0]), intent.ID)
	if err != nil {
		t.Fatal(err)
	}
	next.Revision++
	return next
}
func TestStoredRouteRejectsPacketOutsideConfiguredNetwork(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, err := entry.DialPacket(ctx, meshPacketRequest(cfg, "127.0.0.1", 1234)); err == nil {
		_ = conn.Close()
		t.Fatal("tcp-only route admitted UDP")
	}
}

// A route waits for realm directories: its sessions are refused instead of
// leaving through this node, and its runtime status says so.
func TestStoredRouteWaitsForRealmAndNeverExitsLocally(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	if conn, err := net.DialTimeout("tcp", cfg.Inbounds[0].Listen, time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		endpoint := origin.Addr().(*net.TCPAddr)
		wire := []byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, byte(endpoint.Port >> 8), byte(endpoint.Port)}
		_, _ = conn.Write(append(wire, []byte("must not leave locally")...))
		_, _ = io.ReadAll(conn)
		_ = conn.Close()
	}
	_ = origin.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if accepted, err := origin.AcceptTCP(); err == nil {
		accepted.Close()
		t.Fatal("a routed session left through this node's own egress")
	}
	status := entry.DirectRouteStatus("saved-route")
	if len(status.PublishedBindings) != 1 || status.PublishedBindings[0].State != "waiting_for_realm" {
		t.Fatalf("route status = %+v", status)
	}
}

// A route chosen only by a managed user is bound to no inbound; explain
// still shows its compiled binding, so an operator (and the regress
// harness) can see why it does not carry.
func TestRouteChosenByAUserIsExplained(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	cfg = withTestRouteIdentity(t, cfg)
	terminal := testRouteNode(t, 82)
	intent := configstore.RouteIntent{ID: "user-route", Name: "User route", Enabled: true, TerminalNodeID: terminal, Networks: []string{"tcp"}, Strategy: route.StrategySelector,
		Paths: []configstore.RoutePath{{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}}}}
	next, err := configstore.PutRouteIntent(cfg, intent)
	if err != nil {
		t.Fatal(err)
	}
	alice := next.Users["alice"]
	alice.RouteIntentID = intent.ID
	if next, err = configstore.PutUser(next, alice); err != nil {
		t.Fatal(err)
	}
	next.Revision = cfg.Revision + 1
	if err := plane.Apply(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	status := plane.DirectRouteStatus(intent.ID)
	if len(status.PublishedBindings) != 1 || status.PublishedBindings[0].State != "waiting_for_realm" || status.PublishedBindings[0].SecurityDigest != "" {
		t.Fatalf("route status = %+v", status)
	}
	if other := plane.DirectRouteStatus("no-such-route"); len(other.PublishedBindings) != 0 {
		t.Fatalf("an unknown route has bindings: %+v", other)
	}
}
