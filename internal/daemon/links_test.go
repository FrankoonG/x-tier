package daemon

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func locator(protocol, transport, address string) realmdir.InboundLocator {
	return realmdir.InboundLocator{InboundID: "node-in", Protocol: protocol, Network: realmdir.LocatorNetwork{Stream: transport != "quic"},
		Transport: realmdir.LocatorTransport{Type: transport}, Locators: []realmdir.Locator{{Address: address}},
		Security: realmdir.LocatorSecurity{Kind: "reality"}}
}

func plainLocator(address string) realmdir.InboundLocator {
	l := locator("vless", "tcp", address)
	l.Security = realmdir.LocatorSecurity{Kind: "none"}
	return l
}

func TestLinkTargetsFollowTheClientDialRule(t *testing.T) {
	self, a, b, c := identity.NodeID("self"), identity.NodeID("a"), identity.NodeID("b"), identity.NodeID("c")
	views := []realmdir.View{{Realms: []realmdir.RealmView{{Members: []realmdir.Member{
		{Node: self, Inbounds: []realmdir.InboundLocator{locator("vless", "tcp", "11.18.0.1:8443")}},
		{Node: a, Inbounds: []realmdir.InboundLocator{locator("hysteria2", "quic", "11.18.0.2:8443"), locator("vless", "tcp", "11.18.0.2:8444")}},
		{Node: b, Inbounds: []realmdir.InboundLocator{locator("vless", "tcp", "127.0.0.1:8443")}},
		{Node: "plain", Inbounds: []realmdir.InboundLocator{plainLocator("127.0.0.1:2443")}},
		{Node: c},
	}}}}, {Realms: []realmdir.RealmView{{Members: []realmdir.Member{
		{Node: a, Inbounds: []realmdir.InboundLocator{locator("vless", "tcp", "11.18.0.2:9999")}},
	}}}}}
	targets := linkTargets(self, views)
	if len(targets) != 1 || targets[0].node != a || !slices.Equal(targets[0].addresses, []string{"11.18.0.2:8444"}) {
		t.Fatalf("targets = %+v", targets)
	}
}

// A member with a private card and a public one is sampled at both, public
// first, whatever order it published them in (13 §4.2).
func TestLinkTargetsPutPublicAddressesFirst(t *testing.T) {
	self, relay := identity.NodeID("self"), identity.NodeID("relay")
	in := locator("vless", "tcp", "10.89.1.10:8443")
	in.Locators = append(in.Locators, realmdir.Locator{Address: "11.18.0.11:8443"})
	views := []realmdir.View{{Realms: []realmdir.RealmView{{Members: []realmdir.Member{{Node: relay, Inbounds: []realmdir.InboundLocator{in}}}}}}}
	targets := linkTargets(self, views)
	if len(targets) != 1 || !slices.Equal(targets[0].addresses, []string{"11.18.0.11:8443", "10.89.1.10:8443"}) {
		t.Fatalf("targets = %+v", targets)
	}
}

func TestLinkSamplesAndRouteLaneHealth(t *testing.T) {
	up, down := identity.NodeID("up"), identity.NodeID("down")
	dial := func(_ context.Context, address string) (net.Conn, error) {
		if address == "11.18.0.9:1" {
			return nil, errors.New("refused")
		}
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	either := identity.NodeID("either")
	samples := sampleLinks(context.Background(), []linkTarget{{node: up, addresses: []string{"11.18.0.8:1"}},
		{node: down, addresses: []string{"11.18.0.9:1"}}, {node: either, addresses: []string{"11.18.0.9:1", "11.18.0.8:1"}}}, dial, time.Now)
	if !samples[up].healthy || samples[down].healthy || !samples[either].healthy {
		t.Fatalf("samples = %+v", samples)
	}
	d := &Daemon{}
	d.links.set(samples)
	links := d.RealmLinks()
	if *links[up].Healthy != true || links[up].LatencyMS == nil || *links[down].Healthy != false || links[down].Shape != "direct" {
		t.Fatalf("links = %+v", links)
	}
	status := dataplane.DirectRouteStatus{PublishedBindings: []xrayconfig.DirectRouteBinding{{ID: "r", Lanes: []xrayconfig.RouteLane{
		{ID: "p1", EntryNodeID: string(up)}, {ID: "p2", EntryNodeID: string(down)}, {ID: "p3", EntryNodeID: "never"},
	}}}}
	view := d.routeView(status)
	want := []string{linkReachable, linkUnreachable, linkUnobserved}
	if len(view.LaneHealth) != 3 {
		t.Fatalf("lane health = %+v", view.LaneHealth)
	}
	for i, lane := range view.LaneHealth {
		if lane.Health != want[i] {
			t.Fatalf("lane %s health %s, want %s", lane.Lane, lane.Health, want[i])
		}
	}
}

func TestNewLinkTargetsAreSampledWithoutDroppingTheRound(t *testing.T) {
	old, fresh := identity.NodeID("old"), identity.NodeID("fresh")
	var l linkSamples
	if got := l.unsampled([]linkTarget{{node: old}}); len(got) != 1 {
		t.Fatalf("before any round: unsampled = %+v", got)
	}
	l.set(map[identity.NodeID]linkSample{old: {healthy: true}})
	got := l.unsampled([]linkTarget{{node: old, addresses: []string{"11.18.0.1:1"}}, {node: fresh, addresses: []string{"11.18.0.2:1"}}})
	if len(got) != 1 || got[0].node != fresh {
		t.Fatalf("unsampled = %+v", got)
	}
	l.merge(map[identity.NodeID]linkSample{fresh: {healthy: false}})
	all := l.all()
	if len(all) != 2 || !all[old].healthy || all[fresh].healthy {
		t.Fatalf("after merge = %+v", all)
	}
	var empty linkSamples
	empty.merge(map[identity.NodeID]linkSample{fresh: {healthy: true}})
	if _, ok := empty.get(fresh); !ok {
		t.Fatal("merge into no round lost the sample")
	}
}
