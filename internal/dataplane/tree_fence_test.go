package dataplane

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// pinnedLocator is a TLS-pinned VLESS node inbound at addresses.
func pinnedLocator(node identity.NodeID, inboundID string, addresses ...string) realmdir.InboundLocator {
	locator := realmdir.InboundLocator{NodeID: node, InboundID: inboundID, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32), TLSServerName: "node.example"}}
	for _, address := range addresses {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
	}
	return locator
}

func fenceView(t *testing.T, addresses ...string) realmdir.View {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	node := identity.NodeID("node-" + id.Body())
	return realmdir.View{Self: id, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id)},
		Realms: []realmdir.RealmView{{ID: id, Members: []realmdir.Member{{Node: node, Realm: id,
			Inbounds: []realmdir.InboundLocator{pinnedLocator(node, "main", addresses...)}}}}}}
}

// The fence refuses, for a flow of one tree, every host another tree
// publishes: by address on any port, IPv4-mapped or not, and by name in
// any case or spelling; a host both trees publish is refused for both.
func TestTreeFenceRefusesOtherTreesHosts(t *testing.T) {
	one := fenceView(t, "10.1.0.2:443", "One.Example:443", "10.9.0.9:443")
	two := fenceView(t, "10.2.0.2:8443", "[2001:db8::2]:443", "two.example.:443", "10.9.0.9:80")
	tree1, tree2 := one.Tree.Tree, two.Tree.Tree
	fence := newTreeFence(&xrayconfig.RouteRealms{Trees: []realmdir.View{one, two}}, map[realm.TreeID]bool{tree1: true, tree2: true})
	for _, c := range []struct {
		tree    realm.TreeID
		host    string
		refused bool
	}{
		{tree1, "10.2.0.2", true}, {tree1, "::ffff:10.2.0.2", true}, {tree1, "2001:db8::2", true},
		{tree1, "TWO.example", true}, {tree1, "two.example.", true}, {tree1, "10.9.0.9", true},
		{tree1, "10.1.0.2", false}, {tree1, "one.example", false}, {tree1, "8.8.8.8", false}, {tree1, "three.example", false},
		{tree2, "10.1.0.2", true}, {tree2, "one.example", true}, {tree2, "10.9.0.9", true},
		{tree2, "10.2.0.2", false}, {tree2, "two.example", false},
	} {
		if got := fence.refusesHost(c.tree, c.host); got != c.refused {
			t.Errorf("tree %s host %s refused = %v, want %v", c.tree, c.host, got, c.refused)
		}
		if address, err := netip.ParseAddr(c.host); err == nil && fence.refusesAddress(c.tree, address) != c.refused {
			t.Errorf("tree %s address %s refused = %v, want %v", c.tree, c.host, !c.refused, c.refused)
		}
	}

	// A tree with accounts but no view hides its hosts: every other tree's
	// flows are refused, its own still go by the hosts that are known.
	blind := realm.TreeID("realm-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	fence = newTreeFence(&xrayconfig.RouteRealms{Trees: []realmdir.View{one}}, map[realm.TreeID]bool{tree1: true, blind: true})
	if !fence.refusesHost(tree1, "8.8.8.8") || !fence.refusesAddress(tree1, netip.MustParseAddr("8.8.8.8")) {
		t.Error("a flow was let out while another tree's hosts are unknown")
	}
	if fence.refusesHost(blind, "8.8.8.8") || !fence.refusesHost(blind, "10.1.0.2") {
		t.Error("the blind tree's own flows do not follow the known hosts")
	}

	// A single tree, or none, refuses nothing of its own.
	fence = newTreeFence(&xrayconfig.RouteRealms{Trees: []realmdir.View{one}}, map[realm.TreeID]bool{tree1: true})
	if fence.refusesHost(tree1, "10.1.0.2") || fence.refusesHost(tree1, "8.8.8.8") {
		t.Error("a node in one tree fenced its own tree")
	}
	var none *treeFence
	if none.refusesHost(tree1, "10.2.0.2") || none.refusesAddress(tree1, netip.MustParseAddr("10.2.0.2")) {
		t.Error("a nil fence refused a flow")
	}
}
