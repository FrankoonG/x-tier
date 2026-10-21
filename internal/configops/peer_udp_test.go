package configops

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
)

func TestPeerRemovalAndDirectionRevokeEverySourceNetwork(t *testing.T) {
	for _, udpOnly := range []bool{false, true} {
		cfg := lifecycleConfig()
		udp := cfg.NodeEgressGrants["node-a"]
		udp.Network = "udp"
		cfg.NodeEgressGrants["node-a/udp"] = udp
		if udpOnly {
			delete(cfg.NodeEgressGrants, "node-a")
		}
		if _, err := UpdatePeerDirection(cfg, "A", route.DirectionOutbound, false); err == nil {
			t.Fatal("UDP grant survived loss of inbound direction without explicit revoke")
		}
		changed, err := UpdatePeerDirection(cfg, "A", route.DirectionOutbound, true)
		if err != nil {
			t.Fatal(err)
		}
		if !changed.NodeEgressGrantRevoked || configstore.HasNodeEgressGrants(changed.Config.NodeEgressGrants, "node-a") {
			t.Fatal("direction change left a source network authorized")
		}
		removed, err := RemovePeer(cfg, "A")
		if err != nil {
			t.Fatal(err)
		}
		if !removed.NodeEgressGrantRevoked || configstore.HasNodeEgressGrants(removed.Config.NodeEgressGrants, "node-a") {
			t.Fatal("peer deletion left UDP authority")
		}
		if !configstore.HasNodeEgressGrants(removed.Config.NodeEgressGrants, "node-b") {
			t.Fatal("peer deletion removed another source permission")
		}
		if !configstore.HasNodeEgressGrants(cfg.NodeEgressGrants, "node-a") {
			t.Fatal("pure peer operation mutated input grants")
		}
	}
}
