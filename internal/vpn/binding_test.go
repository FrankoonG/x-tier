package vpn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

func nativeFixture() (configstore.Config, []WireGuardPeer) {
	key := base64.StdEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))
	c := configstore.DefaultConfig()
	c.NodeInbound = []configstore.InboundConfig{{ID: "wg", Protocol: "wireguard", Purpose: "user", Native: &configstore.NativeInbound{Settings: json.RawMessage(`{}`)}}}
	c.VPN = map[string]configstore.VPNService{"wg": {Version: 1, ID: "wg", Enabled: true, Protocol: "wireguard", Users: []configstore.VPNUserBinding{{UserID: "alice", Addresses: []string{"10.99.0.10/32", "10.99.0.11/32"}}}}}
	c.Users = map[string]configstore.User{"alice": {Version: 1, ID: "alice", Username: "alice", Enabled: true, InboundIDs: []string{"wg"}, Credentials: map[string]configstore.UserCredential{"wireguard": {Enabled: true, Kind: "wireguard-key", Secret: key}}}}
	return c, []WireGuardPeer{{PublicKey: key, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.10/32"), netip.MustParsePrefix("10.99.0.11/32")}}}
}
func TestNativeBindingRequiresExactAuthenticatedDeviceInventory(t *testing.T) {
	for _, variant := range []string{"valid", "wrong-key", "broader-allowedips", "missing-prefix", "duplicate-prefix", "extra-peer", "disabled-user"} {
		t.Run(variant, func(t *testing.T) {
			cfg, peers := nativeFixture()
			switch variant {
			case "wrong-key":
				peers[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
			case "broader-allowedips":
				peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.99.0.0/24")
			case "missing-prefix":
				peers[0].AllowedIPs = peers[0].AllowedIPs[:1]
			case "duplicate-prefix":
				peers[0].AllowedIPs[1] = peers[0].AllowedIPs[0]
			case "extra-peer":
				peers = append(peers, peers[0])
			case "disabled-user":
				u := cfg.Users["alice"]
				u.Enabled = false
				cfg.Users["alice"] = u
			}
			binding, err := NewNativeBinding(context.Background(), cfg, "wg", peers, new(userruntime.Manager))
			if variant != "valid" {
				if err == nil {
					_ = binding.Close()
					t.Fatal("accepted mismatched device identity")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer binding.Close()
			id, err := binding.Resolve(netip.MustParseAddr("10.99.0.10"))
			if err != nil || id != "alice" {
				t.Fatal("authenticated peer was not attributed", err)
			}
			if _, err = binding.Resolve(netip.MustParseAddr("10.99.0.12")); err == nil {
				t.Fatal("unassigned source gained authority")
			}
		})
	}
}
func TestNativeBindingIsGenerationBoundAndSnapshotOwned(t *testing.T) {
	cfg, peers := nativeFixture()
	ctx, cancel := context.WithCancel(context.Background())
	binding, err := NewNativeBinding(ctx, cfg, "wg", peers, new(userruntime.Manager))
	if err != nil {
		t.Fatal(err)
	}
	peers[0].AllowedIPs[0] = netip.MustParsePrefix("10.99.0.99/32")
	s := cfg.VPN["wg"]
	s.Users[0].Addresses[0] = "10.99.0.99/32"
	if id, err := binding.Resolve(netip.MustParseAddr("10.99.0.10")); err != nil || id != "alice" {
		t.Fatal("caller mutation changed a live binding")
	}
	if _, err := binding.Resolve(netip.MustParseAddr("10.99.0.99")); err == nil {
		t.Fatal("uninstalled address gained authority")
	}
	cancel()
	if _, err := binding.Resolve(netip.MustParseAddr("10.99.0.10")); err == nil {
		t.Fatal("retired device retained authority")
	}
	_ = binding.Close()
}
