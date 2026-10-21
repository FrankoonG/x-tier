package xraytun

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/session"
	upstream "github.com/xtls/xray-core/proxy/tun"
)

func TestManagedTUNRequiresExplicitOwnedNetworkSettings(t *testing.T) {
	for _, variant := range []string{"valid", "name", "mtu", "routes", "global-dialer", "dns", "gateway"} {
		t.Run(variant, func(t *testing.T) {
			c := &upstream.Config{Name: "xtier-test", MTU: 1500, Gateway: []string{"10.99.0.1/32"}}
			switch variant {
			case "name":
				c.Name = "bad/name"
			case "mtu":
				c.MTU = 500
			case "routes":
				c.AutoSystemRoutingTable = []string{"0.0.0.0/0"}
			case "global-dialer":
				c.AutoOutboundsInterface = "auto"
			case "dns":
				c.DNS = []string{"10.99.0.1"}
			case "gateway":
				c.Gateway = []string{"0.0.0.0/0"}
			}
			_, err := Wrap(c)
			if (err == nil) != (variant == "valid") {
				t.Fatal("wrong managed TUN shape result", err)
			}
		})
	}
}
func TestMissingTUNAdministratorAttacherFailsBeforeDeviceCreation(t *testing.T) {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "managed-tun"})
	if _, err := New(ctx, &upstream.Config{Name: "xtier-test", MTU: 1500}); err != ErrConfiguration {
		t.Fatal("missing attacher attempted native device", err)
	}
}
