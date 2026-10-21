package xraynative

import (
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/xraysocks"
	"github.com/FrankoonG/x-tier/internal/xraytun"
	upstreamsocks "github.com/xtls/xray-core/proxy/socks"
	upstreamtun "github.com/xtls/xray-core/proxy/tun"
)

func TestManagedAdapterSelectionPreservesUpstreamRegistries(t *testing.T) {
	for _, protocol := range []string{"socks", "mixed", "tun"} {
		for _, managed := range []bool{false, true} {
			config := Config{Protocol: protocol, Listen: "127.0.0.1:18080", Tag: "managed-selection", ManagedUsers: managed, Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"alice","pass":"synthetic-secret"}],"udp":true}`)}
			if protocol == "tun" {
				config.Listen = ""
				config.Settings = json.RawMessage(`{"name":"xtier-test","mtu":1500,"gateway":[],"dns":[]}`)
			}
			built, err := Build(config)
			if err != nil {
				t.Fatal(protocol, managed, err)
			}
			message, err := built.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			switch protocol {
			case "socks", "mixed":
				if managed {
					if _, ok := message.(*xraysocks.Config); !ok {
						t.Fatal("managed UDP retained shared-IP upstream server")
					}
				} else if _, ok := message.(*upstreamsocks.ServerConfig); !ok {
					t.Fatal("unmanaged SOCKS registry replaced")
				}
			case "tun":
				if managed {
					if _, ok := message.(*xraytun.Config); !ok {
						t.Fatal("managed TUN not exclusive")
					}
				} else if _, ok := message.(*upstreamtun.Config); !ok {
					t.Fatal("unmanaged TUN registry replaced")
				}
			}
		}
	}
}
