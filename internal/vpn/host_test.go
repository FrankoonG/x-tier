package vpn

import (
	"runtime"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/publicerr"
)

func TestHostRefusalOnlyForEnabledIPsecOffLinux(t *testing.T) {
	for _, protocol := range []string{"l2tp", "ikev2", "wireguard", "tun"} {
		for _, enabled := range []bool{false, true} {
			err := HostRefusal(configstore.VPNService{Protocol: protocol, Enabled: enabled})
			want := enabled && (protocol == "l2tp" || protocol == "ikev2") && runtime.GOOS != "linux"
			if (err != nil) != want {
				t.Fatalf("%s enabled=%v: %v", protocol, enabled, err)
			}
			if err != nil && publicerr.Code(err, "") != "vpn.platform_unsupported" {
				t.Fatalf("%s: code %q", protocol, publicerr.Code(err, ""))
			}
		}
	}
}
