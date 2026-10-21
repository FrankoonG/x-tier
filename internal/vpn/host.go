package vpn

import (
	"runtime"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/publicerr"
)

// HostRefusal refuses enabling an IPsec service on a platform that can never
// run one. Without it the write commits, every later reload fails on the
// service, and the daemon stays degraded for an unrelated change.
func HostRefusal(s configstore.VPNService) error {
	if s.Enabled && (s.Protocol == "l2tp" || s.Protocol == "ikev2") && !hostRunsIPsec {
		return publicerr.Errorf("vpn.platform_unsupported", "%s needs the Linux IPsec/PPP lifecycle; this host runs %s", s.Protocol, runtime.GOOS)
	}
	return nil
}
