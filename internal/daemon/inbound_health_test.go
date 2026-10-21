package daemon

import (
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"testing"
)

func TestNamedNodeWithoutAdmittedPeersIsIntentionallyUnavailable(t *testing.T) {
	for _, tag := range []string{"xtier-node-vless", "xtier-inbound/node/office"} {
		if !runtimeListenersHealthy([]dataplane.ListenerStatus{{Tag: tag, Required: true, State: "unavailable"}}) {
			t.Fatalf("managed node %s degraded with no admitted peers", tag)
		}
	}
	for _, tag := range []string{"xtier-inbound/user/office", "xtier-inbound/node/", "xtier-inbound/node/invalid/tag"} {
		if runtimeListenersHealthy([]dataplane.ListenerStatus{{Tag: tag, Required: true, State: "unavailable"}}) {
			t.Fatalf("unexpected unavailable listener %s treated as healthy", tag)
		}
	}
}
