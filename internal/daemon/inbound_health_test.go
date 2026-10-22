package daemon

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/dataplane"
)

// A node listener before realm keys exist is reported as waiting for a
// realm, an explicit state; it is no longer hidden as a healthy unavailable
// listener, and any other unavailable required listener degrades runtime.
func TestNodeListenerWaitingForRealmIsExplicit(t *testing.T) {
	for _, tag := range []string{"xtier-node-vless", "xtier-inbound/node/office", "xtier-inbound/both/edge"} {
		if !runtimeListenersHealthy([]dataplane.ListenerStatus{{Tag: tag, State: dataplane.ListenerWaitingForRealm}}) {
			t.Fatalf("node listener %s waiting for a realm degraded runtime", tag)
		}
	}
	for _, tag := range []string{"xtier-node-vless", "xtier-inbound/node/office", "xtier-inbound/user/office"} {
		if runtimeListenersHealthy([]dataplane.ListenerStatus{{Tag: tag, Required: true, State: "unavailable"}}) {
			t.Fatalf("unavailable required listener %s treated as healthy", tag)
		}
	}
}
