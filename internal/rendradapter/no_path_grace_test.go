package rendradapter

import (
	"testing"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// A session outlives a 30 s outage (13 §9.5, 15 fault/outage-30s): its
// carrier dies DeadMax into it, and the session waits NoPathGrace from
// there, with room to redial after it. The passive side's retain time
// stays under every tunnel's 60 s idle timeout (xrayconfig.MinCarrierIdle),
// and Rendr takes the value as it is.
func TestSessionsOutliveAThirtySecondOutage(t *testing.T) {
	const outage, deadMax, pingIdle, rejoinBackoffMax = 30 * time.Second, 4 * time.Second, 10 * time.Second, 4 * time.Second
	cfg := runtimeConfig()
	if deadMax+cfg.NoPathGrace < outage+rejoinBackoffMax+5*time.Second {
		t.Fatalf("NoPathGrace %v ends a session before a 30 s outage is over and redialled", cfg.NoPathGrace)
	}
	if retain := cfg.NoPathGrace + pingIdle + deadMax + 5*time.Second; retain >= 60*time.Second {
		t.Fatalf("passive retain %v reaches the tunnels' 60 s idle timeout", retain)
	}
	rt, err := rendr.NewRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if adjusted := rt.Status().ConfigAdjustments; len(adjusted) != 0 {
		t.Fatalf("Rendr adjusted the configuration: %v", adjusted)
	}
}
