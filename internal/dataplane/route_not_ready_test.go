package dataplane

import (
	"context"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// A route with no path, or one the transit planner has not decided, refuses
// a session at once and gives its pin back (15 transit/no-path: an explicit
// failure, not Rendr's NoPathGrace through a dropping outbound).
func TestRouteThatIsNotReadyRefusesASessionAtOnce(t *testing.T) {
	for _, state := range []string{xrayconfig.RouteStateUnavailable, xrayconfig.RouteStateWaitingForTransit} {
		released := 0
		p := &Plane{}
		carrier, err := p.routeCarrierLocked(context.Background(), nil, xrayconfig.DirectRouteBinding{ID: "to-t", State: state}, "tcp", nil, func() error { released++; return nil })
		if !errors.Is(err, ErrRouteNotReady) || carrier != nil {
			t.Fatalf("%s: carrier %v, error %v", state, carrier, err)
		}
		if released != 1 {
			t.Fatalf("%s: released %d times, want 1", state, released)
		}
	}
}
