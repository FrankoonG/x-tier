package transit

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// The using side lets a mapping lapse before the transit node may reclaim
// it, so a session never takes a mapping that is already gone (13 §5.5, 15
// transit/mapping-cleanup).
func TestAMappingLapsesBeforeItsRelayReclaimsIt(t *testing.T) {
	if MappingIdle+plannerTick >= realmsync.TransitIdleReclaim {
		t.Fatalf("MappingIdle %v (checked every %v) does not end before the relay's reclaim %v", MappingIdle, plannerTick, realmsync.TransitIdleReclaim)
	}
}
