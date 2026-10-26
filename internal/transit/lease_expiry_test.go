package transit

import (
	"context"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/route"
)

// mappedLane observes the lane a compile builds for a mapped realisation.
func (f *planFixture) mappedLane(r route.Realisation) route.LaneObserver {
	return f.observe(route.HopPlan{Node: r.Relay, Address: r.Listen, Shape: route.ShapeRelay},
		route.HopPlan{Node: route.NodeID(f.tn), InboundID: r.Inbound, Address: r.Address, Shape: route.ShapeMapped})
}

func expiryOf(t *testing.T, lane route.LaneObserver) context.Context {
	t.Helper()
	e, ok := lane.(route.LaneExpiry)
	if !ok || e.Expired() == nil {
		t.Fatal("a mapped lane has no expiry")
	}
	return e.Expired()
}

// When the relay grants another port for a mapping, the lanes compiled
// with the old port end: the old lease is gone (a relay returns the lease
// it holds for a repeated request, 13 §5.2), and a session pinned to it
// would redial a closed port until Rendr's NoPathGrace runs out (15
// load/rotate-under-load: a realm reset revoked the relay's leases).
func TestPlannerEndsTheLanesOfAPortTheRelayReplaced(t *testing.T) {
	f := newPlanFixture(t)
	f.allow("direct r", "mapped r1@", "nested r")
	first := f.realise(f.tn)
	if first.Shape != route.ShapeMapped {
		t.Fatalf("realisation %+v", first)
	}
	lane := f.mappedLane(first)
	old := expiryOf(t, lane)
	if old.Err() != nil {
		t.Fatal("a lane on the granted port expired")
	}
	lane.LaneFailed(errors.New("refused"))
	f.run()
	second := f.current(f.tn)
	if second.Shape != route.ShapeMapped || second.Listen == first.Listen {
		t.Fatalf("realisation %+v after the failure", second)
	}
	if old.Err() == nil {
		t.Fatal("the lanes of the replaced port did not expire")
	}
	if fresh := expiryOf(t, f.mappedLane(second)); fresh.Err() != nil {
		t.Fatal("a lane on the new port expired")
	}
	// A compile that raced the grant gets no expiry rather than a dead one.
	if e := f.mappedLane(first).(route.LaneExpiry).Expired(); e != nil {
		t.Fatal("a lane on a port the relay replaced got an expiry")
	}
}

// The same port granted again (the lease outlived an outage) ends nothing.
func TestPlannerKeepsTheLanesOfAPortGrantedAgain(t *testing.T) {
	f := newPlanFixture(t)
	f.planner.cfg.Mapper = MapperFunc(func(context.Context, realm.TreeID, identity.NodeID, MapTarget) (string, error) {
		return "198.51.100.10:41000", nil
	})
	f.allow("direct r", "mapped r1@", "nested r")
	first := f.realise(f.tn)
	lane := f.mappedLane(first)
	old := expiryOf(t, lane)
	lane.LaneFailed(errors.New("outage"))
	f.run()
	// The failed trial is remembered for a while, so the target is nested
	// meanwhile; the port itself was not replaced.
	if old.Err() != nil {
		t.Fatal("a lane expired though the relay granted its port again")
	}
}
