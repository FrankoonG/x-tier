package dataplane

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

type laneProbe struct{ opened, closed, failed int }

func (l *laneProbe) LaneOpened()      { l.opened++ }
func (l *laneProbe) LaneClosed()      { l.closed++ }
func (l *laneProbe) LaneFailed(error) { l.failed++ }

// A route lane hands its fate group and the transit planner's observer to
// the rendr leaf it becomes (13 §4.4, §9.4).
func TestRouteLaneCarriesFateGroupAndObserver(t *testing.T) {
	observer := &laneProbe{}
	binding := xrayconfig.DirectRouteBinding{ID: "r", Strategy: "selector", Lanes: []xrayconfig.RouteLane{
		{ID: "auto", OutboundTag: "route-x", FateGroup: "r:0123456789abcdef", Observer: observer},
	}}
	released := false
	group, err := (&Plane{}).routeCarrierLocked(context.Background(), nil, binding, "tcp", nil, func() error { released = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(group.Children) != 1 {
		t.Fatalf("group=%+v", group)
	}
	leaf := group.Children[0]
	if leaf.Name != "auto" || leaf.FateGroup != "r:0123456789abcdef" || leaf.Observer == nil {
		t.Fatalf("leaf=%+v", leaf)
	}
	leaf.Observer.LaneOpened()
	if observer.opened != 1 {
		t.Fatal("the leaf's observer is not the lane's")
	}
	releaseCarrierTree(group)
	if !released {
		t.Fatal("release not called")
	}
	// A lane without a planner has no observer at all.
	binding.Lanes[0].Observer, binding.Lanes[0].FateGroup = nil, ""
	group, err = (&Plane{}).routeCarrierLocked(context.Background(), nil, binding, "tcp", nil, func() error { return nil })
	if err != nil || group.Children[0].Observer != nil || group.Children[0].FateGroup != "" {
		t.Fatalf("leaf=%+v err=%v", group.Children[0], err)
	}
}
