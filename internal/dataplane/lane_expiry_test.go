package dataplane

import (
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

type expiringLane struct{ ctx context.Context }

func (expiringLane) LaneOpened()                {}
func (expiringLane) LaneClosed()                {}
func (expiringLane) LaneFailed(error)           {}
func (l expiringLane) Expired() context.Context { return l.ctx }

type plainLane struct{}

func (plainLane) LaneOpened()      {}
func (plainLane) LaneClosed()      {}
func (plainLane) LaneFailed(error) {}

func ended(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(200 * time.Millisecond):
		return false
	}
}

// A flow ends once every lane it may use expired (15 load/rotate-under-load),
// not while one still can carry, and never through a lane without expiry.
func TestFlowAuthorityEndsWhenEveryLaneExpired(t *testing.T) {
	a, endA := context.WithCancel(context.Background())
	b, endB := context.WithCancel(context.Background())
	defer endB()
	lanes := []xrayconfig.RouteLane{{ID: "a", Observer: expiringLane{a}}, {ID: "b", Observer: expiringLane{b}}}
	authority, stop := untilLanesExpire(context.Background(), lanes)
	defer stop()
	endA()
	if ended(authority) {
		t.Fatal("the flow ended while a lane could still carry")
	}
	endB()
	if !ended(authority) {
		t.Fatal("the flow outlived every lane")
	}
	mixed := []xrayconfig.RouteLane{{ID: "a", Observer: expiringLane{a}}, {ID: "p", Observer: plainLane{}}}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	if got, release := untilLanesExpire(parent, mixed); got != parent {
		t.Fatal("a lane without expiry did not keep the flow's own context")
	} else {
		release()
	}
	// A lane already expired when the flow opens ends it at once.
	authority, stop2 := untilLanesExpire(context.Background(), lanes[:1])
	defer stop2()
	if !ended(authority) {
		t.Fatal("a flow on an expired lane did not end")
	}
}
