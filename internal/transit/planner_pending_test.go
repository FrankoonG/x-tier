package transit

import (
	"context"
	"errors"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/route"
)

// A transit node that restarted publishes its card before its transit
// service counts any capacity. A target nested through it in that window
// gets the mapping 13 §4.2 prefers as soon as the capacity is there, not
// after DirectRetry (15 transit/mapping-cleanup: A stayed nested after
// r1's restart).
func TestPlannerAsksAgainSoonForAMappingStillStarting(t *testing.T) {
	f := newPlanFixture(t)
	r1 := &f.members[f.p][len(f.members[f.p])-4]
	if r1.Node != f.relays[0] {
		t.Fatal("fixture: r1 is not where it was expected")
	}
	r1.Presence.MappingCapacity = 0
	f.allow("direct r", "mapped r1@", "nested r1>")
	if got := f.realise(f.tn); got.Shape != route.ShapeNested || got.Relay != route.NodeID(f.relays[0]) {
		t.Fatalf("realisation while r1 has no capacity: %+v", got)
	}
	if _, mapped := f.log(); len(mapped) != 0 {
		t.Fatalf("a relay without capacity was asked to map: %v", mapped)
	}
	r1.Presence.MappingCapacity = 4
	f.advance(MappingPendingRetry)
	if got := f.current(f.tn); got.Shape != route.ShapeMapped || got.Relay != route.NodeID(f.relays[0]) {
		t.Fatalf("realisation once r1 has capacity: %+v", got)
	}
}

// The same holds for a relay that did not answer the mapping request.
func TestPlannerAsksAgainSoonForAMappingNotAnswered(t *testing.T) {
	f := newPlanFixture(t)
	silent := true
	f.planner.cfg.Mapper = MapperFunc(func(ctx context.Context, tree realm.TreeID, relay identity.NodeID, target MapTarget) (string, error) {
		if silent {
			return "", errors.New("no answer")
		}
		return f.mapPort(ctx, tree, relay, target)
	})
	f.allow("direct r", "mapped r1@", "nested r1>")
	if got := f.realise(f.tn); got.Shape != route.ShapeNested {
		t.Fatalf("realisation while r1 does not answer: %+v", got)
	}
	silent = false
	// While it stays silent the wait doubles; it answers on the next try.
	f.advance(MappingPendingRetry)
	if got := f.current(f.tn); got.Shape != route.ShapeMapped {
		t.Fatalf("realisation once r1 answers: %+v", got)
	}
}

// A relay whose card offers no port mapping at all is not asked again
// before DirectRetry.
func TestPlannerDoesNotAskAgainARelayThatOffersNoMapping(t *testing.T) {
	f := newPlanFixture(t)
	r1 := &f.members[f.p][len(f.members[f.p])-4]
	r1.Profile.Transit.PortMapping = false
	f.allow("direct r", "nested r1>")
	if got := f.realise(f.tn); got.Shape != route.ShapeNested {
		t.Fatalf("realisation: %+v", got)
	}
	f.planner.mu.Lock()
	due := f.planner.targets[targetKey{tree: f.tree(), node: route.NodeID(f.tn)}].due
	f.planner.mu.Unlock()
	if due.Sub(f.now) < DirectRetry {
		t.Fatalf("evaluated again after %v, before DirectRetry", due.Sub(f.now))
	}
}
