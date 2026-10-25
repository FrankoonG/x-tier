package daemon

import (
	"hash/fnv"
	"slices"
	"sync"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// An automatic via-forward hand-off passes over a last-layer member the
// link samples did not reach (13 §8.1, route.Options.Unreachable). Only
// those members matter to routes: the members of a realm that is the first
// hop of some node this node may use only via-forward. Every other
// member's reachability stays out of the route inputs, so a sample that
// flips for an ordinary member never recompiles anything.

// handoffHopCache holds the hand-off hop members of the realm service at
// one route generation.
type handoffHopCache struct {
	mu         sync.Mutex
	service    *realmsync.Service
	generation uint64
	hops       map[identity.NodeID]bool
}

// handoffHopsOf lists the members of every realm that is the first-hop
// realm of a via-forward node in views.
func handoffHopsOf(views []realmdir.View) map[identity.NodeID]bool {
	hops := map[identity.NodeID]bool{}
	for _, view := range views {
		evaluator, err := realm.NewEvaluator(view.Tree)
		if err != nil {
			continue
		}
		for _, r := range view.Tree.Realms {
			decision := evaluator.Evaluate(view.Self, r.ID)
			if decision.Tier != realm.TierViaForward {
				continue
			}
			if first, ok := view.Tree.Realm(decision.FirstHopRealm); ok {
				for _, member := range first.Members {
					hops[member] = true
				}
			}
		}
	}
	return hops
}

// handoffHops returns the hand-off hop members of service, recomputed only
// when its route generation moves.
func (d *Daemon) handoffHops(service *realmsync.Service) map[identity.NodeID]bool {
	if service == nil {
		return nil
	}
	generation := service.RouteGeneration()
	d.hops.mu.Lock()
	defer d.hops.mu.Unlock()
	if d.hops.service != service || d.hops.generation != generation || d.hops.hops == nil {
		d.hops.service, d.hops.generation = service, generation
		d.hops.hops = handoffHopsOf(service.RouteRealms().Trees)
	}
	return d.hops.hops
}

// unreachableHops is the hand-off hop members the last link samples did not
// reach, and a digest of that set, part of the realm inputs.
func (d *Daemon) unreachableHops(service *realmsync.Service) (map[identity.NodeID]bool, uint64) {
	hops := d.handoffHops(service)
	unreached, _ := d.links.unreachable()
	out := map[identity.NodeID]bool{}
	for node := range unreached {
		if hops[node] {
			out[node] = true
		}
	}
	return out, digestNodes(out)
}

// digestNodes is a stable digest of a node set; 0 for the empty set.
func digestNodes(nodes map[identity.NodeID]bool) uint64 {
	if len(nodes) == 0 {
		return 0
	}
	sorted := make([]string, 0, len(nodes))
	for node := range nodes {
		sorted = append(sorted, string(node))
	}
	slices.Sort(sorted)
	sum := fnv.New64a()
	for _, node := range sorted {
		_, _ = sum.Write([]byte(node))
		_, _ = sum.Write([]byte{0})
	}
	return sum.Sum64() | 1
}
