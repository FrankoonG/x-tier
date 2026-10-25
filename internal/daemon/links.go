package daemon

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/route"
)

// Link sampling (16 §3.3, §4.7; 15 egress/unavailable-visible): how this
// node currently reaches each realm member it can see, measured by opening
// a TCP connection to the member's published stream inbound addresses in
// the order a route tries them (13 §4.2: public before private): the link
// is up when any of them answers. A member with a public card and a private
// one publishes both, and a node that only reaches the public one must not
// read the member as down because the private one sorts first. The
// directory alone cannot say it: presence lasts five minutes and directory
// changes never recompile routes (12 §6.1), so a stopped exit would look
// usable for minutes. A sample carries no credential and never authenticates;
// it only says whether the inbound answers and how fast.
//
// A member that comes into view is sampled at once rather than at the next
// round: until its first sample its link is unobserved, and a realm that
// has just formed would otherwise read unobserved for up to a whole round.
// The check is the realm service's route generation, which changes when a
// member or its inbounds do, so the view is listed again only then.
const (
	linkSampleInterval = 20 * time.Second
	linkNewTargetPoll  = 2 * time.Second
	linkSampleTimeout  = 5 * time.Second
	// linkSampleLimit bounds the members sampled per round, and
	// linkSampleParallel the members sampled at once.
	linkSampleLimit    = 256
	linkSampleParallel = 8
	// linkAddressLimit bounds the addresses of one member a sample dials,
	// all at once.
	linkAddressLimit = 8
)

// Route health words (route explain, lane_health).
const (
	linkReachable   = "reachable"
	linkUnreachable = "unreachable"
	linkUnobserved  = "unobserved"
)

type linkSample struct {
	healthy bool
	latency time.Duration
	at      time.Time
}

type linkSamples struct {
	mu      sync.Mutex
	samples map[identity.NodeID]linkSample
	// generation moves whenever the set of members the samples did not
	// reach changes; changed, when set, is called then (without the lock).
	// An automatic via-forward hand-off passes over unreached members
	// (13 §8.1), so the set is a route input.
	generation uint64
	changed    func()
}

func (l *linkSamples) set(samples map[identity.NodeID]linkSample) {
	l.mu.Lock()
	before := l.unreachableLocked()
	l.samples = samples
	l.noteLocked(before)
}

// merge adds samples to the current round's, keeping the others.
func (l *linkSamples) merge(samples map[identity.NodeID]linkSample) {
	l.mu.Lock()
	before := l.unreachableLocked()
	if l.samples == nil {
		l.samples = make(map[identity.NodeID]linkSample, len(samples))
	}
	for node, sample := range samples {
		l.samples[node] = sample
	}
	l.noteLocked(before)
}

// noteLocked moves the generation when the unreached set differs from
// before, unlocks, and then tells changed.
func (l *linkSamples) noteLocked(before map[identity.NodeID]bool) {
	moved := !maps.Equal(before, l.unreachableLocked())
	if moved {
		l.generation++
	}
	changed := l.changed
	l.mu.Unlock()
	if moved && changed != nil {
		changed()
	}
}

func (l *linkSamples) unreachableLocked() map[identity.NodeID]bool {
	out := map[identity.NodeID]bool{}
	for node, sample := range l.samples {
		if !sample.healthy {
			out[node] = true
		}
	}
	return out
}

// unreachable is the members the last samples did not reach, and the
// generation of that set.
func (l *linkSamples) unreachable() (map[identity.NodeID]bool, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unreachableLocked(), l.generation
}

func (l *linkSamples) setChanged(changed func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changed = changed
}

// unsampled is the targets without a sample.
func (l *linkSamples) unsampled(targets []linkTarget) []linkTarget {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []linkTarget
	for _, target := range targets {
		if _, ok := l.samples[target.node]; !ok {
			out = append(out, target)
		}
	}
	return out
}

func (l *linkSamples) get(node identity.NodeID) (linkSample, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sample, ok := l.samples[node]
	return sample, ok
}

func (l *linkSamples) all() map[identity.NodeID]linkSample {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[identity.NodeID]linkSample, len(l.samples))
	for node, sample := range l.samples {
		out[node] = sample
	}
	return out
}

// linkTarget is one member and the addresses its link is sampled at, in
// the order a route would try them.
type linkTarget struct {
	node      identity.NodeID
	addresses []string
}

// linkTargets lists every other member in view with a dialable stream
// inbound, once, in view order, at most linkSampleLimit of them.
func linkTargets(self identity.NodeID, views []realmdir.View) []linkTarget {
	seen := map[identity.NodeID]bool{self: true}
	var out []linkTarget
	for _, view := range views {
		for _, r := range view.Realms {
			for _, member := range r.Members {
				if seen[member.Node] || len(out) >= linkSampleLimit {
					continue
				}
				if addresses := linkAddresses(member.Inbounds); len(addresses) > 0 {
					seen[member.Node] = true
					out = append(out, linkTarget{node: member.Node, addresses: addresses})
				}
			}
		}
	}
	return out
}

// linkAddresses are the published addresses a TCP connection can test:
// those of stream inbounds (not Hysteria 2's QUIC) under the client dial
// rule, public addresses before private ones and otherwise in published
// order (route.Candidates orders a hop's addresses the same way), at most
// linkAddressLimit. A sample is never sent to a loopback or link-local
// address, which the rule allows for isolated plaintext test endpoints: a
// member could otherwise make this node probe its own local services every
// interval.
func linkAddresses(inbounds []realmdir.InboundLocator) []string {
	var public, private []string
	seen := map[string]bool{}
	for _, inbound := range inbounds {
		if !inbound.Network.Stream || inbound.Transport.Type == "quic" {
			continue
		}
		for _, locator := range inbound.Locators {
			if seen[locator.Address] || realmsync.DialableAddress(inbound, locator.Address) != nil {
				continue
			}
			if host, _, err := net.SplitHostPort(locator.Address); err == nil {
				if ip, err := netip.ParseAddr(host); err == nil && (ip.Unmap().IsLoopback() || ip.Unmap().IsLinkLocalUnicast()) {
					continue
				}
			}
			seen[locator.Address] = true
			if route.PublicAddress(locator.Address) {
				public = append(public, locator.Address)
			} else {
				private = append(private, locator.Address)
			}
		}
	}
	out := append(public, private...)
	if len(out) > linkAddressLimit {
		out = out[:linkAddressLimit]
	}
	return out
}

// sampleLinks measures every target once, linkSampleParallel targets at a
// time.
func sampleLinks(ctx context.Context, targets []linkTarget, dial func(context.Context, string) (net.Conn, error), now func() time.Time) map[identity.NodeID]linkSample {
	out := make(map[identity.NodeID]linkSample, len(targets))
	var mu sync.Mutex
	limit := make(chan struct{}, linkSampleParallel)
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		limit <- struct{}{}
		go func(target linkTarget) {
			defer wg.Done()
			defer func() { <-limit }()
			sample, ok := sampleLink(ctx, target, dial, now)
			if !ok {
				return
			}
			mu.Lock()
			out[target.node] = sample
			mu.Unlock()
		}(target)
	}
	wg.Wait()
	return out
}

// sampleLink dials every address of target at once: the link is healthy
// when any answers, with the latency of the first that did. False when ctx
// ended before an answer.
func sampleLink(ctx context.Context, target linkTarget, dial func(context.Context, string) (net.Conn, error), now func() time.Time) (linkSample, bool) {
	attempt, cancel := context.WithTimeout(ctx, linkSampleTimeout)
	defer cancel()
	start := now()
	answers := make(chan error, len(target.addresses))
	for _, address := range target.addresses {
		go func(address string) {
			conn, err := dial(attempt, address)
			if err == nil {
				_ = conn.Close()
			}
			answers <- err
		}(address)
	}
	for range target.addresses {
		if err := <-answers; err == nil {
			at := now()
			return linkSample{healthy: true, latency: at.Sub(start), at: at}, true
		}
	}
	if ctx.Err() != nil {
		return linkSample{}, false
	}
	return linkSample{healthy: false, at: now()}, true
}

func dialLink(ctx context.Context, address string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", address)
}

// linkSampleLoop samples the links while the daemon runs: every member in
// view each round, and a member new to the view as soon as it appears.
// Without a realm service there is nothing to sample and the samples are
// cleared.
func (d *Daemon) linkSampleLoop(ctx context.Context) {
	round := time.NewTicker(linkSampleInterval)
	defer round.Stop()
	poll := time.NewTicker(linkNewTargetPoll)
	defer poll.Stop()
	d.links.setChanged(d.wakeReconcile)
	var service *realmsync.Service
	var generation uint64
	sample := func(all bool) {
		current := d.Realms()
		if current == nil {
			service = nil
			d.links.set(nil)
			return
		}
		if !all && current == service && current.RouteGeneration() == generation {
			return
		}
		service, generation = current, current.RouteGeneration()
		routes := current.RouteRealms()
		targets := linkTargets(routes.Self, routes.Trees)
		if all {
			d.links.set(sampleLinks(ctx, targets, dialLink, time.Now))
			return
		}
		if fresh := d.links.unsampled(targets); len(fresh) > 0 {
			d.links.merge(sampleLinks(ctx, fresh, dialLink, time.Now))
		}
	}
	sample(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-round.C:
			sample(true)
		case <-poll.C:
			sample(false)
		}
	}
}

// RealmLinks implements configops.RealmLinkObserver: every sampled member
// is reached directly (M2 has no mapped, nested or handed-off links yet).
func (d *Daemon) RealmLinks() map[identity.NodeID]configops.LinkView {
	out := map[identity.NodeID]configops.LinkView{}
	for node, sample := range d.links.all() {
		healthy, at := sample.healthy, sample.at.UTC()
		view := configops.LinkView{Shape: "direct", Healthy: &healthy, SampledAt: &at}
		if healthy {
			latency := float64(sample.latency.Microseconds()) / 1000
			view.LatencyMS = &latency
		}
		out[node] = view
	}
	return out
}

// RouteLaneHealth is how this node last reached the entry node of one
// route lane: reachable, unreachable, or unobserved before the first
// sample. A ready route whose entry is unreachable cannot carry.
type RouteLaneHealth struct {
	Lane      string          `json:"lane"`
	NodeID    identity.NodeID `json:"node_id"`
	Health    string          `json:"health"`
	SampledAt *time.Time      `json:"sampled_at,omitempty"`
}

// directRouteView is route explain's runtime view: the data plane's route
// status and the health of each lane's entry node.
type directRouteView struct {
	dataplane.DirectRouteStatus
	LaneHealth []RouteLaneHealth `json:"lane_health"`
}

func (d *Daemon) routeView(status dataplane.DirectRouteStatus) directRouteView {
	view := directRouteView{DirectRouteStatus: status, LaneHealth: []RouteLaneHealth{}}
	for _, binding := range status.PublishedBindings {
		for _, lane := range binding.Lanes {
			health := RouteLaneHealth{Lane: lane.ID, NodeID: identity.NodeID(lane.EntryNodeID), Health: linkUnobserved}
			if sample, ok := d.links.get(health.NodeID); ok {
				at := sample.at.UTC()
				health.SampledAt = &at
				health.Health = linkUnreachable
				if sample.healthy {
					health.Health = linkReachable
				}
			}
			view.LaneHealth = append(view.LaneHealth, health)
		}
	}
	return view
}
