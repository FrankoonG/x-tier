package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// Link sampling (16 §3.3, §4.7; 15 egress/unavailable-visible): how this
// node currently reaches each realm member it can see, measured by opening
// a TCP connection to the member's first published stream inbound. The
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
	// linkSampleParallel the connections open at once.
	linkSampleLimit    = 256
	linkSampleParallel = 8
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
}

func (l *linkSamples) set(samples map[identity.NodeID]linkSample) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.samples = samples
}

// merge adds samples to the current round's, keeping the others.
func (l *linkSamples) merge(samples map[identity.NodeID]linkSample) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.samples == nil {
		l.samples = make(map[identity.NodeID]linkSample, len(samples))
	}
	for node, sample := range samples {
		l.samples[node] = sample
	}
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

// linkTarget is one member and the address its link is sampled at.
type linkTarget struct {
	node    identity.NodeID
	address string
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
				if address, ok := linkAddress(member.Inbounds); ok {
					seen[member.Node] = true
					out = append(out, linkTarget{node: member.Node, address: address})
				}
			}
		}
	}
	return out
}

// linkAddress is the first published address a TCP connection can test:
// a stream inbound (not Hysteria 2's QUIC) under the client dial rule. A
// sample is never sent to a loopback or link-local address, which the rule
// allows for isolated plaintext test endpoints: a member could otherwise
// make this node probe its own local services every interval.
func linkAddress(inbounds []realmdir.InboundLocator) (string, bool) {
	for _, inbound := range inbounds {
		if !inbound.Network.Stream || inbound.Transport.Type == "quic" {
			continue
		}
		for _, locator := range inbound.Locators {
			if realmsync.DialableAddress(inbound, locator.Address) != nil {
				continue
			}
			if host, _, err := net.SplitHostPort(locator.Address); err == nil {
				if ip, err := netip.ParseAddr(host); err == nil && (ip.Unmap().IsLoopback() || ip.Unmap().IsLinkLocalUnicast()) {
					continue
				}
			}
			return locator.Address, true
		}
	}
	return "", false
}

// sampleLinks measures every target once, linkSampleParallel at a time.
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
			attempt, cancel := context.WithTimeout(ctx, linkSampleTimeout)
			defer cancel()
			start := now()
			conn, err := dial(attempt, target.address)
			sample := linkSample{healthy: err == nil, at: now()}
			if err == nil {
				sample.latency = sample.at.Sub(start)
				_ = conn.Close()
			}
			if ctx.Err() != nil && errors.Is(err, context.Canceled) {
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
