package rendradapter

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/FrankoonG/rendr/v2"
)

// CarrierBinding is captured before the application session dials. Production
// bindings pin an immutable Xray generation for initial and recovered paths.
// Ownership transfers to DialWithCarrier/DialPacketWithCarrier even on error.
type CarrierBinding struct {
	Dial    func(context.Context) (net.Conn, error)
	Release func() error
	// ExpectedRuntime is a frozen, verified terminal proof expectation. When
	// set, the Rendr session's bound peer InstanceID must agree before any
	// business OPEN is written.
	ExpectedRuntime [16]byte
	// Authority owns the complete logical application flow, across all carrier
	// redials. A permission generation cancellation closes and joins that flow.
	Authority context.Context
	// Groups contain complete independently pinned end-to-end lanes. All leaves
	// must prove the same terminal Runtime before returning factory success.
	// Rendr v2 schedules one flat set of carriers per session, so a group may
	// only contain leaves (see cloneCarrierGroup).
	Name        string
	Strategy    string
	Children    []*CarrierBinding
	PeakTargets []string
}

var (
	// errProbeCarrierRefused keeps Rendr's sessionless probe carriers off
	// X-Tier lanes: every lane dial is a pinned, authority-bound and, for
	// NodeSession lanes, terminal-proven carrier that must belong to exactly
	// one application flow.
	errProbeCarrierRefused = errors.New("rendradapter: probe carriers are not dialled on X-Tier lanes")
	errCarrierNil          = errors.New("rendradapter: carrier factory returned no connection")
)

func carrierRelease(binding *CarrierBinding) func() {
	releases := []func() error{}
	seen := map[*CarrierBinding]bool{}
	pending := []*CarrierBinding{binding}
	for len(pending) > 0 {
		b := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if b == nil || seen[b] {
			continue
		}
		seen[b] = true
		if b.Release != nil {
			releases = append(releases, b.Release)
		}
		pending = append(pending, b.Children...)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for n := len(releases) - 1; n >= 0; n-- {
				_ = releases[n]()
			}
		})
	}
}

// laneGate retires every factory of one logical flow at once: after the flow
// was released (or its authority ended) no lane may dial a new carrier, so a
// late redial can neither outlive the pinned generation nor extend authority.
//
// While the session is still opening, the gate also fails the dial fast once
// every lane has failed, as Rendr v1 did: Rendr v2 would otherwise keep
// redialling until NoPathGrace. After the session opened, lane failures are
// ordinary carrier losses that Rendr recovers from within the session.
type laneGate struct {
	authority context.Context
	retired   atomic.Bool

	mu       sync.Mutex
	opening  bool
	lanes    int
	failed   map[int]bool
	failOpen func(error)
}

func (g *laneGate) laneFailed(index int, err error) {
	g.mu.Lock()
	if !g.opening || g.failOpen == nil {
		g.mu.Unlock()
		return
	}
	g.failed[index] = true
	all := len(g.failed) >= g.lanes
	failOpen := g.failOpen
	g.mu.Unlock()
	if all {
		failOpen(err)
	}
}

func (g *laneGate) laneOpened(index int) {
	g.mu.Lock()
	delete(g.failed, index)
	g.mu.Unlock()
}

// opened ends the opening phase: later lane failures never fail the session.
func (g *laneGate) opened() {
	g.mu.Lock()
	g.opening = false
	g.mu.Unlock()
}

func (g *laneGate) open() bool {
	return g != nil && !g.retired.Load() && g.authority.Err() == nil
}

func (g *laneGate) retire() {
	if g != nil {
		g.retired.Store(true)
	}
}

// laneCarrier turns one frozen leaf into a Rendr stream carrier factory. The
// factory's attempt context is additionally bounded by the flow authority.
func (r *Runtime) laneCarrier(index int, name string, dial func(context.Context) (net.Conn, error), gate *laneGate) rendr.StreamCarrier {
	return rendr.StreamCarrier{
		Name: name,
		// Each X-Tier session owns its carriers: no rendr mux between flows.
		Props: rendr.Props{CheapSubflow: true},
		Dial: func(ctx context.Context) (net.Conn, error) {
			if info, ok := rendr.CarrierDialInfo(ctx); ok && info.Probe {
				return nil, errProbeCarrierRefused
			}
			if !gate.open() || r.closing.Load() {
				return nil, net.ErrClosed
			}
			attempt, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(gate.authority, cancel)
			conn, err := dial(attempt)
			stop()
			cancel()
			if err != nil {
				if conn != nil {
					_ = conn.Close()
				}
				gate.laneFailed(index, err)
				return nil, err
			}
			if conn == nil {
				gate.laneFailed(index, errCarrierNil)
				return nil, errCarrierNil
			}
			if !gate.open() || r.closing.Load() {
				_ = conn.Close()
				return nil, net.ErrClosed
			}
			gate.laneOpened(index)
			return conn, nil
		},
	}
}

func (r *Runtime) defaultLaneDial(peerTag string) (func(context.Context) (net.Conn, error), error) {
	r.dialMu.RLock()
	dialer := r.streamDialer
	r.dialMu.RUnlock()
	if dialer == nil {
		return nil, errors.New("rendradapter: stream dialer unavailable")
	}
	return func(ctx context.Context) (net.Conn, error) { return dialer(ctx, peerTag, carrierTarget) }, nil
}
