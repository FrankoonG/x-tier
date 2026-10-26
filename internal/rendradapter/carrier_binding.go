package rendradapter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// CarrierBinding is captured before the application session dials. Production
// bindings pin an immutable Xray generation for initial and recovered paths.
// Ownership transfers to DialWithCarrier/DialPacketWithCarrier even on error.
type CarrierBinding struct {
	Dial    func(context.Context) (net.Conn, error)
	Release func() error
	// Authority owns the complete logical application flow, across all carrier
	// redials. A permission generation cancellation closes and joins that flow.
	Authority context.Context
	// Groups contain complete independently pinned end-to-end lanes. Rendr v2
	// keeps them on one terminal: a lane that reaches another instance than
	// the session's is refused (instance_mismatch). Rendr v2 schedules one
	// flat set of carriers per session, so a group may only contain leaves
	// (see cloneCarrierGroup).
	Name     string
	Strategy string
	// Terminal names, on the root binding, the node the route ends at as
	// configured, for the flow's observation only (Flows): it is never an
	// authority, and Rendr binds the session to whichever instance answers.
	Terminal string
	Children []*CarrierBinding
	// FateGroup is a leaf's rendr Props.FateGroup: leaves through a common
	// intermediate node fail together (13 §9.4). At most 64 bytes.
	FateGroup string
	// Observer hears a leaf's carriers (13 §4.4): each carrier dialled and
	// closed, and each dial that failed. It must not block.
	Observer LaneObserver
}

// LaneObserver is told what happens to the carriers of one leaf. The
// transit planner implements it (route.LaneObserver) to learn which
// realisations work and which are in use.
type LaneObserver interface {
	LaneOpened()
	LaneClosed()
	LaneFailed(error)
}

var (
	// errProbeCarrierRefused keeps Rendr's sessionless probe carriers off
	// X-Tier lanes: every lane dial is a pinned, authority-bound carrier that
	// must belong to exactly one application flow.
	errProbeCarrierRefused = errors.New("rendradapter: probe carriers are not dialled on X-Tier lanes")
	errCarrierNil          = errors.New("rendradapter: carrier factory returned no connection")
	errCarrierEndedUnread  = errors.New("rendradapter: carrier ended before it carried a byte back")
	errCarrierUnanswered   = errors.New("rendradapter: carrier carried nothing back in time")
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
// A failed dial is reported to the leaf's observer unless the attempt was
// cancelled (the flow ended or rendr abandoned the attempt); a carrier it
// dialled is reported when it opens and again when it closes.
func (r *Runtime) laneCarrier(index int, name, fateGroup string, observer LaneObserver, dial func(context.Context) (net.Conn, error), gate *laneGate) rendr.StreamCarrier {
	failed := func(attempt context.Context, err error) {
		if observer != nil && attempt.Err() == nil {
			observer.LaneFailed(err)
		}
	}
	return rendr.StreamCarrier{
		Name: name,
		// Each X-Tier session owns its carriers: no rendr mux between flows.
		Props: rendr.Props{CheapSubflow: true, FateGroup: fateGroup},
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
			if err != nil {
				if conn != nil {
					_ = conn.Close()
				}
				failed(attempt, err)
				cancel()
				gate.laneFailed(index, err)
				return nil, err
			}
			if conn == nil {
				failed(attempt, errCarrierNil)
				cancel()
				gate.laneFailed(index, errCarrierNil)
				return nil, errCarrierNil
			}
			cancel()
			if !gate.open() || r.closing.Load() {
				_ = conn.Close()
				return nil, net.ErrClosed
			}
			gate.laneOpened(index)
			if observer == nil {
				return conn, nil
			}
			observer.LaneOpened()
			return newObservedConn(conn, observer, func(err error) { gate.laneFailed(index, err) }), nil
		},
	}
}

// observedConn tells its lane's observer once when the carrier closes, and
// once if the carrier ended before it carried a byte back. Xray connects an
// outbound only when the first bytes arrive, so a lane through a dead or cut
// off relay dials without error and then ends unread: that is the lane's
// failure (13 §4.4), and the planner must hear it to move on (15
// fault/relay-kill-*: a new session through the other relay within 30 s).
//
// A relay cut off without a reset (packets dropped) leaves the carrier
// neither answered nor ended until Xray's dial gives up. Rendr's answer
// (OpenAck or JoinAck) is the first thing a carrier carries back, so one
// unanswered after laneAnswerTimeout is reported failed too (the planner's
// trials wait as long, 13 §4.4); the carrier itself is left to Rendr.
type observedConn struct {
	net.Conn
	observer LaneObserver
	failed   func(error)
	once     sync.Once
	received atomic.Bool
	closing  atomic.Bool
	reported atomic.Bool
	timer    *time.Timer
}

// laneAnswerTimeout is how long a carrier may wait for its first byte back
// before its lane is reported failed.
var laneAnswerTimeout = 3 * time.Second

func newObservedConn(conn net.Conn, observer LaneObserver, failed func(error)) *observedConn {
	c := &observedConn{Conn: conn, observer: observer, failed: failed}
	c.timer = time.AfterFunc(laneAnswerTimeout, func() {
		if !c.received.Load() && !c.closing.Load() && c.reported.CompareAndSwap(false, true) {
			c.observer.LaneFailed(errCarrierUnanswered)
		}
	})
	return c
}

func (c *observedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && !c.received.Load() {
		c.received.Store(true)
		c.timer.Stop()
	}
	if err != nil && !c.received.Load() && !c.closing.Load() && c.reported.CompareAndSwap(false, true) {
		c.observer.LaneFailed(fmt.Errorf("%w: %w", errCarrierEndedUnread, err))
		if c.failed != nil {
			c.failed(err)
		}
	}
	return n, err
}

func (c *observedConn) Close() error {
	c.closing.Store(true)
	c.timer.Stop()
	err := c.Conn.Close()
	c.once.Do(c.observer.LaneClosed)
	return err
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
