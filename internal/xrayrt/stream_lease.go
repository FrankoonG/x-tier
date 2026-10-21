package xrayrt

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/FrankoonG/x-tier/internal/streamio"
)

// StreamLease pins one generation for a complete logical session, including
// later carrier reconnects. Every connection gets its own additional lease.
type StreamLease struct {
	manager    *Manager
	generation *generation
	tag        string
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	closed     bool
	once       sync.Once
	closeErr   error
	done       chan struct{}
}

func (m *Manager) PinStream(tag string) (*StreamLease, error) {
	if err := validateDial(context.Background(), tag); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	gen := m.current
	if gen == nil {
		m.mu.Unlock()
		return nil, ErrNoGeneration
	}
	gen.refs++
	m.operations++
	m.mu.Unlock()
	qualified, err := gen.handle.OutboundTag(tag)
	if err != nil || qualified == "" {
		release := m.release(gen)
		m.operationDone()
		return nil, errors.Join(err, release, errors.New("xrayrt: pinned outbound is unavailable"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	lease := &StreamLease{manager: m, generation: gen, tag: qualified, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		err := m.release(gen)
		m.operationDone()
		return nil, errors.Join(ErrClosed, err)
	}
	m.pins[lease] = struct{}{}
	m.mu.Unlock()
	return lease, nil
}

func (r *Runtime) PinStream(tag string) (*StreamLease, error) {
	if r == nil || r.manager == nil {
		return nil, ErrClosed
	}
	return r.manager.PinStream(tag)
}

func (l *StreamLease) Dial(ctx context.Context, address string) (net.Conn, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, ErrClosed
	}
	m := l.manager
	// Factory contexts own only the dial attempt. Rendr cancels its recovery
	// attempt after attach succeeds, whereas Xray uses its dispatch context
	// for the complete stream lifetime. Preserve values and detach the caller
	// cancellation only when returning the connection; the pin and returned
	// connection continue to own cancellation afterward.
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopCaller := context.AfterFunc(ctx, cancel)
	stopLease := context.AfterFunc(l.ctx, cancel)
	cancelAll := func() { stopCaller(); stopLease(); cancel() }
	m.mu.Lock()
	if m.closed || l.generation.removed {
		m.mu.Unlock()
		l.mu.Unlock()
		cancelAll()
		return nil, ErrClosed
	}
	l.generation.refs++
	pending := &pendingDial{cancel: cancelAll}
	m.pending[pending] = struct{}{}
	m.operations++
	m.mu.Unlock()
	l.mu.Unlock()
	releasePending := func() error {
		cancelAll()
		m.mu.Lock()
		delete(m.pending, pending)
		m.mu.Unlock()
		err := m.release(l.generation)
		m.operationDone()
		return err
	}
	if m.dial == nil {
		return nil, errors.Join(errors.New("xrayrt: stream dialer is required"), releasePending())
	}
	connection, err := m.dial(dialCtx, l.tag, "tcp", address)
	if err != nil {
		return nil, errors.Join(err, releasePending())
	}
	if connection == nil {
		return nil, errors.Join(errors.New("xrayrt: pinned dial returned no connection"), releasePending())
	}
	if !stopCaller() || ctx.Err() != nil {
		cancel()
	}
	if err := dialCtx.Err(); err != nil {
		_ = connection.Close()
		return nil, errors.Join(err, releasePending())
	}
	// Only pinned physical carriers use this adapter. dialCtx owns the live
	// connection and is detached from a successful Rendr dial attempt; binding
	// the adapter to the attempt context would kill it immediately after attach.
	deadlines, err := streamio.New(dialCtx, connection, streamio.Options{})
	if err != nil {
		closeErr := connection.Close() // New transfers ownership only on success.
		return nil, errors.Join(err, closeErr, releasePending())
	}
	leased := &leasedConn{Conn: joinedCarrierConn{deadlines}, cancel: cancelAll, done: make(chan struct{})}
	leased.release = func() error { err := m.releaseConnection(leased, l.generation); m.operationDone(); return err }
	l.mu.Lock()
	m.mu.Lock()
	delete(m.pending, pending)
	if m.closed || l.closed || dialCtx.Err() != nil {
		m.mu.Unlock()
		l.mu.Unlock()
		return nil, errors.Join(ErrClosed, leased.Close())
	}
	m.active[leased] = struct{}{}
	m.mu.Unlock()
	l.mu.Unlock()
	return &pinnedCarrierConn{leasedConn: leased, deadlines: deadlines}, nil
}

// The manager's existing background close worker must not release a generation
// after streamio's default Close budget reports incomplete cleanup. Its outer
// CloseNowContext already supplies the caller-facing shutdown budget; the
// generation stays pinned until this join really completes.
type joinedCarrierConn struct{ *streamio.Conn }

func (c joinedCarrierConn) Close() error {
	return c.CloseContext(context.Background())
}

// Preserve the adapter's explicit capability facts through the generation
// lease. Method presence alone is insufficient for fake or unsupported raws.
type pinnedCarrierConn struct {
	*leasedConn
	deadlines *streamio.Conn
}

func (c *pinnedCarrierConn) SupportsHalfClose() bool { return c.deadlines.SupportsHalfClose() }
func (c *pinnedCarrierConn) SupportsReadHalfClose() bool {
	return c.deadlines.SupportsReadHalfClose()
}

func (l *StreamLease) Close() error {
	if l == nil {
		return nil
	}
	l.beginClose()
	<-l.done
	return l.closeErr
}

func (l *StreamLease) beginClose() {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.cancel()
		l.mu.Unlock()
		go func() {
			l.closeErr = l.manager.release(l.generation)
			l.manager.mu.Lock()
			delete(l.manager.pins, l)
			l.manager.mu.Unlock()
			l.manager.operationDone()
			close(l.done)
		}()
	})
}
