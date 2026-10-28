package userruntime

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type ioClock struct {
	mu          sync.Mutex
	read, write time.Time
	changed     chan struct{}
}

func (c *ioClock) set(read, write bool, t time.Time) {
	c.mu.Lock()
	if read {
		c.read = t
	}
	if write {
		c.write = t
	}
	if c.changed != nil {
		close(c.changed)
	}
	c.changed = make(chan struct{})
	c.mu.Unlock()
}
func (c *ioClock) wait(ctx context.Context, limiter *rate.Limiter, n int, write bool) error {
	reservation := limiter.ReserveN(time.Now(), n)
	if !reservation.OK() {
		return ErrCapacity
	}
	delay := time.NewTimer(reservation.Delay())
	defer delay.Stop()
	accepted := false
	defer func() {
		if !accepted {
			reservation.Cancel()
		}
	}()
	for {
		c.mu.Lock()
		deadline := c.read
		if write {
			deadline = c.write
		}
		if c.changed == nil {
			c.changed = make(chan struct{})
		}
		changed := c.changed
		c.mu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-timeout:
			return os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-delay.C:
			if timer != nil {
				timer.Stop()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			accepted = true
			return nil
		}
	}
}

type meteredConn struct {
	net.Conn
	lease      *Lease
	stop       func() bool
	once       sync.Once
	err        error
	clock      ioClock
	readMu     sync.Mutex
	pending    []byte
	pendingErr error
}

func (l *Lease) WrapConn(raw net.Conn) net.Conn {
	c := &meteredConn{Conn: raw, lease: l}
	ready := make(chan struct{})
	c.stop = context.AfterFunc(l.Context(), func() { <-ready; _ = c.Close() })
	close(ready)
	return c
}
func (c *meteredConn) Close() error {
	c.once.Do(func() {
		if c.stop != nil {
			c.stop()
		}
		c.err = c.Conn.Close()
		_ = c.lease.Close()
	})
	return c.err
}
func (c *meteredConn) SetDeadline(t time.Time) error {
	c.clock.set(true, true, t)
	return c.Conn.SetDeadline(t)
}
func (c *meteredConn) SetReadDeadline(t time.Time) error {
	c.clock.set(true, false, t)
	return c.Conn.SetReadDeadline(t)
}
func (c *meteredConn) SetWriteDeadline(t time.Time) error {
	c.clock.set(false, true, t)
	return c.Conn.SetWriteDeadline(t)
}
func (c *meteredConn) CloseRead() error {
	if half, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return half.CloseRead()
	}
	return errors.New("user runtime: read half-close unavailable")
}
func (c *meteredConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("user runtime: write half-close unavailable")
}
func (c *meteredConn) Write(p []byte) (int, error) {
	if err := c.lease.beginIO(); err != nil {
		return 0, err
	}
	defer c.lease.endIO()
	total := 0
	for len(p) > 0 {
		want := min(len(p), maxIOChunk)
		if err := c.clock.wait(c.lease.Context(), c.lease.policy.upload, want, true); err != nil {
			return total, err
		}
		allowed, err := c.lease.meter(true, want, false)
		if err != nil {
			return total, err
		}
		n, writeErr := c.Conn.Write(p[:allowed])
		if n < 0 || n > allowed {
			return total, ErrLedger
		}
		c.lease.refund(true, allowed-n)
		total += n
		p = p[n:]
		if writeErr != nil {
			return total, writeErr
		}
		if n != allowed {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
func (c *meteredConn) Read(p []byte) (int, error) {
	if err := c.lease.beginIO(); err != nil {
		return 0, err
	}
	defer c.lease.endIO()
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.pending) == 0 {
		buf := make([]byte, min(len(p), maxIOChunk))
		n, err := c.Conn.Read(buf)
		if n < 0 || n > len(buf) {
			return 0, ErrLedger
		}
		if n == 0 {
			return 0, err
		}
		c.pending, c.pendingErr = buf[:n], err
	}
	n := min(len(p), len(c.pending))
	if err := c.clock.wait(c.lease.Context(), c.lease.policy.download, n, false); err != nil {
		return 0, err
	}
	allowed, err := c.lease.meter(false, n, false)
	if err != nil {
		return 0, err
	}
	copy(p, c.pending[:allowed])
	c.pending = c.pending[allowed:]
	if allowed < n {
		return allowed, ErrQuota
	}
	if len(c.pending) == 0 {
		err := c.pendingErr
		c.pendingErr = nil
		return n, err
	}
	return n, nil
}

type meteredPacket struct {
	net.PacketConn
	lease      *Lease
	stop       func() bool
	once       sync.Once
	err        error
	clock      ioClock
	readMu     sync.Mutex
	pending    []byte
	from       net.Addr
	pendingErr error
}

func (l *Lease) WrapPacket(raw net.PacketConn) net.PacketConn {
	c := &meteredPacket{PacketConn: raw, lease: l}
	ready := make(chan struct{})
	c.stop = context.AfterFunc(l.Context(), func() { <-ready; _ = c.Close() })
	close(ready)
	return c
}

// DropOversizedPacket passes on, uncharged, a datagram the bridge dropped
// for exceeding the mesh limit, so the session it wraps can count it on its
// flow (13 §9.6). It reports whether the session counted it.
func (c *meteredPacket) DropOversizedPacket() bool {
	dropper, ok := c.PacketConn.(interface{ DropOversizedPacket() bool })
	return ok && dropper.DropOversizedPacket()
}
func (c *meteredPacket) Close() error {
	c.once.Do(func() {
		if c.stop != nil {
			c.stop()
		}
		c.err = c.PacketConn.Close()
		_ = c.lease.Close()
	})
	return c.err
}
func (c *meteredPacket) SetDeadline(t time.Time) error {
	c.clock.set(true, true, t)
	return c.PacketConn.SetDeadline(t)
}
func (c *meteredPacket) SetReadDeadline(t time.Time) error {
	c.clock.set(true, false, t)
	return c.PacketConn.SetReadDeadline(t)
}
func (c *meteredPacket) SetWriteDeadline(t time.Time) error {
	c.clock.set(false, true, t)
	return c.PacketConn.SetWriteDeadline(t)
}
func (c *meteredPacket) WriteTo(p []byte, to net.Addr) (int, error) {
	if err := c.lease.beginIO(); err != nil {
		return 0, err
	}
	defer c.lease.endIO()
	if len(p) > maxPacket {
		return 0, ErrCapacity
	}
	if len(p) == 0 {
		if c.lease.Context().Err() != nil {
			return 0, ErrDenied
		}
		return c.PacketConn.WriteTo(p, to)
	}
	if err := c.clock.wait(c.lease.Context(), c.lease.policy.upload, len(p), true); err != nil {
		return 0, err
	}
	if _, err := c.lease.meter(true, len(p), true); err != nil {
		return 0, err
	}
	n, writeErr := c.PacketConn.WriteTo(p, to)
	if n < 0 || n > len(p) {
		return 0, ErrLedger
	}
	c.lease.refund(true, len(p)-n)
	return n, writeErr
}
func (c *meteredPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	if err := c.lease.beginIO(); err != nil {
		return 0, nil, err
	}
	defer c.lease.endIO()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.pending == nil {
		buf := make([]byte, maxPacket)
		n, from, err := c.PacketConn.ReadFrom(buf)
		if n < 0 || n > len(buf) {
			return 0, nil, ErrLedger
		}
		if n == 0 {
			return 0, from, err
		}
		c.pending, c.from, c.pendingErr = buf[:n], from, err
	}
	n, from := len(c.pending), c.from
	if n > len(p) {
		return 0, from, io.ErrShortBuffer
	}
	if waitErr := c.clock.wait(c.lease.Context(), c.lease.policy.download, n, false); waitErr != nil {
		return 0, from, waitErr
	}
	if _, meterErr := c.lease.meter(false, n, true); meterErr != nil {
		return 0, from, meterErr
	}
	copy(p, c.pending)
	err := c.pendingErr
	c.pending, c.from, c.pendingErr = nil, nil, nil
	return n, from, err
}
