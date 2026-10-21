package traversal

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v3"
)

// PacketLease multiplexes authenticated STUN consent and opaque payload on the
// original nominated socket. It never exposes or replaces the raw socket and
// deliberately implements no stream net.Conn Read/Write methods. QUIC or WG
// integrations must accept this PacketConn; adapters demanding a shared native
// UDP socket/OOB or their own ReadFrom loop require a separate reviewed mux.
type PacketLease struct {
	session                     *Session
	mu                          sync.Mutex
	readDeadline, writeDeadline time.Time
	changed                     chan struct{}
}

func (p *PacketLease) LocalAddr() net.Addr { return p.session.socket.LocalAddr() }
func (p *PacketLease) RemoteAddr() net.Addr {
	p.session.mu.Lock()
	defer p.session.mu.Unlock()
	return net.UDPAddrFromAddrPort(p.session.selected)
}
func (p *PacketLease) Generation() string    { return p.session.request.Local.SocketGeneration }
func (p *PacketLease) Semantics() string     { return "unreliable_packet" }
func (p *PacketLease) Close() error          { return p.session.Close() }
func (p *PacketLease) Done() <-chan struct{} { return p.session.Done() }
func (p *PacketLease) Current() error {
	s := p.session
	if s == nil {
		return ErrClosed
	}
	if err := s.manager.options.ValidateSource(s.ctx, s.request.Source); err != nil {
		s.fail("source_generation_changed", ErrStale)
		return ErrStale
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cause != nil {
		return s.cause
	}
	if s.state != Nominated || s.ctx.Err() != nil || s.evidence.Revocation.Err() != nil {
		return ErrClosed
	}
	if time.Since(s.lastConsent) >= 30*time.Second {
		return ErrConsent
	}
	return nil
}
func (p *PacketLease) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline, p.writeDeadline = t, t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}
func (p *PacketLease) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline = t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}
func (p *PacketLease) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.writeDeadline = t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}

type packetTimeout struct{}

func (packetTimeout) Error() string   { return "traversal: packet deadline exceeded" }
func (packetTimeout) Timeout() bool   { return true }
func (packetTimeout) Temporary() bool { return true }
func (p *PacketLease) ReadFrom(buffer []byte) (int, net.Addr, error) {
	for {
		if err := p.Current(); err != nil {
			return 0, nil, err
		}
		p.mu.Lock()
		deadline, changed := p.readDeadline, p.changed
		p.mu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, nil, packetTimeout{}
			}
			timer = time.NewTimer(remaining)
			timeout = timer.C
		}
		select {
		case payload := <-p.session.packets:
			if timer != nil {
				timer.Stop()
			}
			if err := p.Current(); err != nil {
				return 0, nil, err
			}
			if len(buffer) < len(payload) {
				return 0, nil, io.ErrShortBuffer
			}
			return copy(buffer, payload), p.RemoteAddr(), nil
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timeout:
			return 0, nil, packetTimeout{}
		case <-p.session.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, ErrClosed
		}
	}
}
func (p *PacketLease) WriteTo(payload []byte, address net.Addr) (int, error) {
	if err := p.Current(); err != nil {
		return 0, err
	}
	remote, ok := address.(*net.UDPAddr)
	if !ok {
		return 0, ErrInvalid
	}
	s := p.session
	s.mu.Lock()
	selected := s.selected
	s.mu.Unlock()
	if unmapped(remote.AddrPort()) != selected || len(payload) > s.request.Ticket.Budget.MaxPayload || stun.IsMessage(payload) {
		return 0, ErrInvalid
	}
	p.mu.Lock()
	deadline := p.writeDeadline
	p.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, packetTimeout{}
	}
	if err := s.chargeData(len(payload)); err != nil {
		return 0, err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := p.Current(); err != nil {
		return 0, err
	}
	until := minTime(s.request.Ticket.ExpiresAt, time.Now().Add(time.Second))
	if !deadline.IsZero() {
		until = minTime(until, deadline)
	}
	if err := s.socket.SetWriteDeadline(until); err != nil {
		return 0, err
	}
	n, err := s.socket.WriteToUDPAddrPort(payload, selected)
	if err != nil {
		return n, err
	}
	if n != len(payload) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// The caller can explicitly verify a transport consumer's semantic requirement
// without mistaking a UDP nomination for a reliable ordered stream.
func (p *PacketLease) RequireReliableStream(context.Context) error {
	return errors.Join(ErrUnsupported, errors.New("UDP nomination requires a separately authenticated reliable transport"))
}
