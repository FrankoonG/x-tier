package traversalquic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/traversal"
	quic "github.com/apernet/quic-go"
)

const MaxStreams = 64

type Endpoint struct {
	packet                      *traversal.PacketLease
	transport                   *quic.Transport
	listener                    *quic.Listener
	connection                  *quic.Conn
	config                      Config
	ctx                         context.Context
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	closing                     bool
	streams                     map[*Carrier]struct{}
	pending                     int
	ops, observers              sync.WaitGroup
	once                        sync.Once
	done                        chan struct{}
	stopAuthority, stopLifetime func() bool
}
type Carrier struct {
	endpoint    *Endpoint
	stream      *quic.Stream
	mu          sync.Mutex
	closing     bool
	ops         sync.WaitGroup
	once        sync.Once
	done        chan struct{}
	ownEndpoint bool
}

func DialEndpoint(ctx context.Context, packet *traversal.PacketLease, config Config) (*Endpoint, error) {
	return newEndpoint(ctx, packet, config, false)
}
func AcceptEndpoint(ctx context.Context, packet *traversal.PacketLease, config Config) (*Endpoint, error) {
	return newEndpoint(ctx, packet, config, true)
}
func newEndpoint(parent context.Context, packet *traversal.PacketLease, config Config, server bool) (result *Endpoint, resultErr error) {
	if parent == nil || packet == nil {
		return nil, ErrIdentity
	}
	if err := packet.Current(); err != nil {
		_ = packet.Close()
		return nil, err
	}
	if config.Peer.valid && (config.Peer.certificate != sha256.Sum256(config.PeerCertificate) || config.Deadline.After(config.Peer.expires)) {
		_ = packet.Close()
		return nil, ErrIdentity
	}
	lifetime, cancel := context.WithDeadline(parent, config.Deadline)
	e := &Endpoint{packet: packet, transport: &quic.Transport{Conn: packet}, config: config, ctx: lifetime, cancel: cancel, done: make(chan struct{}), streams: map[*Carrier]struct{}{}}
	defer func() {
		if resultErr != nil {
			_ = e.Close()
		}
	}()
	secure, err := tlsConfig(lifetime, config)
	if err != nil {
		return nil, err
	}
	var accepted atomic.Bool
	e.transport.DisableVersionNegotiationPackets = true
	e.transport.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
		if info.RemoteAddr.String() != packet.RemoteAddr().String() || !accepted.CompareAndSwap(false, true) {
			return nil, ErrIdentity
		}
		return ctx, nil
	}
	handshake, stop := context.WithTimeout(lifetime, 5*time.Second)
	defer stop()
	qcfg := &quic.Config{HandshakeIdleTimeout: 2 * time.Second, MaxIdleTimeout: 15 * time.Second, InitialStreamReceiveWindow: 32 << 10, MaxStreamReceiveWindow: 256 << 10, InitialConnectionReceiveWindow: 32 << 10, MaxConnectionReceiveWindow: 1 << 20, MaxIncomingStreams: MaxStreams, MaxIncomingUniStreams: -1, InitialPacketSize: 1200, DisablePathMTUDiscovery: true, Allow0RTT: false, EnableDatagrams: false}
	if server {
		e.listener, err = e.transport.Listen(secure, qcfg)
		if err == nil {
			e.connection, err = e.listener.Accept(handshake)
		}
	} else {
		e.connection, err = e.transport.Dial(handshake, packet.RemoteAddr(), secure, qcfg)
	}
	if err != nil {
		return nil, err
	}
	if err := config.Authorize(handshake); err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.stopAuthority = context.AfterFunc(config.Revocation, e.beginClose)
	e.stopLifetime = context.AfterFunc(lifetime, e.beginClose)
	e.observers.Add(1)
	go func() {
		defer e.observers.Done()
		select {
		case <-packet.Done():
		case <-e.connection.Context().Done():
		case <-lifetime.Done():
		}
		e.beginClose()
	}()
	e.mu.Unlock()
	return e, nil
}
func (e *Endpoint) Current() error {
	if e == nil || e.ctx.Err() != nil || e.config.Revocation.Err() != nil {
		return ErrClosed
	}
	if err := e.packet.Current(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, time.Second)
	defer cancel()
	return e.config.Authorize(ctx)
}
func (e *Endpoint) open(ctx context.Context, server bool) (carrier *Carrier, resultErr error) {
	if ctx == nil {
		return nil, ErrClosed
	}
	e.mu.Lock()
	if e.closing || len(e.streams)+e.pending >= MaxStreams {
		e.mu.Unlock()
		return nil, traversal.ErrCapacity
	}
	e.pending++
	e.ops.Add(1)
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.pending--; e.mu.Unlock(); e.ops.Done() }()
	if err := e.Current(); err != nil {
		return nil, err
	}
	handshake, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(e.ctx, cancel)
	defer stop()
	var stream *quic.Stream
	var err error
	if server {
		stream, err = e.connection.AcceptStream(handshake)
	} else {
		stream, err = e.connection.OpenStreamSync(handshake)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			stream.CancelRead(1)
			stream.CancelWrite(1)
		}
	}()
	deadline, _ := handshake.Deadline()
	_ = stream.SetDeadline(deadline)
	preface := append([]byte("XTQUIC01"), e.config.TicketDigest[:]...)
	if server {
		peer := make([]byte, len(preface))
		if _, err := io.ReadFull(stream, peer); err != nil || !bytes.Equal(peer, preface) {
			return nil, ErrIdentity
		}
		if err := e.Current(); err != nil {
			return nil, err
		}
		if _, err := stream.Write([]byte("XTREADY1")); err != nil {
			return nil, err
		}
	} else {
		if _, err := stream.Write(preface); err != nil {
			return nil, err
		}
		var ack [8]byte
		if _, err := io.ReadFull(stream, ack[:]); err != nil || string(ack[:]) != "XTREADY1" {
			return nil, ErrIdentity
		}
	}
	if err := e.Current(); err != nil {
		return nil, err
	}
	if handshake.Err() != nil {
		return nil, handshake.Err()
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	carrier = &Carrier{endpoint: e, stream: stream, done: make(chan struct{})}
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return nil, ErrClosed
	}
	e.streams[carrier] = struct{}{}
	e.mu.Unlock()
	return carrier, nil
}
func (e *Endpoint) DialStream(ctx context.Context) (*Carrier, error)   { return e.open(ctx, false) }
func (e *Endpoint) AcceptStream(ctx context.Context) (*Carrier, error) { return e.open(ctx, true) }
func (e *Endpoint) AcceptVerified(ctx context.Context) (*VerifiedCarrier, error) {
	if !e.config.Peer.valid {
		return nil, ErrIdentity
	}
	stream, err := e.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &VerifiedCarrier{Carrier: stream, peer: e.config.Peer}, nil
}
func (e *Endpoint) Done() <-chan struct{}             { return e.done }
func (e *Endpoint) AuthorityContext() context.Context { return e.ctx }
func (e *Endpoint) Generation() string                { return e.packet.Generation() }
func (e *Endpoint) beginClose() {
	e.once.Do(func() {
		e.mu.Lock()
		e.closing = true
		streams := make([]*Carrier, 0, len(e.streams))
		for stream := range e.streams {
			streams = append(streams, stream)
		}
		e.mu.Unlock()
		e.cancel()
		go func() {
			for _, stream := range streams {
				stream.beginClose()
			}
			if e.connection != nil {
				_ = e.connection.CloseWithError(0, "closed")
			}
			_ = e.packet.Close()
			if e.listener != nil {
				_ = e.listener.Close()
			}
			_ = e.transport.Close()
			e.ops.Wait()
			for _, stream := range streams {
				<-stream.done
			}
			e.observers.Wait()
			if e.stopAuthority != nil {
				e.stopAuthority()
			}
			if e.stopLifetime != nil {
				e.stopLifetime()
			}
			close(e.done)
		}()
	})
}
func (e *Endpoint) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return e.CloseContext(ctx)
}
func (e *Endpoint) CloseContext(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		return ErrClosed
	}
	e.beginClose()
	select {
	case <-e.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func Dial(ctx context.Context, packet *traversal.PacketLease, config Config) (*Carrier, error) {
	e, err := DialEndpoint(ctx, packet, config)
	if err != nil {
		return nil, err
	}
	c, err := e.DialStream(ctx)
	if err != nil {
		_ = e.Close()
		return nil, err
	}
	c.ownEndpoint = true
	return c, nil
}
func Accept(ctx context.Context, packet *traversal.PacketLease, config Config) (*Carrier, error) {
	e, err := AcceptEndpoint(ctx, packet, config)
	if err != nil {
		return nil, err
	}
	c, err := e.AcceptStream(ctx)
	if err != nil {
		_ = e.Close()
		return nil, err
	}
	c.ownEndpoint = true
	return c, nil
}
func (c *Carrier) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return ErrClosed
	}
	c.ops.Add(1)
	return nil
}
func (c *Carrier) Current() error {
	if c == nil || c.endpoint == nil {
		return ErrClosed
	}
	c.mu.Lock()
	closed := c.closing
	c.mu.Unlock()
	if closed {
		return ErrClosed
	}
	return c.endpoint.Current()
}
func (c *Carrier) Read(buffer []byte) (int, error) {
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.ops.Done()
	if err := c.Current(); err != nil {
		c.beginClose()
		return 0, err
	}
	temporary := make([]byte, min(len(buffer), 32<<10))
	n, err := c.stream.Read(temporary)
	if current := c.Current(); current != nil {
		clear(temporary)
		c.beginClose()
		return 0, current
	}
	copy(buffer, temporary[:n])
	clear(temporary)
	return n, err
}
func (c *Carrier) Write(buffer []byte) (int, error) {
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.ops.Done()
	if err := c.Current(); err != nil {
		c.beginClose()
		return 0, err
	}
	return c.stream.Write(buffer)
}
func (c *Carrier) CloseWrite() error {
	if err := c.begin(); err != nil {
		return err
	}
	defer c.ops.Done()
	if err := c.Current(); err != nil {
		return err
	}
	return c.stream.Close()
}
func (c *Carrier) LocalAddr() net.Addr                { return c.endpoint.packet.LocalAddr() }
func (c *Carrier) RemoteAddr() net.Addr               { return c.endpoint.packet.RemoteAddr() }
func (c *Carrier) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *Carrier) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *Carrier) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
func (c *Carrier) Generation() string                 { return c.endpoint.packet.Generation() }
func (c *Carrier) Done() <-chan struct{}              { return c.done }
func (c *Carrier) beginClose() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closing = true
		c.mu.Unlock()
		c.stream.CancelRead(0)
		c.stream.CancelWrite(0)
		go func() {
			c.ops.Wait()
			c.endpoint.mu.Lock()
			delete(c.endpoint.streams, c)
			c.endpoint.mu.Unlock()
			close(c.done)
		}()
	})
}
func (c *Carrier) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.CloseContext(ctx)
}
func (c *Carrier) CloseContext(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		return ErrClosed
	}
	c.beginClose()
	var err error
	select {
	case <-c.done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if c.ownEndpoint {
		err = errors.Join(err, c.endpoint.CloseContext(ctx))
	}
	return err
}
