package forwarding

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

func portString(port uint16) string { return strconv.FormatUint(uint64(port), 10) }

type flowStats struct {
	bytes, packets, dropped atomic.Uint64
	active                  atomic.Int64
}
type streamFlow struct {
	left, right net.Conn
	last        atomic.Int64
}
type packetFlow struct {
	source         netip.AddrPort
	socket         net.Conn
	last           atomic.Int64
	mu             sync.Mutex
	received, sent uint64
}
type userspaceLease struct {
	ctx                                      context.Context
	cancel                                   context.CancelFunc
	spec                                     Spec
	permission                               context.Context
	authorize                                func(context.Context) error
	expires                                  atomic.Int64
	activated                                atomic.Bool
	listener                                 net.Listener
	packet                                   *net.UDPConn
	mu                                       sync.Mutex
	closing                                  bool
	streams                                  map[*streamFlow]struct{}
	packets                                  map[netip.AddrPort]*packetFlow
	wg                                       sync.WaitGroup
	done                                     chan struct{}
	once                                     sync.Once
	stopContext                              func() bool
	stats                                    flowStats
	budgetMu                                 sync.Mutex
	bytesUsed                                uint64
	bytesLimiter, packetLimiter, openLimiter *rate.Limiter
}

func startUserspace(parent context.Context, spec Spec, e Evidence, backend Backend, authorize func(context.Context) error) (resource, error) {
	ctx, cancel := context.WithCancel(parent)
	l := &userspaceLease{ctx: ctx, cancel: cancel, spec: cloneSpec(spec), permission: e.Revocation, authorize: authorize, done: make(chan struct{}), streams: map[*streamFlow]struct{}{}, packets: map[netip.AddrPort]*packetFlow{}}
	l.expires.Store(spec.ExpiresAt.UnixNano())
	burst := int(min(spec.Limits.ByteRate, uint64(1<<30)))
	burst = max(burst, max(32<<10, spec.Limits.MaxDatagram))
	l.bytesLimiter = rate.NewLimiter(rate.Limit(spec.Limits.ByteRate), burst)
	l.packetLimiter = rate.NewLimiter(rate.Limit(spec.Limits.PacketRate), int(spec.Limits.PacketRate))
	l.openLimiter = rate.NewLimiter(rate.Limit(spec.Limits.OpenRate), int(spec.Limits.OpenRate))
	var err error
	if backend == UserspaceStream {
		network := "tcp4"
		if spec.Listen.Addr().Is6() {
			network = "tcp6"
		}
		l.listener, err = (&net.ListenConfig{}).Listen(ctx, network, spec.Listen.String())
	} else {
		network := "udp4"
		if spec.Listen.Addr().Is6() {
			network = "udp6"
		}
		l.packet, err = net.ListenUDP(network, net.UDPAddrFromAddrPort(spec.Listen))
	}
	if err != nil {
		cancel()
		return nil, portReservationError(err, ReasonListenPortInUse)
	}
	l.wg.Add(1)
	if backend == UserspaceStream {
		go l.acceptStreams()
	} else {
		go l.acceptPackets()
	}
	l.stopContext = context.AfterFunc(ctx, l.beginClose)
	return l, nil
}
func (l *userspaceLease) allowed() error {
	if !l.activated.Load() {
		return ErrDenied
	}
	if l.ctx.Err() != nil || l.permission.Err() != nil {
		return ErrDenied
	}
	if time.Now().UnixNano() >= l.expires.Load() {
		return ErrClosed
	}
	return nil
}

func (l *userspaceLease) Activate(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || l.ctx.Err() != nil || l.permission.Err() != nil || time.Now().UnixNano() >= l.expires.Load() {
		return ErrDenied
	}
	l.activated.Store(true)
	return l.allowed()
}
func (l *userspaceLease) deadline(last int64) time.Time {
	return minDeadline(time.Unix(0, l.expires.Load()), time.Unix(0, last).Add(l.spec.Limits.IdleTimeout))
}
func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (l *userspaceLease) matches(source netip.AddrPort) bool {
	return source.IsValid() && l.spec.Ingress.Prefix.Contains(source.Addr().Unmap()) && (l.spec.Ingress.SourcePort == 0 || l.spec.Ingress.SourcePort == source.Port())
}
func (l *userspaceLease) charge(n int, packet bool) error {
	if err := l.allowed(); err != nil {
		return err
	}
	if packet && !l.packetLimiter.Allow() {
		l.stats.dropped.Add(1)
		return ErrCapacity
	}
	l.budgetMu.Lock()
	if uint64(n) > l.spec.Limits.MaxBytes-l.bytesUsed {
		l.budgetMu.Unlock()
		l.cancel()
		return ErrCapacity
	}
	l.bytesUsed += uint64(n)
	l.budgetMu.Unlock()
	l.stats.bytes.Add(uint64(n))
	if packet {
		l.stats.packets.Add(1)
	}
	if packet {
		if !l.bytesLimiter.AllowN(time.Now(), n) {
			l.stats.dropped.Add(1)
			return ErrCapacity
		}
	} else {
		ctx, cancel := context.WithDeadline(l.ctx, time.Unix(0, l.expires.Load()))
		defer cancel()
		if err := l.bytesLimiter.WaitN(ctx, n); err != nil {
			return err
		}
	}
	return l.allowed()
}

func (l *userspaceLease) acceptStreams() {
	defer l.wg.Done()
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			return
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !l.matches(remote.AddrPort()) || l.allowed() != nil || !l.openLimiter.Allow() {
			l.stats.dropped.Add(1)
			_ = conn.Close()
			continue
		}
		flow := &streamFlow{left: conn}
		flow.last.Store(time.Now().UnixNano())
		l.mu.Lock()
		if l.closing || len(l.streams) >= l.spec.Limits.MaxFlows {
			l.mu.Unlock()
			l.stats.dropped.Add(1)
			_ = conn.Close()
			continue
		}
		l.streams[flow] = struct{}{}
		l.stats.active.Add(1)
		l.wg.Add(1)
		l.mu.Unlock()
		go l.serveStream(flow)
	}
}
func (l *userspaceLease) serveStream(flow *streamFlow) {
	defer l.wg.Done()
	defer func() {
		_ = flow.left.Close()
		l.mu.Lock()
		if flow.right != nil {
			_ = flow.right.Close()
		}
		delete(l.streams, flow)
		l.mu.Unlock()
		l.stats.active.Add(-1)
	}()
	ctx, cancel := context.WithTimeout(l.ctx, min(3*time.Second, time.Until(time.Unix(0, l.expires.Load()))))
	defer cancel()
	if err := l.authorize(ctx); err != nil {
		return
	}
	network := "tcp4"
	if l.spec.Target.Addr().Is6() {
		network = "tcp6"
	}
	right, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(l.spec.SourceIP.AsSlice())}, Timeout: 3 * time.Second}).DialContext(ctx, network, l.spec.Target.String())
	if err != nil {
		return
	}
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		_ = right.Close()
		return
	}
	flow.right = right
	l.mu.Unlock()
	touch := func() {
		flow.last.Store(time.Now().UnixNano())
		deadline := l.deadline(flow.last.Load())
		_ = flow.left.SetDeadline(deadline)
		_ = right.SetDeadline(deadline)
	}
	touch()
	finished := make(chan error, 2)
	copyDirection := func(dst, src net.Conn) {
		buffer := make([]byte, 32<<10)
		for {
			n, readErr := src.Read(buffer)
			if n > 0 {
				if err := l.charge(n, false); err != nil {
					finished <- err
					return
				}
				touch()
				if err := writeOpaque(dst, buffer[:n]); err != nil {
					finished <- err
					return
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					if half, ok := dst.(interface{ CloseWrite() error }); ok {
						readErr = half.CloseWrite()
					}
				}
				finished <- readErr
				return
			}
		}
	}
	go copyDirection(right, flow.left)
	go copyDirection(flow.left, right)
	first := <-finished
	if first != nil && !errors.Is(first, io.EOF) {
		_ = flow.left.Close()
		_ = right.Close()
	}
	<-finished
}
func writeOpaque(dst io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := dst.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (l *userspaceLease) acceptPackets() {
	defer l.wg.Done()
	buffer := make([]byte, l.spec.Limits.MaxDatagram+1)
	for {
		n, source, err := l.packet.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		if n > l.spec.Limits.MaxDatagram || !l.matches(source) || l.allowed() != nil {
			l.stats.dropped.Add(1)
			continue
		}
		if err := l.charge(n, true); err != nil {
			continue
		}
		l.mu.Lock()
		flow := l.packets[source]
		l.mu.Unlock()
		if flow == nil {
			if !l.openLimiter.Allow() {
				l.stats.dropped.Add(1)
				continue
			}
			l.mu.Lock()
			full := l.closing || len(l.packets) >= l.spec.Limits.MaxFlows
			l.mu.Unlock()
			if full {
				l.stats.dropped.Add(1)
				continue
			}
			ctx, cancel := context.WithTimeout(l.ctx, min(3*time.Second, time.Until(time.Unix(0, l.expires.Load()))))
			if err := l.authorize(ctx); err != nil {
				cancel()
				l.stats.dropped.Add(1)
				continue
			}
			network := "udp4"
			if l.spec.Target.Addr().Is6() {
				network = "udp6"
			}
			socket, err := (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IP(l.spec.SourceIP.AsSlice())}}).DialContext(ctx, network, l.spec.Target.String())
			cancel()
			if err != nil {
				continue
			}
			flow = &packetFlow{source: source, socket: socket}
			flow.last.Store(time.Now().UnixNano())
			l.mu.Lock()
			if l.closing {
				l.mu.Unlock()
				_ = socket.Close()
				return
			}
			l.packets[source] = flow
			l.stats.active.Add(1)
			l.wg.Add(1)
			l.mu.Unlock()
			go l.readPacketReplies(flow)
		}
		flow.mu.Lock()
		flow.received += uint64(n)
		flow.mu.Unlock()
		flow.last.Store(time.Now().UnixNano())
		_ = flow.socket.SetDeadline(l.deadline(flow.last.Load()))
		if l.allowed() != nil {
			continue
		}
		if written, err := flow.socket.Write(buffer[:n]); err != nil || written != n {
			_ = flow.socket.Close()
		}
	}
}
func (l *userspaceLease) readPacketReplies(flow *packetFlow) {
	defer l.wg.Done()
	defer func() {
		_ = flow.socket.Close()
		l.mu.Lock()
		if l.packets[flow.source] == flow {
			delete(l.packets, flow.source)
		}
		l.mu.Unlock()
		l.stats.active.Add(-1)
	}()
	buffer := make([]byte, l.spec.Limits.MaxDatagram+1)
	for {
		_ = flow.socket.SetReadDeadline(l.deadline(flow.last.Load()))
		n, err := flow.socket.Read(buffer)
		if err != nil {
			return
		}
		if n > l.spec.Limits.MaxDatagram {
			l.stats.dropped.Add(1)
			continue
		}
		flow.mu.Lock()
		allowed := flow.sent+uint64(n) <= flow.received*uint64(l.spec.Limits.AmplificationFactor)
		if allowed {
			flow.sent += uint64(n)
		}
		flow.mu.Unlock()
		if !allowed {
			l.stats.dropped.Add(1)
			continue
		}
		if err := l.charge(n, true); err != nil {
			continue
		}
		flow.last.Store(time.Now().UnixNano())
		_ = l.packet.SetWriteDeadline(minDeadline(time.Unix(0, l.expires.Load()), time.Now().Add(time.Second)))
		if l.allowed() != nil {
			return
		}
		if written, err := l.packet.WriteToUDPAddrPort(buffer[:n], flow.source); err != nil || written != n {
			return
		}
	}
}

func (l *userspaceLease) renew(expires time.Time) {
	l.expires.Store(expires.UnixNano())
	l.mu.Lock()
	defer l.mu.Unlock()
	for flow := range l.streams {
		deadline := l.deadline(flow.last.Load())
		_ = flow.left.SetDeadline(deadline)
		if flow.right != nil {
			_ = flow.right.SetDeadline(deadline)
		}
	}
	for _, flow := range l.packets {
		_ = flow.socket.SetDeadline(l.deadline(flow.last.Load()))
	}
}
func (l *userspaceLease) beginClose() {
	l.once.Do(func() {
		l.mu.Lock()
		l.closing = true
		listener, packet := l.listener, l.packet
		var sockets []net.Conn
		for flow := range l.streams {
			sockets = append(sockets, flow.left)
			if flow.right != nil {
				sockets = append(sockets, flow.right)
			}
		}
		for _, flow := range l.packets {
			sockets = append(sockets, flow.socket)
		}
		l.mu.Unlock()
		if listener != nil {
			_ = listener.Close()
		}
		if packet != nil {
			_ = packet.Close()
		}
		for _, socket := range sockets {
			_ = socket.Close()
		}
		go func() { l.wg.Wait(); close(l.done) }()
	})
}
func (l *userspaceLease) Close(ctx context.Context) error {
	l.cancel()
	l.beginClose()
	select {
	case <-l.done:
		if l.stopContext != nil {
			l.stopContext()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *userspaceLease) Stats() Statistics {
	l.mu.Lock()
	closed := l.closing
	l.mu.Unlock()
	return Statistics{Bytes: l.stats.bytes.Load(), Packets: l.stats.packets.Load(), Dropped: l.stats.dropped.Load(), ActiveFlows: int(l.stats.active.Load()), Available: true, Closed: closed}
}
