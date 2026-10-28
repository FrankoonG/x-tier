package xraybridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

type packetEgressFunc func(context.Context, UserRequest) (net.PacketConn, error)

func (f packetEgressFunc) DialPacket(ctx context.Context, request UserRequest) (net.PacketConn, error) {
	return f(ctx, request)
}
func (packetEgressFunc) PacketLimit() int                   { return 32767 }
func (packetEgressFunc) DropOversizedPacket(net.PacketConn) {}

type echoPacket struct {
	remote  *net.UDPAddr
	packets chan []byte
	done    chan struct{}
	once    sync.Once
	closed  *atomic.Int64
}

func (p *echoPacket) ReadFrom(dst []byte) (int, net.Addr, error) {
	select {
	case <-p.done:
		return 0, nil, net.ErrClosed
	case packet := <-p.packets:
		return copy(dst, packet), p.remote, nil
	}
}
func (p *echoPacket) WriteTo(packet []byte, address net.Addr) (int, error) {
	if address != nil {
		return 0, errors.New("carrier write received a target address")
	}
	select {
	case <-p.done:
		return 0, net.ErrClosed
	case p.packets <- append([]byte(nil), packet...):
		return len(packet), nil
	}
}
func (p *echoPacket) Close() error                   { p.once.Do(func() { close(p.done); p.closed.Add(1) }); return nil }
func (p *echoPacket) LocalAddr() net.Addr            { return &net.UDPAddr{} }
func (*echoPacket) SetDeadline(time.Time) error      { return nil }
func (*echoPacket) SetReadDeadline(time.Time) error  { return nil }
func (*echoPacket) SetWriteDeadline(time.Time) error { return nil }

func packetHandler(t *testing.T, opened, closed *atomic.Int64) *Handler {
	t.Helper()
	return mustStartHandler(t, Config{Tag: "packet-test", Routes: map[string]RouteKind{"in": RouteUserEgress},
		UserEgress: userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) { return nil, errors.New("unexpected TCP dial") }),
		PacketEgress: packetEgressFunc(func(_ context.Context, request UserRequest) (net.PacketConn, error) {
			opened.Add(1)
			return &echoPacket{remote: &net.UDPAddr{IP: request.Target.Address.IP(), Port: int(request.Target.Port)}, packets: make(chan []byte, 1), done: make(chan struct{}), closed: closed}, nil
		})})
}

func TestPacketAssociationPreservesDestinationsAndReusesSessions(t *testing.T) {
	var opened, closed atomic.Int64
	handler := packetHandler(t, &opened, &closed)
	link, client := newLinkPair()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 1)), 53)
	second := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 2)), 5353)
	tracker := new(errorTracker)
	done := make(chan struct{})
	go func() { handler.Dispatch(requestContext(ctx, "in", "user", first, tracker), link); close(done) }()
	for index, target := range []xnet.Destination{first, second, first} {
		payload := bytes.Repeat([]byte{byte(index + 1)}, 32767)
		packet := buf.FromBytes(append([]byte(nil), payload...))
		packet.UDP = &target
		if err := client.(buf.Writer).WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			t.Fatal(err)
		}
		replied := make(chan error, 1)
		go func() {
			packets, err := client.(buf.Reader).ReadMultiBuffer()
			defer buf.ReleaseMulti(packets)
			if err == nil && (len(packets) != 1 || packets[0].UDP == nil || *packets[0].UDP != target || !bytes.Equal(packets[0].Bytes(), payload)) {
				err = errors.New("complete reply or source destination lost")
			}
			replied <- err
		}()
		select {
		case err := <-replied:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("packet reply stalled")
		}
	}
	if opened.Load() != 2 {
		t.Fatal("association did not reuse one session per destination")
	}
	cancel()
	waitClosed(t, done, "UDP association")
	if closed.Load() != 2 {
		t.Fatal("association leaked its packet sessions")
	}
}

type packetListReader struct{ packets buf.MultiBuffer }

func (r *packetListReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	packets := r.packets
	r.packets = nil
	return packets, nil
}

func TestPacketAssociationDestinationCapacityClosesEverySession(t *testing.T) {
	var opened, closed atomic.Int64
	handler := packetHandler(t, &opened, &closed)
	reader := new(packetListReader)
	for port := 1; port <= maxPacketDestinations+1; port++ {
		target := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 1)), xnet.Port(port))
		packet := buf.FromBytes([]byte{1})
		packet.UDP = &target
		reader.packets = append(reader.packets, packet)
	}
	tracker := new(errorTracker)
	handler.Dispatch(requestContext(context.Background(), "in", "user", *reader.packets[0].UDP, tracker), &transport.Link{Reader: reader, Writer: buf.Discard})
	if opened.Load() != maxPacketDestinations || closed.Load() != maxPacketDestinations || len(tracker.snapshot()) != 1 {
		t.Fatal("destination limit or cleanup failed")
	}
}

type blockingPacketInput struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *blockingPacketInput) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Read(p)
}

func TestPacketCancellationStopsTUNStyleWrappedReader(t *testing.T) {
	for _, method := range []string{"cancel", "close"} {
		t.Run(method, func(t *testing.T) {
			var opened, closed atomic.Int64
			handler := packetHandler(t, &opened, &closed)
			left, right := net.Pipe()
			defer right.Close()
			input := &blockingPacketInput{Conn: left, started: make(chan struct{})}
			link := &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: &buf.PacketReader{Reader: input}}, Writer: buf.Discard}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 1)), 53)
			done := make(chan struct{})
			go func() {
				handler.Dispatch(requestContext(ctx, "in", "user", target, new(errorTracker)), link)
				close(done)
			}()
			waitClosed(t, input.started, "wrapped packet reader start")
			if method == "cancel" {
				cancel()
			} else {
				stopped := make(chan struct{})
				go func() { _ = handler.Close(); close(stopped) }()
				waitClosed(t, stopped, "handler close")
			}
			waitClosed(t, done, "wrapped packet dispatch")
		})
	}
}

// countingPacketEgress records what reaches each destination's session and
// which session each dropped datagram was reported against.
type countingPacketEgress struct {
	mu      sync.Mutex
	opened  []string
	written map[string][]int
	drops   []string
}

func (e *countingPacketEgress) DialPacket(_ context.Context, request UserRequest) (net.PacketConn, error) {
	key := request.Target.NetAddr()
	e.mu.Lock()
	e.opened = append(e.opened, key)
	e.mu.Unlock()
	return &recordingPacket{egress: e, key: key, done: make(chan struct{})}, nil
}
func (*countingPacketEgress) PacketLimit() int { return 32767 }
func (e *countingPacketEgress) DropOversizedPacket(session net.PacketConn) {
	key := ""
	if session != nil {
		key = session.(*recordingPacket).key
	}
	e.mu.Lock()
	e.drops = append(e.drops, key)
	e.mu.Unlock()
}

type recordingPacket struct {
	egress *countingPacketEgress
	key    string
	done   chan struct{}
	once   sync.Once
}

func (p *recordingPacket) ReadFrom([]byte) (int, net.Addr, error) {
	<-p.done
	return 0, nil, net.ErrClosed
}
func (p *recordingPacket) WriteTo(packet []byte, _ net.Addr) (int, error) {
	p.egress.mu.Lock()
	p.egress.written[p.key] = append(p.egress.written[p.key], len(packet))
	p.egress.mu.Unlock()
	return len(packet), nil
}
func (p *recordingPacket) Close() error                   { p.once.Do(func() { close(p.done) }); return nil }
func (*recordingPacket) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (*recordingPacket) SetDeadline(time.Time) error      { return nil }
func (*recordingPacket) SetReadDeadline(time.Time) error  { return nil }
func (*recordingPacket) SetWriteDeadline(time.Time) error { return nil }

// eofAfterPackets hands its datagrams over in one read, then ends.
type eofAfterPackets struct{ packets buf.MultiBuffer }

func (r *eofAfterPackets) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.packets == nil {
		return nil, io.EOF
	}
	packets := r.packets
	r.packets = nil
	return packets, nil
}

// A user's datagram above the mesh limit is dropped whole and counted
// against its destination's session, or against none when that has no
// session yet (13 §9.6). It opens no session; the datagrams around it reach
// their sessions in order, and the association does not end over it.
func TestPacketAssociationDropsAndCountsOversizedDatagrams(t *testing.T) {
	egress := &countingPacketEgress{written: map[string][]int{}}
	handler := mustStartHandler(t, Config{Tag: "packet-test", Routes: map[string]RouteKind{"in": RouteUserEgress},
		UserEgress:   userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) { return nil, errors.New("unexpected TCP dial") }),
		PacketEgress: egress})
	first := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 1)), 53)
	second := xnet.UDPDestination(xnet.IPAddress(net.IPv4(203, 0, 113, 2)), 5353)
	reader := new(eofAfterPackets)
	for _, datagram := range []struct {
		target xnet.Destination
		size   int
	}{{first, 1}, {first, 32768}, {second, 65000}, {first, 32767}, {second, 5}, {second, 40000}, {first, 0}} {
		packet := buf.FromBytes(make([]byte, datagram.size))
		packet.UDP = &datagram.target
		reader.packets = append(reader.packets, packet)
	}
	tracker := new(errorTracker)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.Dispatch(requestContext(context.Background(), "in", "user", first, tracker), &transport.Link{Reader: reader, Writer: buf.Discard})
	}()
	waitClosed(t, done, "packet dispatch")
	egress.mu.Lock()
	defer egress.mu.Unlock()
	a, b := first.NetAddr(), second.NetAddr()
	if !slices.Equal(egress.written[a], []int{1, 32767, 0}) || !slices.Equal(egress.written[b], []int{5}) {
		t.Fatalf("the sessions received %v, want %s [1 32767 0] and %s [5]", egress.written, a, b)
	}
	if !slices.Equal(egress.opened, []string{a, b}) {
		t.Fatalf("opened sessions %v, want %s then %s: an oversized datagram opens none", egress.opened, a, b)
	}
	if !slices.Equal(egress.drops, []string{a, "", b}) {
		t.Fatalf("drops counted against %q, want %q", egress.drops, []string{a, "", b})
	}
	for _, err := range tracker.snapshot() {
		if strings.Contains(err.Error(), "limit") {
			t.Fatalf("the association ended over an oversized datagram: %v", err)
		}
	}
}
