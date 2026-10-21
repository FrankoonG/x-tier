package xrayudp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func startedHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New("native-udp-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}
func packetEcho(t *testing.T) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		packet := make([]byte, 65535)
		for {
			n, peer, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			_, _ = socket.WriteTo(packet[:n], peer)
		}
	}()
	return socket
}
func testFlow(t *testing.T, h *Handler, ctx context.Context, target xnet.Destination) (*pipe.Writer, *pipe.Reader, <-chan struct{}) {
	t.Helper()
	input, send := pipe.New()
	receive, output := pipe.New()
	done := make(chan struct{})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	go func() { h.Dispatch(ctx, &transport.Link{Reader: input, Writer: output}); close(done) }()
	t.Cleanup(func() {
		send.Interrupt()
		receive.Interrupt()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("UDP dispatch did not stop")
		}
	})
	return send, receive, done
}

func TestDirectUDPPreservesFullDatagramsAndPerPacketDestinations(t *testing.T) {
	h := startedHandler(t)
	first, second := packetEcho(t), packetEcho(t)
	targets := []xnet.Destination{xnet.DestinationFromAddr(first.LocalAddr()), xnet.DestinationFromAddr(second.LocalAddr())}
	send, receive, _ := testFlow(t, h, context.Background(), targets[0])
	for index, size := range []int{1, 1800, 8500, 12000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(index + i*13)
		}
		target := targets[index%2]
		packet := buf.FromBytes(payload)
		if index != 0 {
			packet.UDP = &target
		}
		if err := send.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			t.Fatal(err)
		}
		response, err := receive.ReadMultiBufferTimeout(2 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if len(response) != 1 || !bytes.Equal(response[0].Bytes(), payload) || response[0].UDP == nil || response[0].UDP.NetAddr() != target.NetAddr() {
			buf.ReleaseMulti(response)
			t.Fatalf("UDP size %d lost bytes, framing, or response source", size)
		}
		buf.ReleaseMulti(response)
	}
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("handler Close did not stop active datagram flow")
	}
}

func TestConnectedUDPSocketRejectsUnsolicitedSource(t *testing.T) {
	h := startedHandler(t)
	origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	attacker, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	send, receive, _ := testFlow(t, h, context.Background(), xnet.DestinationFromAddr(origin.LocalAddr()))
	if err := send.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))}); err != nil {
		t.Fatal(err)
	}
	_ = origin.SetDeadline(time.Now().Add(time.Second))
	packet := make([]byte, 128)
	_, peer, err := origin.ReadFrom(packet)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = attacker.WriteTo([]byte("unsolicited"), peer)
	_, _ = origin.WriteTo([]byte("legitimate"), peer)
	response, err := receive.ReadMultiBufferTimeout(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 1 || string(response[0].Bytes()) != "legitimate" {
		buf.ReleaseMulti(response)
		t.Fatal("unsolicited source entered the reply stream")
	}
	buf.ReleaseMulti(response)
	if extra, err := receive.ReadMultiBufferTimeout(50 * time.Millisecond); err == nil {
		buf.ReleaseMulti(extra)
		t.Fatal("unsolicited reply was queued after legitimate response")
	}
}

func TestUDPContextCancellationInterruptsResolutionAndLink(t *testing.T) {
	h, err := New("cancel-test")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	h.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	send, _, done := testFlow(t, h, ctx, xnet.UDPDestination(xnet.DomainAddress("cancel.test"), 53))
	if err := send.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("request"))}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("resolution did not begin")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled resolution or link did not stop")
	}
	h.mu.Lock()
	active := len(h.flows)
	h.mu.Unlock()
	if active != 0 {
		t.Fatal("canceled dispatch remained active")
	}
}

func TestUDPIdleTimeoutEndsInputWithoutHandlerShutdown(t *testing.T) {
	h, err := New("idle-test")
	if err != nil {
		t.Fatal(err)
	}
	h.idle = 20 * time.Millisecond
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	_, _, done := testFlow(t, h, context.Background(), xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), 53))
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle input reader did not stop")
	}
	if err := h.Start(); errors.Is(err, ErrClosed) {
		t.Fatal("idle flow unexpectedly closed the handler")
	}
}

type blockingWrappedConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *blockingWrappedConn) Read(packet []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Read(packet)
}

func TestUDPStopsTUNStyleWrappedReader(t *testing.T) {
	for _, method := range []string{"cancel", "close"} {
		t.Run(method, func(t *testing.T) {
			h := startedHandler(t)
			left, right := net.Pipe()
			defer right.Close()
			connection := &blockingWrappedConn{Conn: left, started: make(chan struct{})}
			reader := &buf.TimeoutWrapperReader{Reader: buf.NewReader(connection)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), 53)}})
			done := make(chan struct{})
			go func() { h.Dispatch(ctx, &transport.Link{Reader: reader, Writer: buf.Discard}); close(done) }()
			select {
			case <-connection.started:
			case <-time.After(time.Second):
				t.Fatal("wrapped reader did not block")
			}
			if method == "cancel" {
				cancel()
			} else {
				closed := make(chan error, 1)
				go func() { closed <- h.Close() }()
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("Close blocked behind wrapped reader")
				}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("TUN-style reader did not release after cancellation")
			}
		})
	}
}
