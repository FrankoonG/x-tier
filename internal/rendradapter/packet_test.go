package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

func packetEcho(t *testing.T) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		payload := make([]byte, 65535)
		for {
			n, peer, err := socket.ReadFrom(payload)
			if err != nil {
				return
			}
			_, _ = socket.WriteTo(payload[:n], peer)
		}
	}()
	return socket
}

type stalledHandshakePacket struct {
	deadlineFailurePacket
	written       chan struct{}
	writesOnce    sync.Once
	deadlineCalls atomic.Int64
}

func (c *stalledHandshakePacket) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writesOnce.Do(func() { close(c.written) })
	return len(p), nil
}
func (c *stalledHandshakePacket) SetDeadline(time.Time) error {
	c.deadlineCalls.Add(1)
	return nil // Deliberately ineffective: cancellation must also call Close.
}
func (c *stalledHandshakePacket) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }

func TestPacketHandshakeCancellationAndTimeoutCloseStalledIO(t *testing.T) {
	for _, cause := range []string{"cancel", "timeout"} {
		t.Run(cause, func(t *testing.T) {
			runtime := newTestRuntime(t)
			runtime.handshakeTimeout = 100 * time.Millisecond
			packet := &stalledHandshakePacket{deadlineFailurePacket: deadlineFailurePacket{closed: make(chan struct{})}, written: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := runtime.openPacketSession(ctx, packet, Destination{Host: "example.test", Port: 53})
				done <- err
			}()
			<-packet.written
			want := context.DeadlineExceeded
			if cause == "cancel" {
				want = context.Canceled
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("handshake error=%v, want %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("canceled packet handshake relied only on an ineffective deadline")
			}
			select {
			case <-packet.closed:
			default:
				t.Fatal("cancellation did not close packet")
			}
		})
	}
}

func TestPacketMessagesRejectMalformedFrames(t *testing.T) {
	open := encodePacketOpen(Destination{Host: "example.test", Port: 53})
	ack, err := encodePacketAck(ackOK, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	for size := 0; size < len(open); size++ {
		if _, err := decodePacketOpen(open[:size]); err == nil {
			t.Fatalf("truncated OPEN accepted: %d", size)
		}
	}
	for size := 0; size < len(ack); size++ {
		if _, err := decodePacketAck(ack[:size]); err == nil {
			t.Fatalf("truncated ACK accepted: %d", size)
		}
	}
	unknown := []byte{'X', 'T', 'P', 'A', packetVersion, 255}
	if _, err := decodePacketAck(unknown); !errors.Is(err, ErrPacketProtocol) {
		t.Fatal("unknown status accepted as an ordinary denial")
	}
	for _, code := range []ackCode{ackInvalidRequest, ackEgressUnavailable, ackEgressTimeout, ackSessionFailure} {
		frame, err := encodePacketAck(code, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodePacketAck(frame); err == nil || errors.Is(err, ErrPacketProtocol) {
			t.Fatal("valid terminal denial lost its classification")
		}
		if _, err := decodePacketAck(append(frame, 0)); !errors.Is(err, ErrPacketProtocol) {
			t.Fatal("trailing denial data accepted")
		}
	}
}

func TestRuntimePacketSessionPreservesDatagramsAndCarrierClaim(t *testing.T) {
	origin := packetEcho(t)
	server, client := newTestRuntime(t), newTestRuntime(t)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) {
		return nil, errors.New("packet must not use TCP egress")
	})
	if err := server.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) {
		if request.Claim.Origin != testOriginClaim || request.Claim.FlowID == ([16]byte{}) {
			return nil, errors.New("packet claim was not locally bound")
		}
		return (&net.Dialer{}).DialContext(ctx, "udp", request.Destination.Address())
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	packet, err := client.DialPacket(ctx, "peer-b", destinationFromAddr(t, origin.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if err := packet.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 8192, 12000, MaxPacketPayload} {
		payload := bytes.Repeat([]byte{0x41}, size)
		if n, err := packet.WriteTo(payload, nil); err != nil || n != size {
			t.Fatalf("size %d write n=%d err=%v", size, n, err)
		}
		response := make([]byte, MaxPacketPayload+1)
		n, remote, err := packet.ReadFrom(response)
		if err != nil || n != size || remote.String() != origin.LocalAddr().String() || !bytes.Equal(response[:n], payload) {
			t.Fatalf("size %d response n=%d peer=%v err=%v", size, n, remote, err)
		}
	}
	if n, err := packet.WriteTo(make([]byte, MaxPacketPayload+1), nil); n != 0 || !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("oversize n=%d err=%v", n, err)
	}
	if _, err := packet.WriteTo(make([]byte, 16), nil); err != nil {
		t.Fatal(err)
	}
	if n, _, err := packet.ReadFrom(make([]byte, 4)); n != 4 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short buffer n=%d err=%v", n, err)
	}
	if client.Status().TotalClient != 1 || server.Status().TotalAccepted != 1 || server.Status().PacketMaxPayload != MaxPacketPayload {
		t.Fatal("packet session accounting/capacity is missing")
	}
	if err := packet.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	waitRuntimeStatus(t, client, func(status RuntimeStatus) bool { return status.ActiveClient == 0 })
}

func TestRuntimePacketCarrierRecoveryKeepsOriginClaim(t *testing.T) {
	origin := packetEcho(t)
	server, client := newTestRuntime(t), newTestRuntime(t)
	physical := make(chan net.Conn, 8)
	if err := client.SetDialers(func(ctx context.Context, _, _ string) (net.Conn, error) {
		left, right := net.Pipe()
		if err := server.InjectCarrier(ctx, testOriginClaim, right); err != nil {
			_ = left.Close()
			_ = right.Close()
			return nil, err
		}
		physical <- right
		return left, nil
	}, func(context.Context, EgressRequest) (net.Conn, error) { return nil, errors.New("no TCP") }); err != nil {
		t.Fatal(err)
	}
	if err := server.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", request.Destination.Address())
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	packet, err := client.DialPacket(ctx, "peer", destinationFromAddr(t, origin.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	first := <-physical
	if _, err := packet.WriteTo([]byte("before"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	select {
	case <-physical:
	case <-time.After(2 * time.Second):
		t.Fatal("no recovery dial")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		status := packet.(*trackedPacket).packet.Status()
		attached := false
		for _, carrier := range status.Carriers {
			if carrier.State == rendr.CarrierActive && carrier.Gen > 1 {
				attached = true
			}
		}
		if attached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recovery failed: %+v; server=%+v", status, server.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = packet.SetDeadline(time.Now().Add(time.Second))
	if _, err := packet.WriteTo([]byte("after"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 32)); err != nil {
		t.Fatalf("recovery echo: %v; status=%+v", err, packet.(*trackedPacket).packet.Status())
	}
}

func TestPacketPumpIdleTimeoutReleasesBlockedReaders(t *testing.T) {
	client, server := publicPacketPair(t)
	owner := newTestRuntime(t)
	origin := packetEcho(t)
	endpoint, err := net.Dial("udp", origin.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	done := make(chan error, 1)
	go func() { done <- pumpPacketSession(owner, server, endpoint, 20*time.Millisecond) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle packet workers did not finish")
	}
	_ = client.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := client.ReadFrom(make([]byte, 32)); err == nil {
		t.Fatal("idle session still returned application data")
	}
}

func TestStreamAndPacketSessionsShareOneRuntimeAndAccounting(t *testing.T) {
	streamOrigin := startEcho(t)
	packetOrigin := packetEcho(t)
	server, client := newTestRuntime(t), newTestRuntime(t)
	wireRuntimes(t, client, server, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", request.Destination.Address())
	})
	if err := server.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", request.Destination.Address())
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := client.Dial(ctx, "peer", destinationFromAddr(t, streamOrigin.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	packet, err := client.DialPacket(ctx, "peer", destinationFromAddr(t, packetOrigin.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if client.Status().ActiveClient != 2 || server.Status().ActiveAccepted != 2 {
		t.Fatal("stream and packet did not share admission accounting")
	}
	if _, err := stream.Write([]byte("stream")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	if _, err := packet.WriteTo([]byte("packet"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	_ = packet.Close()
	waitRuntimeStatus(t, client, func(status RuntimeStatus) bool { return status.ActiveClient == 0 })
	waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.ActiveAccepted == 0 })
}

type deadlineFailurePacket struct {
	once   sync.Once
	closed chan struct{}
	writes int
}

func (c *deadlineFailurePacket) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *deadlineFailurePacket) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writes++
	return len(p), nil
}
func (c *deadlineFailurePacket) Close() error                       { c.once.Do(func() { close(c.closed) }); return nil }
func (*deadlineFailurePacket) LocalAddr() net.Addr                  { return &net.UDPAddr{} }
func (*deadlineFailurePacket) SetDeadline(time.Time) error          { return errors.New("deadline unsupported") }
func (c *deadlineFailurePacket) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *deadlineFailurePacket) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func TestPacketHandshakeDeadlineFailureRetiresWithoutIO(t *testing.T) {
	runtime := newTestRuntime(t)
	packet := &deadlineFailurePacket{closed: make(chan struct{})}
	if _, err := runtime.openPacketSession(context.Background(), packet, Destination{Host: "example.test", Port: 53}); err == nil {
		t.Fatal("unsupported deadline was ignored")
	}
	select {
	case <-packet.closed:
	case <-time.After(time.Second):
		t.Fatal("failed deadline did not retire packet session")
	}
	if packet.writes != 0 {
		t.Fatal("OPEN was sent after deadline setter failed")
	}
}
