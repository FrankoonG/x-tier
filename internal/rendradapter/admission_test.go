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
	"github.com/FrankoonG/x-tier/internal/nodesession"
)

// rawPeerToRuntime is a bare Rendr v2 dialer whose every carrier is injected
// into server as one bearer carrier, so tests can speak to the passive
// admission directly.
func rawPeerToRuntime(t *testing.T, server *Runtime, injected *atomic.Int32) *rendr.Peer {
	t.Helper()
	client, err := rendr.NewRuntime(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	peer, err := client.NewPeer(rendr.PeerConfig{Carriers: []rendr.Carrier{rendr.StreamCarrier{Name: "raw", Dial: func(ctx context.Context) (net.Conn, error) {
		left, right := net.Pipe()
		if err := server.InjectCarrier(ctx, testOriginClaim, right); err != nil {
			_ = left.Close()
			return nil, err
		}
		if injected != nil {
			injected.Add(1)
		}
		return left, nil
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	return peer
}

// A session whose OPEN does not name X-Tier's protocol is refused at the
// PendingConn decision: it is never confirmed and never reaches egress.
func TestAdmissionRejectsForeignSessionBeforeConfirm(t *testing.T) {
	server := newTestRuntime(t)
	var egress atomic.Int32
	if err := server.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(context.Context, EgressRequest) (net.Conn, error) {
		egress.Add(1)
		return nil, errors.New("foreign session reached egress")
	}); err != nil {
		t.Fatal(err)
	}
	peer := rawPeerToRuntime(t, server, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, metadata := range [][]byte{nil, []byte("xtier-stream/0"), []byte(packetSessionMetadata)} {
		conn, err := peer.Dial(ctx, rendr.DialOptions{Metadata: metadata})
		if conn != nil {
			_ = conn.Close()
		}
		var rejected *rendr.RejectError
		if !errors.As(err, &rejected) || rejected.Code != rejectInvalidRequest || rejected.Msg != rejectMessage(rejectInvalidRequest) {
			t.Fatalf("metadata %q: Dial error = %v, want invalid-request reject", metadata, err)
		}
	}
	status := server.Status()
	if egress.Load() != 0 || status.TotalAccepted != 0 || status.ActiveAccepted != 0 || status.LastError != RuntimeStatusErrorProtocol {
		t.Fatalf("foreign sessions were admitted: egress=%d status=%+v", egress.Load(), status)
	}
}

// Each carrier's claim admits at most one session. A dialer that opens a
// second session over its live carrier is refused on that carrier and must
// bring a carrier, and therefore a claim, of its own.
func TestAdmissionConsumesEachCarrierClaimOnce(t *testing.T) {
	server := newTestRuntime(t)
	echo := startEcho(t)
	if err := server.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	var injected atomic.Int32
	peer := rawPeerToRuntime(t, server, &injected)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := peer.Dial(ctx, rendr.DialOptions{Metadata: []byte(streamSessionMetadata)})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := peer.Dial(ctx, rendr.DialOptions{Metadata: []byte(streamSessionMetadata)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	status := waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.TotalAccepted == 2 })
	if injected.Load() < 2 || status.ActiveAccepted != 2 {
		t.Fatalf("two sessions shared one carrier claim: carriers=%d status=%+v", injected.Load(), status)
	}
}

// A NodeSession reservation moves into the accepted accounting exactly once.
func TestSecureReservationIsAdoptedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target, origin := newTestRuntime(t), newTestRuntime(t)
	echo := startEcho(t)
	pair := newSecureAdapterFixture(t, ctx)
	expected := terminalRuntimeID(t, target)
	claims := make(chan EgressRequest, 1)
	if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		claims <- request
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	binding, reservation, accepted := terminalBinding(t, ctx, target, pair, expected, expected)
	stream, err := origin.DialWithCarrier(ctx, "secure-once", destinationFromAddr(t, echo.Addr().String()), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	awaitTerminalAccept(t, accepted, true)
	request := <-claims
	if err := target.adoptAcceptedClaim(request.Claim.Origin); !errors.Is(err, nodesession.ErrIngress) {
		t.Fatalf("second adoption of one reservation = %v, want ErrIngress", err)
	}
	if code, err := target.admitClaim(request.Claim.Origin); err == nil || code != rejectOrigin {
		t.Fatalf("second admission of one reservation code=%d err=%v", code, err)
	}
	if err := reservation.validate(); err != nil {
		t.Fatal("refused second adoption disturbed the live flow", err)
	}
	if status := target.Status(); status.ActiveAccepted != 1 || status.TotalAccepted != 1 {
		t.Fatalf("accepted accounting after refused adoption: %+v", status)
	}
}

// Group shapes that Rendr v2 cannot schedule faithfully fail closed before
// any lane is dialled, and the caller's binding is released exactly once.
func TestUnsupportedGroupShapesFailClosed(t *testing.T) {
	runtime := newTestRuntime(t)
	expected := [16]byte{9}
	for name, build := range map[string]func(dial func(context.Context) (net.Conn, error), release func() error) *CarrierBinding{
		"peak-targets": func(dial func(context.Context) (net.Conn, error), release func() error) *CarrierBinding {
			return &CarrierBinding{Strategy: "peak", PeakTargets: []string{"b"}, Release: release, Children: []*CarrierBinding{
				{Name: "a", ExpectedRuntime: expected, Dial: dial}, {Name: "b", ExpectedRuntime: expected, Dial: dial},
			}}
		},
		"nested": func(dial func(context.Context) (net.Conn, error), release func() error) *CarrierBinding {
			return &CarrierBinding{Strategy: "selector", Release: release, Children: []*CarrierBinding{
				{Name: "a", ExpectedRuntime: expected, Dial: dial},
				{Name: "inner", Strategy: "bond", Children: []*CarrierBinding{{Name: "b", ExpectedRuntime: expected, Dial: dial}}},
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var dials, releases atomic.Int32
			dial := func(context.Context) (net.Conn, error) { dials.Add(1); return nil, net.ErrClosed }
			release := func() error { releases.Add(1); return nil }
			_, err := runtime.DialWithCarrier(context.Background(), "group", Destination{Host: "group.test", Port: 443}, build(dial, release))
			if !errors.Is(err, ErrUnsupportedGroup) {
				t.Fatalf("stream dial error = %v, want ErrUnsupportedGroup", err)
			}
			_, err = runtime.DialPacketWithCarrier(context.Background(), "group", Destination{Host: "group.test", Port: 53}, build(dial, release))
			if !errors.Is(err, ErrUnsupportedGroup) {
				t.Fatalf("packet dial error = %v, want ErrUnsupportedGroup", err)
			}
			if dials.Load() != 0 || releases.Load() != 2 {
				t.Fatalf("fail-closed group dialled=%d released=%d, want 0 and 2", dials.Load(), releases.Load())
			}
		})
	}
	if status := runtime.Status(); status.TotalClient != 0 || status.ActiveClient != 0 {
		t.Fatalf("refused groups were admitted: %+v", status)
	}
}

// Revoking a flow's authority resets it at once on both ends, joins the
// terminal egress and releases the pinned carriers exactly once.
func TestClientAuthorityRevocationResetsFlowAndReleasesOnce(t *testing.T) {
	server, client := newTestRuntime(t), newTestRuntime(t)
	upstreams := make(chan *terminalObservedEgress, 1)
	echo := startEcho(t)
	if err := server.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
		if err != nil {
			return nil, err
		}
		tracked := &terminalObservedEgress{Conn: conn, closed: make(chan struct{})}
		upstreams <- tracked
		return tracked, nil
	}); err != nil {
		t.Fatal(err)
	}
	authority, revoke := context.WithCancel(context.Background())
	defer revoke()
	var releases atomic.Int32
	dial := streamDialerToRuntime(server)
	binding := &CarrierBinding{Authority: authority, Dial: func(ctx context.Context) (net.Conn, error) {
		return dial(ctx, "revocable", carrierTarget)
	}, Release: func() error { releases.Add(1); return nil }}
	conn, err := client.DialWithCarrier(context.Background(), "revocable", destinationFromAddr(t, echo.Addr().String()), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("before revocation")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len(payload))); err != nil {
		t.Fatal(err)
	}
	upstream := <-upstreams
	blocked := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); blocked <- err }()
	revoke()
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Read after revocation = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not interrupt a blocked Read")
	}
	if _, err := conn.Write([]byte("after")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after revocation = %v, want net.ErrClosed", err)
	}
	waitTerminalSignal(t, upstream.closed, "client revocation did not close the terminal egress")
	waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.ActiveAccepted == 0 && status.AcceptedFlowIDs == 0 })
	waitRuntimeStatus(t, client, func(status RuntimeStatus) bool { return status.ActiveClient == 0 && status.PendingCleanup == 0 })
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for releases.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("binding released %d times, want 1", releases.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// lossyHandshakePacket drops the first OPEN; it acknowledges a retransmitted
// copy. Read deadlines are honoured so the dialer's retry timer runs.
type lossyHandshakePacket struct {
	mu       sync.Mutex
	writes   [][]byte
	inbox    chan []byte
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
	ack      []byte
}

func (c *lossyHandshakePacket) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	count := len(c.writes)
	c.mu.Unlock()
	if count == 2 {
		c.inbox <- c.ack
	}
	return len(p), nil
}
func (c *lossyHandshakePacket) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case frame := <-c.inbox:
		return copy(p, frame), &net.UDPAddr{}, nil
	case <-timeout:
		return 0, nil, deadlineError{}
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}
func (c *lossyHandshakePacket) Close() error      { c.once.Do(func() { close(c.closed) }); return nil }
func (*lossyHandshakePacket) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (c *lossyHandshakePacket) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *lossyHandshakePacket) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (*lossyHandshakePacket) SetWriteDeadline(time.Time) error { return nil }

type deadlineError struct{}

func (deadlineError) Error() string   { return "deadline exceeded" }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Temporary() bool { return true }

func TestPacketOpenIsRetransmittedUntilAcknowledged(t *testing.T) {
	runtime := newTestRuntime(t)
	remote := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 53}
	ack, err := encodePacketAck(ackOK, remote)
	if err != nil {
		t.Fatal(err)
	}
	packet := &lossyHandshakePacket{inbox: make(chan []byte, 1), closed: make(chan struct{}), ack: ack}
	target := Destination{Host: "retransmit.test", Port: 53}
	got, err := runtime.openPacketSession(context.Background(), packet, target)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != remote.String() {
		t.Fatalf("remote = %v, want %v", got, remote)
	}
	packet.mu.Lock()
	writes := packet.writes
	packet.mu.Unlock()
	if len(writes) != 2 || !bytes.Equal(writes[0], encodePacketOpen(target)) || !bytes.Equal(writes[0], writes[1]) {
		t.Fatalf("OPEN was not retransmitted identically: %d writes", len(writes))
	}
}

// replayPacket feeds the terminal pump a duplicate OPEN, then one datagram.
type replayPacket struct {
	mu     sync.Mutex
	inbox  chan []byte
	writes [][]byte
	closed chan struct{}
	once   sync.Once
}

func (c *replayPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case frame := <-c.inbox:
		return copy(p, frame), &net.UDPAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}
func (c *replayPacket) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}
func (c *replayPacket) Close() error                   { c.once.Do(func() { close(c.closed) }); return nil }
func (*replayPacket) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (*replayPacket) SetDeadline(time.Time) error      { return nil }
func (*replayPacket) SetReadDeadline(time.Time) error  { return nil }
func (*replayPacket) SetWriteDeadline(time.Time) error { return nil }
func (c *replayPacket) snapshot() [][]byte             { c.mu.Lock(); defer c.mu.Unlock(); return c.writes }

type recordingEndpoint struct {
	net.Conn
	writes chan []byte
}

func (e *recordingEndpoint) Write(p []byte) (int, error) {
	e.writes <- append([]byte(nil), p...)
	return len(p), nil
}

func TestTerminalAnswersDuplicatePacketOpenWithoutSecondEgress(t *testing.T) {
	owner := newTestRuntime(t)
	open := encodePacketOpen(Destination{Host: "replay.test", Port: 53})
	ack, err := encodePacketAck(ackOK, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	packet := &replayPacket{inbox: make(chan []byte, 2), closed: make(chan struct{})}
	packet.inbox <- open
	packet.inbox <- append([]byte{packetData}, []byte("payload")...)
	left, right := net.Pipe()
	defer right.Close()
	endpoint := &recordingEndpoint{Conn: left, writes: make(chan []byte, 2)}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		done <- pumpPacketSessionContext(ctx, owner, packet, endpoint, time.Minute, packetReplay{open: open, ack: ack})
	}()
	select {
	case got := <-endpoint.writes:
		if string(got) != "payload" {
			t.Fatalf("egress received %q, want only the datagram payload", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("datagram after a duplicate OPEN was not forwarded")
	}
	writes := packet.snapshot()
	if len(writes) != 1 || !bytes.Equal(writes[0], ack) {
		t.Fatalf("duplicate OPEN answers = %d, want exactly the original acknowledgement", len(writes))
	}
	select {
	case extra := <-endpoint.writes:
		t.Fatalf("duplicate OPEN reached egress: %q", extra)
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("packet pump did not stop")
	}
}

// An opening dial fails as soon as every lane failed, as with Rendr v1,
// instead of redialling until NoPathGrace; the lane error is preserved.
func TestOpeningDialFailsFastWhenEveryLaneFails(t *testing.T) {
	runtime := newTestRuntime(t)
	laneErr := errors.New("lane refused")
	expected := [16]byte{7}
	var dials atomic.Int32
	dial := func(context.Context) (net.Conn, error) { dials.Add(1); return nil, laneErr }
	group := &CarrierBinding{Strategy: "bond", Children: []*CarrierBinding{
		{Name: "a", ExpectedRuntime: expected, Dial: dial}, {Name: "b", ExpectedRuntime: expected, Dial: dial},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := time.Now()
	_, err := runtime.DialWithCarrier(ctx, "failing", Destination{Host: "failing.test", Port: 443}, group)
	if !errors.Is(err, errEveryLaneFailed) || !errors.Is(err, laneErr) {
		t.Fatalf("Dial error = %v, want every-lane failure wrapping the lane error", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("failing dial took %s; it waited for NoPathGrace", elapsed)
	}
	if dials.Load() < 2 {
		t.Fatalf("not every lane was attempted: %d dials", dials.Load())
	}
	if status := runtime.Status(); status.LastError != RuntimeStatusErrorCarrier || status.ActiveClient != 0 {
		t.Fatalf("failed dial status = %+v", status)
	}
}
