package xrayrt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/streamio"
)

func realPinnedCarrier(t *testing.T) (*Manager, *StreamLease, *pinnedCarrierConn, *net.TCPConn, context.CancelFunc) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	type acceptedResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptedResult, 1)
	go func() { conn, err := listener.Accept(); accepted <- acceptedResult{conn, err} }()
	instance := newRunningTestInstance(t)
	backend, err := NewInstanceBackend(instance)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewManager(backend, NewXrayStreamDialer(instance))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := manager.CloseNowContext(ctx); err != nil {
			t.Error(err)
		}
	})
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	pin, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pin.Close() })
	attempt, cancelAttempt := context.WithCancel(context.Background())
	t.Cleanup(cancelAttempt)
	conn, err := pin.Dial(attempt, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	carrier, ok := conn.(*pinnedCarrierConn)
	if !ok {
		t.Fatalf("pinned carrier did not own its deadline adapter: %T", conn)
	}
	t.Cleanup(func() { _ = carrier.Close() })
	peerResult := awaitDirectional(t, accepted)
	if peerResult.err != nil {
		t.Fatal(peerResult.err)
	}
	peer := peerResult.conn.(*net.TCPConn)
	t.Cleanup(func() { _ = peer.Close() })
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return manager, pin, carrier, peer, cancelAttempt
}

func requirePinnedTimeout(t *testing.T, err error) {
	t.Helper()
	var timeout net.Error
	if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected a genuine net deadline error, got %v", err)
	}
}

func TestPinnedXrayReadDeadlineClearAndAttemptCancellationKeepCarrier(t *testing.T) {
	manager, _, carrier, peer, cancelAttempt := realPinnedCarrier(t)
	cancelAttempt() // Successful recovery attempt cleanup must not stop either pump.
	if err := carrier.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	output := bytes.Repeat([]byte{0x5a}, 5)
	if n, err := carrier.Read(output); n != 0 {
		t.Fatal("empty carrier returned bytes during deadline expiry", n)
	} else {
		requirePinnedTimeout(t, err)
	}
	if !bytes.Equal(output, bytes.Repeat([]byte{0x5a}, 5)) {
		t.Fatal("timed out carrier read changed caller memory")
	}
	if _, err := peer.Write([]byte("alive")); err != nil {
		t.Fatal(err)
	}
	if err := carrier.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(carrier, output); err != nil || string(output) != "alive" {
		t.Fatal("clearing a real Xray deadline lost late bytes or attempt cleanup killed the carrier", err)
	}
	if manager.Status().Current.RefCount != 2 {
		t.Fatal("read timeout released the pin or live carrier generation")
	}
	if _, err := carrier.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(peer, output); err != nil || string(output) != "reply" {
		t.Fatal("carrier lost reverse IO after clearing deadline", err)
	}
}

func TestPinnedXrayReadHalfClosePreservesWrite(t *testing.T) {
	_, _, carrier, peer, _ := realPinnedCarrier(t)
	if !carrier.SupportsHalfClose() || !carrier.SupportsReadHalfClose() {
		t.Fatal("verified Xray pipe capabilities were erased by pin/deadline wrappers")
	}
	read := make(chan error, 1)
	go func() { _, err := carrier.Read(make([]byte, 8)); read <- err }()
	if err := carrier.CloseRead(); err != nil {
		t.Fatal(err)
	}
	if err := awaitDirectional(t, read); err == nil {
		t.Fatal("CloseRead did not terminate the read direction")
	}
	if n, err := carrier.Write([]byte("still-writable")); n != 14 || err != nil {
		t.Fatal("CloseRead closed the write direction", n, err)
	}
	var received [14]byte
	if _, err := io.ReadFull(peer, received[:]); err != nil || string(received[:]) != "still-writable" {
		t.Fatal("real TCP origin did not receive after read-half close", err)
	}
}

func TestPinnedXrayBlockedWriteDeadlineClosesAndReleasesCarrier(t *testing.T) {
	manager, pin, carrier, peer, _ := realPinnedCarrier(t)
	if err := peer.SetReadBuffer(1024); err != nil {
		t.Fatal(err)
	}
	// The origin deliberately does not read. This exceeds socket/pipe windows
	// while the production adapter still allocates only its bounded scratch.
	payload := make([]byte, 8<<20)
	if err := carrier.SetWriteDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := carrier.Write(payload)
	requirePinnedTimeout(t, err)
	if n < 0 || n >= len(payload) {
		t.Fatal("backpressured carrier claimed the complete unaccepted payload", n)
	}
	awaitDirectional(t, carrier.deadlines.Done())
	if err := carrier.Close(); err != nil {
		t.Fatal(err)
	}
	if manager.Status().Current.RefCount != 1 {
		t.Fatal("timed out carrier did not release its separate generation ref")
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if manager.Status().Current.RefCount != 0 {
		t.Fatal("closed session kept a generation ref")
	}
}

func TestPinnedXraySessionAndManagerCloseStopActiveCarrier(t *testing.T) {
	for _, closeOwner := range []string{"pin", "manager"} {
		t.Run(closeOwner, func(t *testing.T) {
			manager, pin, carrier, _, _ := realPinnedCarrier(t)
			read := make(chan error, 1)
			go func() { _, err := carrier.Read(make([]byte, 8)); read <- err }()
			if closeOwner == "pin" {
				if err := pin.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := manager.CloseNowContext(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if err := awaitDirectional(t, read); !errors.Is(err, net.ErrClosed) {
				t.Fatal("owner close did not cancel an active carrier read", err)
			}
			awaitDirectional(t, carrier.deadlines.Done())
			if err := carrier.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type pinnedSlowClose struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *pinnedSlowClose) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestJoinedPinnedCarrierWaitsPastAdapterCloseBudget(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	raw := &pinnedSlowClose{Conn: left, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(raw.release) })
	adapter, err := streamio.New(context.Background(), raw, streamio.Options{CloseBudget: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	joined := joinedCarrierConn{adapter}
	closed := make(chan error, 1)
	go func() { closed <- joined.Close() }()
	awaitDirectional(t, raw.entered)
	select {
	case err := <-closed:
		t.Fatal("generation-facing Close returned at adapter budget before raw joined", err)
	case <-time.After(30 * time.Millisecond):
	}
	release.Do(func() { close(raw.release) })
	if err := awaitDirectional(t, closed); err != nil {
		t.Fatal(err)
	}
	awaitDirectional(t, adapter.Done())
}

func TestPinnedCarrierManagerRetainsGenerationUntilRawCloseJoins(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	raw := &pinnedSlowClose{Conn: left, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(raw.release) })
	backend := newFakeBackend()
	manager := NewManager(backend, func(context.Context, string, string, string) (net.Conn, error) { return raw, nil })
	defer func() { release.Do(func() { close(raw.release) }); _ = manager.CloseNow() }()
	config := testGenerationConfig(t)
	if _, err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	pin, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	carrier, err := pin.Dial(context.Background(), "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	awaitDirectional(t, raw.entered)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := manager.CloseNowContext(ctx); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatal("manager did not report incomplete raw shutdown", err)
	}
	status := manager.Status()
	retained := false
	for _, generation := range status.Draining {
		if generation.Generation == 1 && generation.RefCount == 1 {
			retained = true
		}
	}
	if !retained {
		t.Fatal("generation was released before its carrier's raw Close joined", status)
	}
	for _, removed := range backend.removedIDs() {
		if removed == 1 {
			t.Fatal("manager removed a generation with a live adapter worker")
		}
	}
	release.Do(func() { close(raw.release) })
	if err := carrier.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.CloseNow(); err != nil {
		t.Fatal(err)
	}
	if len(manager.Status().Draining) != 0 {
		t.Fatal("retry did not finish generation cleanup")
	}
}

func TestPinnedFakeCarrierDoesNotInventHalfCloseCapability(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	manager := NewManager(newFakeBackend(), func(context.Context, string, string, string) (net.Conn, error) { return left, nil })
	defer manager.CloseNow()
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	pin, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	conn, err := pin.Dial(context.Background(), "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	carrier := conn.(*pinnedCarrierConn)
	if carrier.SupportsHalfClose() || carrier.SupportsReadHalfClose() || !errors.Is(carrier.CloseRead(), streamio.ErrUnsupported) || !errors.Is(carrier.CloseWrite(), streamio.ErrUnsupported) {
		t.Fatal("pin wrapper invented half-close for net.Pipe")
	}
}
