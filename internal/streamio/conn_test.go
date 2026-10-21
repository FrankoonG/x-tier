package streamio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type noopDeadlines struct{ net.Conn }

func (noopDeadlines) SetDeadline(time.Time) error      { return nil }
func (noopDeadlines) SetReadDeadline(time.Time) error  { return nil }
func (noopDeadlines) SetWriteDeadline(time.Time) error { return nil }

type ioResult struct {
	n   int
	err error
}

func await[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("operation did not complete within its test budget")
		var zero T
		return zero
	}
}

func pipeFixture(t *testing.T, ignoreDeadline bool, options Options) (*Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	var raw net.Conn = a
	if ignoreDeadline {
		raw = noopDeadlines{a}
	}
	c, err := New(context.Background(), raw, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = b.Close()
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c, b
}

func requireTimeout(t *testing.T, err error) {
	t.Helper()
	timeout, ok := err.(net.Error)
	if !ok || !timeout.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("error %v does not preserve net.Error and deadline identity", err)
	}
}

func TestReadTimeoutPreservesLateDataAndCallerBuffer(t *testing.T) {
	for _, noDeadlines := range []bool{false, true} {
		t.Run(map[bool]string{false: "net-pipe", true: "no-op-deadlines"}[noDeadlines], func(t *testing.T) {
			c, peer := pipeFixture(t, noDeadlines, Options{ReadBufferBytes: 8, ReadChunkBytes: 4})
			if err := c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			output := bytes.Repeat([]byte{0x5a}, 8)
			n, err := c.Read(output)
			if n != 0 || !bytes.Equal(output, bytes.Repeat([]byte{0x5a}, 8)) {
				t.Fatal("timed out read copied data into caller memory")
			}
			requireTimeout(t, err)
			written := make(chan error, 1)
			go func() { _, err := peer.Write([]byte("late1234")); written <- err }()
			if err := await(t, written); err != nil {
				t.Fatal(err)
			}
			// Expired reads must not remove bytes that the pump received later.
			if n, err := c.Read(output); n != 0 {
				t.Fatal("expired read consumed late data")
			} else {
				requireTimeout(t, err)
			}
			if err := c.SetReadDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, output); err != nil || string(output) != "late1234" {
				t.Fatalf("clearing deadline lost late data: %q, %v", output, err)
			}
		})
	}
}

func TestDeadlineUpdatesWakePendingReadAndCanExtendOrClear(t *testing.T) {
	for _, change := range []string{"shorten", "extend", "clear"} {
		t.Run(change, func(t *testing.T) {
			c, peer := pipeFixture(t, true, Options{})
			original := time.Now().Add(80 * time.Millisecond)
			if change == "shorten" {
				original = time.Now().Add(time.Hour)
			}
			if err := c.SetReadDeadline(original); err != nil {
				t.Fatal(err)
			}
			result := make(chan ioResult, 1)
			started := make(chan struct{})
			var output [1]byte
			go func() { close(started); n, err := c.Read(output[:]); result <- ioResult{n, err} }()
			await(t, started)
			switch change {
			case "shorten":
				if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				got := await(t, result)
				if got.n != 0 || output != [1]byte{} {
					t.Fatal("shortened read deadline changed the caller buffer")
				}
				requireTimeout(t, got.err)
				return
			case "extend":
				if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
			case "clear":
				if err := c.SetReadDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			// Cross the obsolete deadline using its timer, not a polling loop.
			timer := time.NewTimer(time.Until(original.Add(10 * time.Millisecond)))
			defer timer.Stop()
			select {
			case got := <-result:
				t.Fatalf("obsolete deadline completed a pending read: %+v", got)
			case <-timer.C:
			}
			if _, err := peer.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			got := await(t, result)
			if got.n != 1 || got.err != nil || output[0] != 'x' {
				t.Fatalf("read after deadline change failed: %+v", got)
			}
		})
	}
}

type observedWrite struct {
	noopDeadlines
	entered chan []byte
}

func (c *observedWrite) Write(p []byte) (int, error) {
	select {
	case c.entered <- p:
	default:
	}
	return c.Conn.Write(p)
}

func TestWriteTimeoutJoinsActualPartialCountAndOwnsBuffer(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	observed := &observedWrite{noopDeadlines: noopDeadlines{a}, entered: make(chan []byte, 1)}
	c, err := New(context.Background(), observed, Options{WriteChunkBytes: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := []byte("abcdefgh")
	result := make(chan ioResult, 1)
	go func() { n, err := c.Write(payload); result <- ioResult{n, err} }()
	owned := await(t, observed.entered)
	if &owned[0] == &payload[0] || len(owned) > 4 {
		t.Fatal("underlying Write received caller memory or an unbounded copy")
	}
	var received [6]byte
	if _, err := io.ReadFull(peer, received[:]); err != nil || string(received[:]) != "abcdef" {
		t.Fatal("partial-write fixture did not consume the prefix", err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	got := await(t, result)
	if got.n != 6 {
		t.Fatalf("write timeout reported n=%d, want actual cumulative n=6", got.n)
	}
	requireTimeout(t, got.err)
	await(t, c.Done())
	// The peer cannot receive a suffix after Write has returned.
	if n, err := peer.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatal("timed out write kept transferring bytes after returning")
	}
	if string(payload) != "abcdefgh" {
		t.Fatal("write adapter changed its caller's buffer")
	}
}

func TestWriteDeadlineUpdatesAndQueuedWaiters(t *testing.T) {
	for _, change := range []string{"shorten", "extend", "clear"} {
		t.Run(change, func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			observed := &observedWrite{noopDeadlines: noopDeadlines{a}, entered: make(chan []byte, 2)}
			c, err := New(context.Background(), observed, Options{WriteChunkBytes: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			original := time.Now().Add(100 * time.Millisecond)
			if change == "shorten" {
				original = time.Now().Add(time.Hour)
			}
			if err := c.SetWriteDeadline(original); err != nil {
				t.Fatal(err)
			}
			first, second := make(chan ioResult, 1), make(chan ioResult, 1)
			go func() { n, err := c.Write([]byte("a")); first <- ioResult{n, err} }()
			await(t, observed.entered)
			go func() { n, err := c.Write([]byte("b")); second <- ioResult{n, err} }()
			switch change {
			case "shorten":
				if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				for _, result := range []<-chan ioResult{first, second} {
					got := await(t, result)
					if got.n != 0 {
						t.Fatal("unconsumed write reported transferred bytes")
					}
					requireTimeout(t, got.err)
				}
				await(t, c.Done())
				return
			case "extend":
				if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
			case "clear":
				if err := c.SetWriteDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			timer := time.NewTimer(time.Until(original.Add(10 * time.Millisecond)))
			defer timer.Stop()
			select {
			case got := <-first:
				t.Fatalf("obsolete deadline completed the active write: %+v", got)
			case got := <-second:
				t.Fatalf("obsolete deadline completed the waiting write: %+v", got)
			case <-timer.C:
			}
			var output [2]byte
			if _, err := io.ReadFull(peer, output[:]); err != nil || string(output[:]) != "ab" {
				t.Fatal("write serialization changed byte order", err)
			}
			for _, result := range []<-chan ioResult{first, second} {
				if got := await(t, result); got.n != 1 || got.err != nil {
					t.Fatalf("write after deadline change failed: %+v", got)
				}
			}
		})
	}
}

func TestReadRingAndWriteChunksAreBoundedAndFIFO(t *testing.T) {
	c, peer := pipeFixture(t, true, Options{ReadBufferBytes: 7, ReadChunkBytes: 3, WriteChunkBytes: 5})
	payload := bytes.Repeat([]byte("0123456789"), 30)
	written := make(chan error, 1)
	go func() { _, err := peer.Write(payload); written <- err }()
	output := make([]byte, len(payload))
	for offset := 0; offset < len(output); {
		n, err := c.Read(output[offset:min(offset+4, len(output))])
		if err != nil {
			t.Fatal(err)
		}
		offset += n
	}
	if err := await(t, written); err != nil || !bytes.Equal(payload, output) {
		t.Fatal("ring wraparound reordered or dropped bytes", err)
	}
	if len(c.readBuffer)+len(c.readScratch)+len(c.writeBuffer) != 15 || cap(c.requests) != 0 {
		t.Fatal("configured private buffer budget or unqueued write contract changed")
	}
	// A complete Write remains contiguous even though it uses many small chunks.
	first, second := bytes.Repeat([]byte{'a'}, 23), bytes.Repeat([]byte{'b'}, 29)
	results := make(chan error, 2)
	start := make(chan struct{})
	for _, data := range [][]byte{first, second} {
		go func() { <-start; _, err := c.Write(data); results <- err }()
	}
	close(start)
	output = make([]byte, len(first)+len(second))
	if _, err := io.ReadFull(peer, output); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output, append(bytes.Clone(first), second...)) && !bytes.Equal(output, append(bytes.Clone(second), first...)) {
		t.Fatal("concurrent Write calls interleaved their private chunks")
	}
	for range 2 {
		if err := await(t, results); err != nil {
			t.Fatal(err)
		}
	}
}

type finalDataConn struct {
	noopDeadlines
	once sync.Once
}

func (c *finalDataConn) Read(p []byte) (n int, err error) {
	c.once.Do(func() { n = copy(p, "last") })
	return n, io.EOF
}

func TestFinalReadDataAndEOFAreBothPreserved(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	c, err := New(context.Background(), &finalDataConn{noopDeadlines: noopDeadlines{a}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var first, second [2]byte
	if n, err := c.Read(first[:]); n != 2 || err != nil || string(first[:]) != "la" {
		t.Fatal("first part of final read lost", n, err)
	}
	if n, err := c.Read(second[:]); n != 2 || !errors.Is(err, io.EOF) || string(second[:]) != "st" {
		t.Fatal("final read did not retain data plus EOF", n, err)
	}
	if n, err := c.Read(second[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("terminal read error did not persist", n, err)
	}
	written := make(chan error, 1)
	go func() { _, err := c.Write([]byte("reply")); written <- err }()
	var reply [5]byte
	if _, err := io.ReadFull(peer, reply[:]); err != nil || string(reply[:]) != "reply" {
		t.Fatal("read EOF unexpectedly closed the write direction", err)
	}
	if err := await(t, written); err != nil {
		t.Fatal(err)
	}
}

func TestCancelAndCloseReleaseActiveAndQueuedIO(t *testing.T) {
	for _, cancelContext := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "cancel"}[cancelContext], func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observed := &observedWrite{noopDeadlines: noopDeadlines{a}, entered: make(chan []byte, 1)}
			c, err := New(ctx, observed, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			results := make(chan error, 3)
			go func() { _, err := c.Write([]byte("blocked")); results <- err }()
			await(t, observed.entered)
			go func() { _, err := c.Write([]byte("queued")); results <- err }()
			go func() { _, err := c.Read(make([]byte, 8)); results <- err }()
			if cancelContext {
				cancel()
			} else if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			await(t, c.Done())
			for range 3 {
				if err := await(t, results); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("shutdown left an I/O operation active: %v", err)
				}
			}
			if err := c.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
				t.Fatal("closed adapter accepted a new deadline")
			}
		})
	}
}

type slowClose struct {
	noopDeadlines
	entered chan struct{}
	release chan struct{}
}

func (c *slowClose) Close() error {
	close(c.entered)
	<-c.release
	return c.Conn.Close()
}

func TestCloseContextReportsIncompleteAndRemainsJoinable(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	raw := &slowClose{noopDeadlines: noopDeadlines{a}, entered: make(chan struct{}), release: make(chan struct{})}
	c, err := New(context.Background(), raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err = c.CloseContext(ctx)
	if !errors.Is(err, ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("budget breach was reported as completed shutdown", err)
	}
	await(t, raw.entered)
	select {
	case <-c.Done():
		t.Fatal("Done closed before the deliberately broken raw.Close completed")
	default:
	}
	close(raw.release)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, c.Done())
}

func TestUnsupportedHalfCloseDoesNotClosePipe(t *testing.T) {
	c, peer := pipeFixture(t, true, Options{})
	if c.SupportsHalfClose() || !errors.Is(c.CloseWrite(), ErrUnsupported) {
		t.Fatal("net.Pipe falsely advertised half-close")
	}
	if c.SupportsReadHalfClose() || !errors.Is(c.CloseRead(), ErrUnsupported) {
		t.Fatal("net.Pipe falsely advertised read-half-close")
	}
	written := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("ok")); written <- err }()
	var data [2]byte
	if _, err := io.ReadFull(c, data[:]); err != nil || string(data[:]) != "ok" {
		t.Fatal("unsupported half-close broke reads", err)
	}
	if err := await(t, written); err != nil {
		t.Fatal(err)
	}
}

func TestHalfClosePreservesTCPReplyAndSerializesWrites(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() { conn, err := listener.Accept(); accepted <- conn; acceptErr <- err }()
	client, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer := await(t, accepted)
	if err := await(t, acceptErr); err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	c, err := New(context.Background(), client, Options{WriteChunkBytes: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.SupportsHalfClose() {
		t.Fatal("TCP half-close capability was lost")
	}
	if _, err := c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal("repeated half-close was not idempotent", err)
	}
	request, err := io.ReadAll(peer)
	if err != nil || string(request) != "request" {
		t.Fatal("peer did not receive all bytes before half-close EOF", err)
	}
	if n, err := c.Write([]byte("forbidden")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("write succeeded after half-close", n, err)
	}
	if _, err := peer.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := peer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "response" {
		t.Fatal("half-close destroyed the reply direction", err)
	}
}

func TestOptionsAndFailedNewDoNotTakeOwnership(t *testing.T) {
	for _, options := range []Options{{ReadBufferBytes: -1}, {ReadBufferBytes: MaxBufferBytes + 1}, {ReadBufferBytes: 1, ReadChunkBytes: 2}, {WriteChunkBytes: MaxBufferBytes + 1}, {CloseBudget: -1}} {
		a, b := net.Pipe()
		if conn, err := New(context.Background(), a, options); conn != nil || !errors.Is(err, ErrConfig) {
			t.Fatal("invalid options created a connection", err)
		}
		if err := a.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal("failed New closed caller-owned raw", err)
		}
		a.Close()
		b.Close()
	}
}

func TestWriteDeadlineExpiresBeforeAndDuringUnderlyingWrite(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-write", true: "active-write"}[active], func(t *testing.T) {
			a, peer := net.Pipe()
			defer peer.Close()
			observed := &observedWrite{noopDeadlines: noopDeadlines{a}, entered: make(chan []byte, 1)}
			c, err := New(context.Background(), observed, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if !active {
				if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			result := make(chan ioResult, 1)
			go func() { n, err := c.Write([]byte("blocked")); result <- ioResult{n, err} }()
			if active {
				await(t, observed.entered)
				if err := c.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			got := await(t, result)
			if got.n != 0 {
				t.Fatal("blocked write reported transferred bytes")
			}
			requireTimeout(t, got.err)
			await(t, c.Done())
			if !active {
				select {
				case <-observed.entered:
					t.Fatal("expired write reached the underlying connection")
				default:
				}
			}
		})
	}
}

type countedRead struct {
	noopDeadlines
	bytes atomic.Int64
}

func (c *countedRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

func TestReadBackpressureStopsAtConfiguredCapacity(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	raw := &countedRead{noopDeadlines: noopDeadlines{a}}
	c, err := New(context.Background(), raw, Options{ReadBufferBytes: 7, ReadChunkBytes: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	written := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("0123456789")); written <- err }()
	budget := time.NewTimer(time.Second)
	defer budget.Stop()
	for {
		c.mu.Lock()
		size, changed := c.readSize, c.changed
		c.mu.Unlock()
		if size == 7 {
			break
		}
		select {
		case <-changed:
		case <-budget.C:
			t.Fatal("fixture did not fill the bounded read queue")
		}
	}
	if raw.bytes.Load() != 7 {
		t.Fatal("pump read ahead beyond the configured byte capacity")
	}
	select {
	case err := <-written:
		t.Fatal("peer was not backpressured by the full read queue", err)
	default:
	}
	var output [10]byte
	if _, err := io.ReadFull(c, output[:]); err != nil || string(output[:]) != "0123456789" {
		t.Fatal("resuming backpressured reads changed byte order", err)
	}
	if err := await(t, written); err != nil {
		t.Fatal(err)
	}
}

// duplexPipe has distinct read/write endpoints so it can model real half-close
// using only net.Pipe. Its deadline setters deliberately do nothing.
type duplexPipe struct {
	read, write net.Conn
}

func (c *duplexPipe) Read(p []byte) (int, error)     { return c.read.Read(p) }
func (c *duplexPipe) Write(p []byte) (int, error)    { return c.write.Write(p) }
func (c *duplexPipe) Close() error                   { return errors.Join(c.read.Close(), c.write.Close()) }
func (c *duplexPipe) CloseWrite() error              { return c.write.Close() }
func (c *duplexPipe) CloseRead() error               { return c.read.Close() }
func (c *duplexPipe) LocalAddr() net.Addr            { return c.read.LocalAddr() }
func (c *duplexPipe) RemoteAddr() net.Addr           { return c.read.RemoteAddr() }
func (*duplexPipe) SetDeadline(time.Time) error      { return nil }
func (*duplexPipe) SetReadDeadline(time.Time) error  { return nil }
func (*duplexPipe) SetWriteDeadline(time.Time) error { return nil }

func TestConcurrentReadWriteBothHalfClosesAndClose(t *testing.T) {
	read, peerWrite := net.Pipe()
	write, peerRead := net.Pipe()
	defer peerWrite.Close()
	defer peerRead.Close()
	c, err := New(context.Background(), &duplexPipe{read: read, write: write}, Options{ReadBufferBytes: 3, WriteChunkBytes: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	results := make(chan error, 24)
	start := make(chan struct{})
	var operations sync.WaitGroup
	for index := range 24 {
		operations.Add(1)
		go func() {
			defer operations.Done()
			<-start
			var err error
			switch index % 6 {
			case 0:
				_, err = c.Read(make([]byte, 4))
			case 1:
				_, err = c.Write([]byte("data"))
			case 2:
				err = c.CloseWrite()
			case 3:
				err = c.SetDeadline(time.Now().Add(time.Second))
			case 4:
				err = c.Close()
			case 5:
				err = c.CloseRead()
			}
			results <- err
		}()
	}
	close(start)
	finished := make(chan struct{})
	go func() { operations.Wait(); close(finished) }()
	await(t, finished)
	await(t, c.Done())
	for range 24 {
		err := await(t, results)
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("concurrent shutdown produced an unexpected result", err)
		}
	}
}

type blockedHalfClose struct {
	noopDeadlines
	entered chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *blockedHalfClose) CloseWrite() error {
	close(c.entered)
	<-c.closed
	return net.ErrClosed
}

func (c *blockedHalfClose) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestCloseWriteDeadlineActivelyInterruptsUnderlyingHalfClose(t *testing.T) {
	a, peer := net.Pipe()
	defer peer.Close()
	raw := &blockedHalfClose{noopDeadlines: noopDeadlines{a}, entered: make(chan struct{}), closed: make(chan struct{})}
	c, err := New(context.Background(), raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result := make(chan error, 1)
	go func() { result <- c.CloseWrite() }()
	await(t, raw.entered)
	if err := c.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	requireTimeout(t, await(t, result))
	await(t, c.Done())
}

type observedDuplex struct {
	*duplexPipe
	entered chan struct{}
}

func (c *observedDuplex) Write(p []byte) (int, error) {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	return c.duplexPipe.Write(p)
}

func TestCloseWriteWaitsForWholeAdmittedWriteAndKeepsReadDirection(t *testing.T) {
	read, peerWrite := net.Pipe()
	write, peerRead := net.Pipe()
	defer peerWrite.Close()
	defer peerRead.Close()
	raw := &observedDuplex{duplexPipe: &duplexPipe{read: read, write: write}, entered: make(chan struct{}, 1)}
	c, err := New(context.Background(), raw, Options{WriteChunkBytes: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	written, halfClosed := make(chan ioResult, 1), make(chan error, 1)
	go func() { n, err := c.Write([]byte("complete-request")); written <- ioResult{n, err} }()
	await(t, raw.entered)
	go func() { halfClosed <- c.CloseWrite() }()
	request, err := io.ReadAll(peerRead)
	if err != nil || string(request) != "complete-request" {
		t.Fatal("half-close truncated an already admitted multi-chunk Write", err)
	}
	if got := await(t, written); got.n != len(request) || got.err != nil {
		t.Fatal("admitted Write did not finish before half-close", got.err)
	}
	if err := await(t, halfClosed); err != nil {
		t.Fatal(err)
	}
	responded := make(chan error, 1)
	go func() { _, err := peerWrite.Write([]byte("reply")); responded <- err }()
	var reply [5]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "reply" {
		t.Fatal("half-close blocked the opposite direction", err)
	}
	if err := await(t, responded); err != nil {
		t.Fatal(err)
	}
}

func TestCloseReadStopsPendingReadsDiscardsRingAndPreservesWrites(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending-read", true: "unconsumed-ring"}[buffered], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				read, peerWrite := net.Pipe()
				write, peerRead := net.Pipe()
				defer peerWrite.Close()
				defer peerRead.Close()
				c, err := New(context.Background(), &duplexPipe{read: read, write: write}, Options{ReadBufferBytes: 8, ReadChunkBytes: 3})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if !c.SupportsReadHalfClose() || !c.SupportsHalfClose() {
					t.Fatal("method-declared directional capabilities were lost")
				}
				pending := make(chan ioResult, 1)
				output := bytes.Repeat([]byte{'?'}, 8)
				if buffered {
					if _, err := peerWrite.Write([]byte("unread")); err != nil {
						t.Fatal(err)
					}
				} else {
					go func() { n, err := c.Read(output); pending <- ioResult{n, err} }()
				}
				// All other goroutines are durably blocked: this proves the read
				// is already waiting (or the completed pump has filled the ring).
				synctest.Wait()
				if buffered {
					c.mu.Lock()
					size := c.readSize
					c.mu.Unlock()
					if size != 6 {
						t.Fatal("fixture did not retain the unread ring payload")
					}
				}
				if err := c.CloseRead(); err != nil {
					t.Fatal(err)
				}
				if err := c.CloseRead(); err != nil {
					t.Fatal("read half-close was not idempotent", err)
				}
				if !buffered {
					got := await(t, pending)
					if got.n != 0 || !errors.Is(got.err, io.ErrClosedPipe) {
						t.Fatal("pending read survived read-half-close", got.err)
					}
				}
				if n, err := c.Read(output); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
					t.Fatal("closed read direction consumed buffered data", n, err)
				}
				if !bytes.Equal(output, bytes.Repeat([]byte{'?'}, 8)) {
					t.Fatal("read-half-close copied discarded data into caller memory")
				}
				c.mu.Lock()
				size, readers, clean := c.readSize, c.activeReads, bytes.Equal(c.readBuffer, make([]byte, len(c.readBuffer)))
				c.mu.Unlock()
				if size != 0 || readers != 0 || !clean {
					t.Fatal("successful read-half-close retained unread data or admitted Read calls")
				}
				select {
				case <-c.readDone:
				default:
					t.Fatal("successful read-half-close did not join the read pump")
				}
				select {
				case <-c.Done():
					t.Fatal("read-half-close became a full close")
				default:
				}
				written := make(chan error, 1)
				go func() { _, err := c.Write([]byte("reply")); written <- err }()
				var reply [5]byte
				if _, err := io.ReadFull(peerRead, reply[:]); err != nil || string(reply[:]) != "reply" {
					t.Fatal("read-half-close destroyed the reverse write direction", err)
				}
				if err := await(t, written); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

type lateReadHalf struct {
	*duplexPipe
	release chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (c *lateReadHalf) Read(p []byte) (int, error) {
	close(c.entered)
	<-c.release
	return copy(p, "late"), io.EOF
}
func (c *lateReadHalf) CloseRead() error {
	c.once.Do(func() { close(c.release) })
	return c.duplexPipe.CloseRead()
}
func (c *lateReadHalf) Close() error {
	c.once.Do(func() { close(c.release) })
	return c.duplexPipe.Close()
}

func TestCloseReadRejectsBytesReturnedByInterruptedRawRead(t *testing.T) {
	read, peerWrite := net.Pipe()
	write, peerRead := net.Pipe()
	defer peerWrite.Close()
	defer peerRead.Close()
	raw := &lateReadHalf{duplexPipe: &duplexPipe{read: read, write: write}, release: make(chan struct{}), entered: make(chan struct{})}
	c, err := New(context.Background(), raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	await(t, raw.entered)
	if err := c.CloseRead(); err != nil {
		t.Fatal(err)
	}
	var output [4]byte
	if n, err := c.Read(output[:]); n != 0 || !errors.Is(err, io.ErrClosedPipe) || output != [4]byte{} {
		t.Fatal("interrupted underlying read repopulated a closed read direction", n, err)
	}
	c.mu.Lock()
	size := c.readSize
	c.mu.Unlock()
	if size != 0 {
		t.Fatal("late raw bytes survived the read-half-close")
	}
}

type declaredHalves struct {
	*duplexPipe
	readAllowed, writeAllowed bool
	readCalls, writeCalls     atomic.Int64
}

func (c *declaredHalves) SupportsHalfClose() bool     { return c.writeAllowed }
func (c *declaredHalves) SupportsReadHalfClose() bool { return c.readAllowed }
func (c *declaredHalves) CloseRead() error {
	c.readCalls.Add(1)
	return c.duplexPipe.CloseRead()
}
func (c *declaredHalves) CloseWrite() error {
	c.writeCalls.Add(1)
	return c.duplexPipe.CloseWrite()
}

func TestNestedAdaptersPreserveExplicitUnsupportedHalfCloses(t *testing.T) {
	for _, capabilities := range []struct {
		name        string
		read, write bool
	}{{"neither", false, false}, {"read-only", true, false}, {"write-only", false, true}} {
		t.Run(capabilities.name, func(t *testing.T) {
			read, peerWrite := net.Pipe()
			write, peerRead := net.Pipe()
			defer peerWrite.Close()
			defer peerRead.Close()
			raw := &declaredHalves{duplexPipe: &duplexPipe{read: read, write: write}, readAllowed: capabilities.read, writeAllowed: capabilities.write}
			inner, err := New(context.Background(), raw, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer inner.Close()
			outer, err := New(context.Background(), inner, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer outer.Close()
			for _, c := range []*Conn{inner, outer} {
				if c.SupportsReadHalfClose() != capabilities.read || c.SupportsHalfClose() != capabilities.write {
					t.Fatal("adapter repromoted explicitly unsupported method-set capabilities")
				}
				if !capabilities.read && !errors.Is(c.CloseRead(), ErrUnsupported) {
					t.Fatal("unsupported read-half-close did not fail explicitly")
				}
				if !capabilities.write && !errors.Is(c.CloseWrite(), ErrUnsupported) {
					t.Fatal("unsupported write-half-close did not fail explicitly")
				}
			}
			if raw.readCalls.Load() != 0 || raw.writeCalls.Load() != 0 {
				t.Fatal("unsupported half-close reached the underlying stream")
			}
			incoming := make(chan error, 1)
			go func() { _, err := peerWrite.Write([]byte("in")); incoming <- err }()
			var input [2]byte
			if _, err := io.ReadFull(outer, input[:]); err != nil || string(input[:]) != "in" {
				t.Fatal("unsupported half-close changed read behavior", err)
			}
			if err := await(t, incoming); err != nil {
				t.Fatal(err)
			}
			outgoing := make(chan error, 1)
			go func() { _, err := outer.Write([]byte("out")); outgoing <- err }()
			var output [3]byte
			if _, err := io.ReadFull(peerRead, output[:]); err != nil || string(output[:]) != "out" {
				t.Fatal("unsupported half-close changed write behavior", err)
			}
			if err := await(t, outgoing); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type blockedReadHalf struct {
	*duplexPipe
	entered chan struct{}
	release chan struct{}
}

func (c *blockedReadHalf) CloseRead() error {
	close(c.entered)
	<-c.release
	return net.ErrClosed
}

func TestCloseContextBudgetIncludesAnAdmittedCloseRead(t *testing.T) {
	read, peerWrite := net.Pipe()
	write, peerRead := net.Pipe()
	defer peerWrite.Close()
	defer peerRead.Close()
	raw := &blockedReadHalf{duplexPipe: &duplexPipe{read: read, write: write}, entered: make(chan struct{}), release: make(chan struct{})}
	c, err := New(context.Background(), raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result := make(chan error, 2)
	go func() { result <- c.CloseRead() }()
	await(t, raw.entered)
	go func() { result <- c.CloseRead() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err = c.CloseContext(ctx)
	if !errors.Is(err, ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("full shutdown ignored an admitted read-half-close", err)
	}
	select {
	case <-c.Done():
		t.Fatal("Done falsely completed while raw.CloseRead was still active")
	default:
	}
	// This intentionally broken carrier did not interrupt CloseRead when closed.
	// Releasing it demonstrates that incomplete shutdown remains joinable.
	close(raw.release)
	for range 2 {
		if err := await(t, result); !errors.Is(err, net.ErrClosed) {
			t.Fatal("concurrent read-half-close did not leave on full shutdown", err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, c.Done())
}
