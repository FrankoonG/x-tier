package xrayrt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type acceptedCounter struct {
	appstats.Counter
	accepted chan int64
}

func (c *acceptedCounter) Add(n int64) int64 {
	value := c.Counter.Add(n)
	select {
	case c.accepted <- n:
	default:
	}
	return value
}

func awaitDirectional[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("directional pipe operation exceeded its test budget")
		var zero T
		return zero
	}
}

func directionalPipeFixture(t *testing.T, limit int32) (*directionalConn, *pipe.Reader, *pipe.Writer, []*acceptedCounter) {
	t.Helper()
	requests, output := pipe.New(pipe.WithSizeLimit(limit))
	input, replies := pipe.New(pipe.WithSizeLimit(limit))
	counters := []*acceptedCounter{{accepted: make(chan int64, 8)}, {accepted: make(chan int64, 8)}}
	var wrapped buf.Writer = output
	for _, counter := range counters {
		wrapped = &dispatcher.SizeStatWriter{Counter: counter, Writer: wrapped}
	}
	conn, err := newDirectionalPipeConn(&transport.Link{Reader: input, Writer: wrapped})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		requests.Interrupt()
		replies.Interrupt()
	})
	return conn, requests, replies, counters
}

func TestDirectionalPipeClosedWriterReportsZeroAcceptedBytes(t *testing.T) {
	conn, requests, _, counters := directionalPipeFixture(t, 0)
	requests.Interrupt()
	if n, err := conn.Write([]byte("must-not-count")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed pipe write = (%d, %v), want zero accepted bytes", n, err)
	}
	for _, counter := range counters {
		if counter.Value() != 0 {
			t.Fatal("rejected bytes reached a dispatcher stats wrapper")
		}
	}
}

func TestDirectionalPipeBlockedWriteCloseReportsOnlyAcceptedPrefix(t *testing.T) {
	conn, requests, _, counters := directionalPipeFixture(t, 0)
	payload := bytes.Repeat([]byte{'p'}, 2*directionalWriteChunkBytes+7)
	type result struct {
		n   int
		err error
	}
	written := make(chan result, 1)
	go func() { n, err := conn.Write(payload); written <- result{n, err} }()
	if accepted := awaitDirectional(t, counters[0].accepted); accepted != directionalWriteChunkBytes {
		t.Fatal("first block was not accepted at the bounded size", accepted)
	}
	// A zero-limit Xray pipe accepts its first block, then backpressures the
	// next while the first remains queued. No reader drains this fixture yet.
	select {
	case got := <-written:
		t.Fatal("write did not remain backpressured", got)
	case <-time.After(20 * time.Millisecond):
	}
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	if err := awaitDirectional(t, closed); err != nil {
		t.Fatal(err)
	}
	got := awaitDirectional(t, written)
	if got.n != directionalWriteChunkBytes || got.err == nil {
		t.Fatalf("interrupted write = (%d, %v), want only the first block", got.n, got.err)
	}
	for _, counter := range counters {
		if counter.Value() != directionalWriteChunkBytes {
			t.Fatal("failed block was included in stats", counter.Value())
		}
	}
	retained, err := io.ReadAll(&buf.BufferedReader{Reader: requests})
	if err != nil || !bytes.Equal(retained, payload[:directionalWriteChunkBytes]) {
		t.Fatal("Close discarded accepted bytes or delivered a failed suffix", len(retained), err)
	}
}

func TestDirectionalPipeReadHalfCloseDropsBufferedRemainderAndKeepsWrite(t *testing.T) {
	conn, requests, replies, _ := directionalPipeFixture(t, 0)
	if !conn.SupportsHalfClose() || !conn.SupportsReadHalfClose() {
		t.Fatal("known pipe capabilities were not exposed")
	}
	if err := replies.WriteMultiBuffer(buf.MergeBytes(nil, []byte("cached-reply"))); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if n, err := conn.Read(first[:]); n != 1 || err != nil || first[0] != 'c' {
		t.Fatal("failed to populate owned read buffering", n, err)
	}
	if err := conn.CloseRead(); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(first[:]); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatal("read-half close leaked retained input", n, err)
	}
	conn.readMu.Lock()
	retained := !conn.buffered.Buffer.IsEmpty()
	conn.readMu.Unlock()
	if retained {
		t.Fatal("read-half close retained pooled buffers")
	}
	if n, err := conn.Write([]byte("write-still-open")); n != 16 || err != nil {
		t.Fatal("read-half close destroyed writes", n, err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(&buf.BufferedReader{Reader: requests})
	if err != nil || string(request) != "write-still-open" {
		t.Fatal("opposite direction did not drain", string(request), err)
	}
}

func TestDirectionalPipeCloseInterruptsPendingReadAndQueuedHalfClose(t *testing.T) {
	conn, _, _, counters := directionalPipeFixture(t, 0)
	read := make(chan error, 1)
	written := make(chan error, 1)
	half := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 8)); read <- err }()
	go func() { _, err := conn.Write(make([]byte, 2*directionalWriteChunkBytes)); written <- err }()
	awaitDirectional(t, counters[0].accepted)
	go func() { half <- conn.CloseWrite() }()
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	if err := awaitDirectional(t, closed); err != nil {
		t.Fatal(err)
	}
	if err := awaitDirectional(t, read); err == nil {
		t.Fatal("pending read returned success after full close")
	}
	if err := awaitDirectional(t, written); err == nil {
		t.Fatal("backpressured write returned success after full close")
	}
	if err := awaitDirectional(t, half); !errors.Is(err, net.ErrClosed) {
		t.Fatal("queued CloseWrite survived full close", err)
	}
}

func TestDirectionalPipeHalfCloseDrainsRequestThenFinalReply(t *testing.T) {
	conn, requests, replies, counters := directionalPipeFixture(t, 8)
	request := bytes.Repeat([]byte("request"), 6000)
	reply := bytes.Repeat([]byte("final-reply"), 7000)
	remote := make(chan error, 1)
	go func() {
		got, err := io.ReadAll(&buf.BufferedReader{Reader: requests})
		if err != nil || !bytes.Equal(got, request) {
			remote <- errors.New("request did not drain to EOF")
			return
		}
		if err := replies.WriteMultiBuffer(buf.MergeBytes(nil, reply)); err != nil {
			remote <- err
			return
		}
		remote <- replies.Close()
	}()
	if n, err := conn.Write(request); n != len(request) || err != nil {
		t.Fatal("multi-block request write failed", n, err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, reply) {
		t.Fatal("half-close truncated final reverse reply", len(got), err)
	}
	if err := awaitDirectional(t, remote); err != nil {
		t.Fatal(err)
	}
	for _, counter := range counters {
		if counter.Value() != int64(len(request)) {
			t.Fatal("multi-block stats differed from actual pipe acceptance", counter.Value())
		}
	}
}

type unknownDirectionalWriter struct{ called bool }

func (w *unknownDirectionalWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.called = true
	buf.ReleaseMulti(mb)
	return nil
}

func TestDirectionalPipeRejectsUnknownWriterAndCyclicStatsWrappers(t *testing.T) {
	reader, output := pipe.New()
	defer reader.Interrupt()
	defer output.Close()
	unknown := &unknownDirectionalWriter{}
	cycle := &dispatcher.SizeStatWriter{Counter: &appstats.Counter{}}
	cycle.Writer = cycle
	var missing *pipe.Writer
	for _, writer := range []buf.Writer{unknown, cycle, missing, &dispatcher.SizeStatWriter{Writer: output}} {
		if conn, err := newDirectionalPipeConn(&transport.Link{Reader: reader, Writer: writer}); conn != nil || !errors.Is(err, ErrUnsupported) {
			t.Fatal("unverified atomic acceptance boundary was admitted", err)
		}
	}
	if unknown.called {
		t.Fatal("unknown writer was probed using application traffic")
	}
}

func TestXrayDefaultDispatcherWriteHalfClosePreservesFinalFramedReply(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	request := bytes.Repeat([]byte("framed-request"), 3000)
	reply := bytes.Repeat([]byte("final-reply"), 9000)
	halfClosed := make(chan struct{})
	remote := make(chan error, 1)
	go func() {
		peer, err := listener.Accept()
		if err != nil {
			remote <- err
			return
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, len(request))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, request) {
			remote <- errors.New("real Xray request did not reach TCP origin")
			return
		}
		// freedom does not currently translate pipe EOF into remote TCP FIN.
		// This test deliberately frames the request and only claims that
		// closing the dispatcher's output leaves the final response intact.
		select {
		case <-halfClosed:
		case <-time.After(3 * time.Second):
			remote <- errors.New("client did not close its dispatcher output")
			return
		}
		_, err = peer.Write(reply)
		remote <- err
	}()
	config := baseCoreConfig()
	config.Outbound = append(config.Outbound, freedomOutbound("gen-8/directional", ""))
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := NewXrayStreamDialer(instance)(ctx, "gen-8/directional", "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	half, ok := conn.(interface {
		CloseWrite() error
		SupportsHalfClose() bool
		SupportsReadHalfClose() bool
	})
	if !ok || !half.SupportsHalfClose() || !half.SupportsReadHalfClose() {
		t.Fatal("real default dispatcher did not expose verified pipe capabilities")
	}
	if n, err := conn.Write(request); n != len(request) || err != nil {
		t.Fatal("real Xray multi-block write failed", n, err)
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	close(halfClosed)
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, reply) {
		t.Fatal("real Xray final reply was truncated", len(got), err)
	}
	if err := awaitDirectional(t, remote); err != nil {
		t.Fatal(err)
	}
}
