package xrayegress

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

func nativeTestContext(parent context.Context, tag string, shared net.Conn) context.Context {
	ctx := session.ContextWithInbound(parent, &session.Inbound{Tag: tag, Conn: shared})
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.TCPDestination(xnet.DomainAddress("localhost"), 12345)}})
}

func nativeTestHandler(t *testing.T, authorize func(context.Context) error) *NativeHandler {
	t.Helper()
	h, err := NewNativeDirect("native-direct", authorize)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func allowNativeTestTag(ctx context.Context) error {
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Tag == "native" {
		return nil
	}
	return ErrNativeUnauthorized
}

func TestNativeHandlerRequiresInboundAndCurrentAuthorityBeforeAndAfterDial(t *testing.T) {
	if _, err := NewNativeDirect("native", nil); !errors.Is(err, ErrNativeUnauthorized) {
		t.Fatal("native Direct handler allowed an absent authority check")
	}
	for _, scenario := range []string{"no-inbound", "carrier", "node", "removed-during-dial"} {
		t.Run(scenario, func(t *testing.T) {
			var checks, dials atomic.Int64
			h := nativeTestHandler(t, func(ctx context.Context) error {
				if checks.Add(1) > 1 && scenario == "removed-during-dial" {
					return ErrNativeUnauthorized
				}
				return allowNativeTestTag(ctx)
			})
			origin, peer := net.Pipe()
			defer origin.Close()
			defer peer.Close()
			h.owner.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				dials.Add(1)
				if network != "tcp" || address != "localhost:12345" {
					t.Error("native target did not preserve local DNS/TCP semantics")
				}
				return origin, nil
			}
			link, client := newEgressLinkPair()
			defer client.Close()
			ctx := nativeTestContext(context.Background(), "native", nil)
			switch scenario {
			case "no-inbound":
				ctx = session.ContextWithOutbounds(context.Background(), session.OutboundsFromContext(ctx))
			case "carrier", "node":
				ctx = nativeTestContext(context.Background(), scenario, nil)
			}
			tracker := new(egressErrorTracker)
			ctx = session.TrackedConnectionError(ctx, tracker)
			h.Dispatch(ctx, link)
			assertOneEgressError(t, tracker, ErrNativeUnauthorized)
			wantDials := int64(0)
			if scenario == "removed-during-dial" {
				wantDials = 1
				if checks.Load() != 2 {
					t.Fatal("native authority was not rechecked after dialing")
				}
			}
			if dials.Load() != wantDials {
				t.Fatal("unauthorized native request dialed an origin")
			}
			assertConnReadClosed(t, client)
			if scenario == "removed-during-dial" {
				assertConnReadClosed(t, peer)
			}
		})
	}
}

type nativeBlockingReader struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *nativeBlockingReader) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Read(p)
}

type nativeCloseCounter struct {
	net.Conn
	closed atomic.Int64
}

func (c *nativeCloseCounter) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func TestNativeCancelAndHandlerCloseInterruptOnlyRequestWrappers(t *testing.T) {
	for _, action := range []string{"cancel-inbound", "close-handler"} {
		t.Run(action, func(t *testing.T) {
			h := nativeTestHandler(t, allowNativeTestTag)
			origin, originPeer := net.Pipe()
			defer originPeer.Close()
			h.owner.dial = func(context.Context, string, string) (net.Conn, error) { return origin, nil }
			request, requestPeer := net.Pipe()
			defer requestPeer.Close()
			owned := &nativeBlockingReader{Conn: request, started: make(chan struct{})}
			link := &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: &buf.BufferedReader{Reader: buf.NewReader(owned)}}, Writer: buf.NewWriter(owned)}
			shared, sharedPeer := net.Pipe()
			defer sharedPeer.Close()
			defer shared.Close()
			unrelated := &nativeCloseCounter{Conn: shared}
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { h.Dispatch(nativeTestContext(parent, "native", unrelated), link); close(done) }()
			waitForSignal(t, owned.started, "blocked native request")
			if action == "cancel-inbound" {
				cancel()
			} else {
				closed := make(chan error, 1)
				go func() { closed <- h.Close() }()
				if err := waitForError(t, closed, "native handler close"); err != nil {
					t.Fatal(err)
				}
			}
			waitForSignal(t, done, "native dispatch cancellation")
			if unrelated.closed.Load() != 0 {
				t.Fatal("native request cancellation closed shared Inbound.Conn")
			}
			assertConnReadClosed(t, requestPeer)
			assertConnReadClosed(t, originPeer)
		})
	}
}

func TestNativeHandlerInstancesHaveIndependentLifetime(t *testing.T) {
	first, second := nativeTestHandler(t, allowNativeTestTag), nativeTestHandler(t, allowNativeTestTag)
	var clients []*egressLinkPeer
	var done []chan struct{}
	for _, h := range []*NativeHandler{first, second} {
		origin, originPeer := net.Pipe()
		defer originPeer.Close()
		h.owner.dial = func(context.Context, string, string) (net.Conn, error) { return origin, nil }
		go func() { _, _ = io.Copy(originPeer, originPeer) }()
		link, client := newEgressLinkPair()
		clients = append(clients, client)
		defer client.Close()
		finished := make(chan struct{})
		done = append(done, finished)
		go func() { h.Dispatch(nativeTestContext(context.Background(), "native", nil), link); close(finished) }()
		mustConnWrite(t, client, []byte("before"))
		if got := mustConnReadFull(t, client, 6); string(got) != "before" {
			t.Fatal("native handler emitted non-user bytes")
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	waitForSignal(t, done[0], "first native instance close")
	mustConnWrite(t, clients[1], []byte("still-alive"))
	if got := mustConnReadFull(t, clients[1], 11); string(got) != "still-alive" {
		t.Fatal("closing one native handler affected another")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	waitForSignal(t, done[1], "second native instance close")
}
