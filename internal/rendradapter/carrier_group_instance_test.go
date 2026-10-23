package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// Group lanes carry no pinned terminal. When two lanes of one group reach
// different Rendr instances, Rendr v2 itself keeps the session on the
// instance that answered its OPEN: the other lane is refused with
// instance_mismatch and never admits a session or reaches egress there.
func TestGroupLanesReachingAnotherInstanceAreRefusedWithInstanceMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bound, other, origin := newTestRuntime(t), newTestRuntime(t), newTestRuntime(t)
	echo := startEcho(t)
	var otherEgress atomic.Int32
	if err := bound.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	if err := other.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		otherEgress.Add(1)
		return nil, errors.New("a lane to another instance reached egress")
	}); err != nil {
		t.Fatal(err)
	}

	// Lane "a" reaches the bound instance until it is cut; lane "b" is down
	// until the session has opened on "a" and then reaches the other one.
	// A dial of "b" before that fails at once rather than waiting: the
	// opening race (internal/sched) starts an OPEN on "b" when "a" has not
	// won within its stagger, and a waiting attempt would deliver that OPEN
	// to the other instance later, which admits it as a race loser. That
	// is the race, not the instance check this test is about.
	var mu sync.Mutex
	var aCut bool
	var aConns []net.Conn
	var bDials atomic.Int32
	releaseB := make(chan struct{})
	inject := func(ctx context.Context, server *Runtime) (net.Conn, error) {
		left, right := net.Pipe()
		if err := server.InjectCarrier(ctx, testOriginClaim, right); err != nil {
			_ = left.Close()
			_ = right.Close()
			return nil, err
		}
		return left, nil
	}
	laneA := func(ctx context.Context) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if aCut {
			return nil, errors.New("lane a is cut")
		}
		conn, err := inject(ctx, bound)
		if err == nil {
			aConns = append(aConns, conn)
		}
		return conn, err
	}
	laneB := func(ctx context.Context) (net.Conn, error) {
		select {
		case <-releaseB:
		default:
			return nil, errors.New("lane b is not up yet")
		}
		bDials.Add(1)
		return inject(ctx, other)
	}
	group := &CarrierBinding{Strategy: "selector", Children: []*CarrierBinding{
		{Name: "a", Dial: laneA},
		{Name: "b", Dial: laneB},
	}}
	conn, err := origin.DialWithCarrier(ctx, "split-group", destinationFromAddr(t, echo.Addr().String()), group)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("bytes over the bound instance")
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload over lane a = %q, %v", got, err)
	}

	// Cut lane a for good and let lane b dial: its carrier reaches the other
	// instance, which is not the session's, so Rendr refuses it and the
	// session, left without a live carrier, ends as lost.
	mu.Lock()
	aCut = true
	for _, c := range aConns {
		_ = c.Close()
	}
	mu.Unlock()
	close(releaseB)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, err = io.Copy(io.Discard, conn)
	if err == nil {
		t.Fatal("session survived on a lane that reached another instance")
	}
	if !errors.Is(err, rendr.ErrSessionLost) || !strings.Contains(err.Error(), "instance_mismatch") {
		t.Fatalf("session end = %v, want ErrSessionLost caused by instance_mismatch", err)
	}
	t.Logf("session end: %v", err)
	if bDials.Load() == 0 {
		t.Fatal("lane b was never dialled")
	}
	if status := other.Status(); status.TotalAccepted != 0 || otherEgress.Load() != 0 {
		t.Fatalf("the other instance admitted the session: accepted=%d egress=%d", status.TotalAccepted, otherEgress.Load())
	}
	if status := bound.Status(); status.TotalAccepted != 1 {
		t.Fatalf("bound instance accepted %d sessions, want 1", status.TotalAccepted)
	}
}
