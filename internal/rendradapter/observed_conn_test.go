package rendradapter

import (
	"net"
	"testing"
	"time"
)

// A carrier through a dead relay dials without error, as Xray connects the
// outbound only on the first bytes, and then ends unread: that is the lane's
// failure (13 §4.4). One that carried bytes back, or that this side closed,
// is an ordinary close.
func TestObservedConnReportsACarrierThatEndsUnread(t *testing.T) {
	cases := []struct {
		name       string
		peer       func(net.Conn)
		closeFirst bool
		wantFailed int32
	}{
		{name: "ended unread", peer: func(c net.Conn) { _ = c.Close() }, wantFailed: 1},
		{name: "carried bytes", peer: func(c net.Conn) { _, _ = c.Write([]byte("x")); _ = c.Close() }},
		{name: "closed here", peer: func(net.Conn) {}, closeFirst: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			observer := &countingObserver{}
			gateFailed := 0
			conn := newObservedConn(local, observer, func(error) { gateFailed++ })
			if tc.closeFirst {
				_ = conn.Close()
			}
			go tc.peer(remote)
			buf := make([]byte, 8)
			for {
				if _, err := conn.Read(buf); err != nil {
					break
				}
			}
			_, _ = conn.Read(buf)
			_ = conn.Close()
			_ = remote.Close()
			if got := observer.failed.Load(); got != tc.wantFailed {
				t.Fatalf("LaneFailed %d times, want %d", got, tc.wantFailed)
			}
			if gateFailed != int(tc.wantFailed) {
				t.Fatalf("gate heard %d failures, want %d", gateFailed, tc.wantFailed)
			}
			if got := observer.closed.Load(); got != 1 {
				t.Fatalf("LaneClosed %d times, want 1", got)
			}
		})
	}
}

// A carrier through a relay cut off without a reset is neither answered nor
// ended; after laneAnswerTimeout its lane is reported failed so the planner
// moves on (15 fault/relay-partition). The carrier stays Rendr's.
func TestObservedConnReportsACarrierLeftUnanswered(t *testing.T) {
	saved := laneAnswerTimeout
	laneAnswerTimeout = 20 * time.Millisecond
	defer func() { laneAnswerTimeout = saved }()
	local, remote := net.Pipe()
	defer remote.Close()
	observer := &countingObserver{}
	conn := newObservedConn(local, observer, nil)
	deadline := time.Now().Add(2 * time.Second)
	for observer.failed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := observer.failed.Load(); got != 1 {
		t.Fatalf("LaneFailed %d times, want 1", got)
	}
	_ = conn.Close()
	if got := observer.failed.Load(); got != 1 {
		t.Fatalf("LaneFailed %d times after the close, want 1", got)
	}
	// An answered carrier is not reported, however long it then idles.
	local, remote = net.Pipe()
	defer remote.Close()
	answered := &countingObserver{}
	conn = newObservedConn(local, answered, nil)
	go func() { _, _ = remote.Write([]byte("a")) }()
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	_ = conn.Close()
	if got := answered.failed.Load(); got != 0 {
		t.Fatalf("an answered carrier was reported failed %d times", got)
	}
}
