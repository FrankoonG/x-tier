package rendradapter

import (
	"net"
	"testing"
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
			conn := &observedConn{Conn: local, observer: observer, failed: func(error) { gateFailed++ }}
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
