package hysteria

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newConcurrentSession constructs only the datagram-session state. The write
// callback replaces QUIC I/O so these tests can exercise the lock boundaries
// without changing the production cleanup interval or waiting for idle expiry.
func newConcurrentSession(id uint32) (*udpSessionManager, *InterConn) {
	manager := &udpSessionManager{
		m: make(map[uint32]*InterConn), udpIdleTimeout: time.Minute,
	}
	connection := &InterConn{id: id, ch: make(chan []byte, 16), time: time.Now()}
	connection.write = func([]byte) error { return nil }
	connection.close = func() {
		manager.Lock()
		manager.close(connection)
		manager.Unlock()
	}
	manager.m[id] = connection
	return manager, connection
}

func awaitSessionWorkers(t *testing.T, group *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() { group.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent session cleanup did not finish")
	}
}

func TestInterConnConcurrentReadWriteCloseAndCleanup(t *testing.T) {
	for round := range 32 {
		manager, connection := newConcurrentSession(uint32(round + 1))
		var writes atomic.Int64
		connection.write = func(packet []byte) error {
			if binary.BigEndian.Uint32(packet[:4]) != connection.id {
				t.Error("datagram session ID was not preserved")
			}
			writes.Add(1)
			return nil
		}
		start := make(chan struct{})
		var group sync.WaitGroup
		group.Add(5)
		go func() {
			defer group.Done()
			<-start
			for range 512 {
				// Each call owns its buffer, as required by net.Conn.Write.
				if _, err := connection.Write(make([]byte, 12)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
					t.Error("unexpected concurrent write error")
					return
				}
			}
		}()
		go func() {
			defer group.Done()
			<-start
			packet := make([]byte, 16)
			for {
				if _, err := connection.Read(packet); err != nil {
					if !errors.Is(err, io.EOF) {
						t.Error("closed reader did not finish with EOF")
					}
					return
				}
			}
		}()
		go func() {
			defer group.Done()
			<-start
			for range 512 {
				manager.feed(connection.id, make([]byte, 12))
			}
		}()
		go func() {
			defer group.Done()
			<-start
			for range 128 {
				// Use the clock argument, not a modified production timeout.
				manager.cleanIdle(time.Now().Add(2 * time.Minute))
			}
		}()
		go func() {
			defer group.Done()
			<-start
			for range 128 {
				_ = connection.Close()
			}
		}()
		close(start)
		awaitSessionWorkers(t, &group)
		if !connection.closed.Load() {
			t.Fatal("session did not close")
		}
		manager.RLock()
		remaining := len(manager.m)
		manager.RUnlock()
		if remaining != 0 {
			t.Fatal("closed session remained in the manager")
		}
		before := writes.Load()
		if count, err := connection.Write(make([]byte, 12)); count != 0 || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("write after close was accepted")
		}
		if writes.Load() != before {
			t.Fatal("write after close reached the transport")
		}
	}
}

func TestUDPManagerCleanupConcurrentShutdown(t *testing.T) {
	for range 64 {
		manager, connection := newConcurrentSession(7)
		start := make(chan struct{})
		var group sync.WaitGroup
		group.Add(3)
		go func() {
			defer group.Done()
			<-start
			for range 512 {
				if !manager.cleanIdle(time.Now()) {
					return
				}
			}
		}()
		go func() {
			defer group.Done()
			<-start
			for range 512 {
				connection.Update()
			}
		}()
		go func() {
			defer group.Done()
			<-start
			// The same exclusive state transition used when run's QUIC
			// receiver exits. cleanIdle must read closed under this lock.
			manager.Lock()
			manager.closed = true
			for _, session := range manager.m {
				manager.close(session)
			}
			manager.Unlock()
		}()
		close(start)
		awaitSessionWorkers(t, &group)
		if manager.cleanIdle(time.Now()) {
			t.Fatal("cleanup did not observe manager shutdown")
		}
		if _, err := manager.udp(); err == nil {
			t.Fatal("closed manager accepted a new session")
		}
		if _, err := connection.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
			t.Fatal("manager shutdown did not release blocked readers")
		}
	}
}

func TestUDPManagerCleanupPreservesActiveSessions(t *testing.T) {
	manager, expired := newConcurrentSession(1)
	now := time.Now()
	expired.time = now.Add(-2 * time.Minute)
	active := &InterConn{id: 2, ch: make(chan []byte, 1), time: now}
	manager.m[active.id] = active
	if !manager.cleanIdle(now) {
		t.Fatal("running manager stopped cleanup")
	}
	if !expired.closed.Load() || active.closed.Load() {
		t.Fatal("cleanup closed the wrong session")
	}
	manager.RLock()
	kept := manager.m[active.id] == active && len(manager.m) == 1
	manager.RUnlock()
	if !kept {
		t.Fatal("active session was removed")
	}
	manager.Lock()
	manager.close(active)
	manager.Unlock()
}

func TestInterConnWriteCallbackMayCloseSession(t *testing.T) {
	manager, connection := newConcurrentSession(3)
	connection.write = func([]byte) error { return connection.Close() }
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		if count, err := connection.Write(make([]byte, 8)); count != 8 || err != nil {
			t.Error("in-flight write callback could not close its session")
		}
	}()
	awaitSessionWorkers(t, &group)
	manager.RLock()
	remaining := len(manager.m)
	manager.RUnlock()
	if remaining != 0 {
		t.Fatal("reentrant write closure did not remove the session")
	}
}
