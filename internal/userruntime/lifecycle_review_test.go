package userruntime

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// The underlying net.Pipe write has already completed. Holding its return here
// models a descheduled I/O goroutine before metering settlement; Close may
// interrupt the transport but must not pretend that settlement has joined.
type reviewWriteReturnGate struct {
	net.Conn
	returned chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (c *reviewWriteReturnGate) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.once.Do(func() { close(c.returned) })
	<-c.release
	return n, err
}
func reviewManagedUser() configstore.User {
	return configstore.User{Version: configstore.UserVersion, ID: "review-user", Username: "review-login", Enabled: true, MaxSessions: 1, TrafficLimitBytes: 1024, InboundIDs: []string{"review-inbound"}, Credentials: map[string]configstore.UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-review-password"}}}
}

func TestReviewCloseAndPolicyResetWaitForReservedIOSettlement(t *testing.T) {
	for _, mode := range []string{"manager-close", "policy-reset"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			store, err := statestore.Open(filepath.Join(t.TempDir(), "review-config.json"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			m, err := New(ctx, store)
			if err != nil {
				t.Fatal(err)
			}
			u := reviewManagedUser()
			if err := m.Apply(ctx, map[string]configstore.User{u.ID: u}); err != nil {
				t.Fatal(err)
			}
			lease, err := m.Acquire(ctx, u.ID, SessionInfo{InboundID: "review-inbound", Network: "tcp", Target: "127.0.0.1:1"})
			if err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			defer b.Close()
			gate := &reviewWriteReturnGate{Conn: a, returned: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(gate.release) }) }
			conn := lease.WrapConn(gate)
			defer func() {
				release()
				_ = conn.Close()
				closeCtx, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				if err := m.Close(closeCtx); err != nil {
					t.Error(err)
				}
			}()
			writeDone := make(chan error, 1)
			readDone := make(chan error, 1)
			go func() { _, err := conn.Write([]byte("data")); writeDone <- err }()
			go func() { raw := make([]byte, 4); _, err := io.ReadFull(b, raw); readDone <- err }()
			select {
			case <-gate.returned:
			case <-time.After(3 * time.Second):
				t.Fatal("metered write never reached post-transport settlement boundary")
			}
			if err := <-readDone; err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			reserved := m.ledger.Users[u.ID].ReservedBytes
			m.mu.Unlock()
			if reserved != 4 {
				t.Fatal("write did not reserve before payload delivery", reserved)
			}
			operationCtx, cancelOperation := context.WithTimeout(ctx, 3*time.Second)
			defer cancelOperation()
			operationDone := make(chan error, 1)
			if mode == "manager-close" {
				go func() { operationDone <- m.Close(operationCtx) }()
			} else {
				next := u
				next.TrafficResetGeneration = 2
				go func() { operationDone <- m.Apply(operationCtx, map[string]configstore.User{next.ID: next}) }()
			}
			select {
			case <-lease.Context().Done():
			case <-time.After(time.Second):
				t.Fatal("lifecycle operation did not cancel the admitted I/O")
			}
			select {
			case err := <-operationDone:
				t.Fatalf("lifecycle returned before settlement joined: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			if len(m.Sessions(u.ID)) != 1 {
				t.Fatal("closing session disappeared while it still owned a ledger reservation")
			}
			// A second real manager must not acquire the protected store while the
			// first owner still has an I/O settlement pending.
			if replacement, err := New(ctx, store); err == nil {
				_ = replacement.Close(ctx)
				t.Fatal("usage owner released before in-flight I/O completed")
			}
			release()
			select {
			case err := <-writeDone:
				if err != nil {
					t.Fatal("settlement of delivered bytes failed", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("metered write did not join")
			}
			select {
			case err := <-operationDone:
				if err != nil {
					t.Fatal("ordinary in-flight settlement was treated as corrupt/reserved reset", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("lifecycle did not join settlement")
			}
			if mode == "manager-close" {
				replacement, err := New(ctx, store)
				if err != nil {
					t.Fatal("closed manager retained ownership after I/O joined", err)
				}
				defer replacement.Close(ctx)
				view := replacement.Snapshot(u.ID)
				if len(view) != 1 || view[0].UploadBytes != 4 || view[0].ReservedBytes != 0 || view[0].UncertainBytes != 0 {
					t.Fatal("completed close lost exact settled usage", view)
				}
			} else {
				view := m.Snapshot(u.ID)
				if len(view) != 1 || view[0].ResetGeneration != 2 || view[0].ChargedBytes != 0 || !view[0].Healthy {
					t.Fatal("reset ran before old reservation settled or failed owner", view)
				}
				if err := lease.beginIO(); !errors.Is(err, ErrDenied) {
					t.Fatal("retired lease admitted another I/O", err)
				}
			}
		})
	}
}
