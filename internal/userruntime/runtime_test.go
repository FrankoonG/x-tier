package userruntime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func usageUser(limit uint64) configstore.User {
	return configstore.User{Version: 1, ID: "alice", Username: "alice", Enabled: true, InboundIDs: []string{"entry"}, TrafficLimitBytes: limit}
}
func usageManager(t *testing.T, store *statestore.Store, limit uint64) *Manager {
	t.Helper()
	m, err := New(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Apply(context.Background(), map[string]configstore.User{"alice": usageUser(limit)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := m.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return m
}
func usageLease(t *testing.T, m *Manager) *Lease {
	t.Helper()
	l, err := m.Acquire(context.Background(), "alice", SessionInfo{InboundID: "entry", Network: "tcp", Target: "example.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
func TestUsageReservationSurvivesCrashWithoutQuotaRefund(t *testing.T) {
	path, err := filepath.Abs(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := usageManager(t, store, 10)
	lease := usageLease(t, m)
	if _, n, err := lease.reserve(true, 7, true); err != nil || n != 7 {
		t.Fatal(n, err)
	}
	_ = lease.Close()
	if err = m.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened := usageManager(t, store, 10)
	view := reopened.Snapshot("alice")
	if len(view) != 1 || view[0].UncertainBytes != 7 || view[0].UploadBytes != 0 || view[0].ChargedBytes != 7 || view[0].ReservedBytes != 0 {
		t.Fatal("unsettled reservation was refunded or called observed traffic", view)
	}
	newLease := usageLease(t, reopened)
	id, n, err := newLease.reserve(true, 5, false)
	if err != nil || n != 3 {
		t.Fatal("remaining quota was not shared with crash reservation", n, err)
	}
	if err = newLease.settle(id, n); err != nil {
		t.Fatal(err)
	}
	if _, _, err = newLease.reserve(false, 1, true); !errors.Is(err, ErrQuota) {
		t.Fatal("quota exceeded after restart", err)
	}
	_ = newLease.Close()
	reset := usageUser(10)
	reset.TrafficResetGeneration = 12
	if err = reopened.Apply(context.Background(), map[string]configstore.User{"alice": reset}); err != nil {
		t.Fatal(err)
	}
	if view = reopened.Snapshot("alice"); view[0].ChargedBytes != 0 || view[0].ResetGeneration != 12 {
		t.Fatal(view)
	}
	last := usageLease(t, reopened)
	id, _, err = last.reserve(true, 4, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = last.settle(id, 4); err != nil {
		t.Fatal(err)
	}
	_ = last.Close()
	if err = reopened.Apply(context.Background(), map[string]configstore.User{"alice": usageUser(10)}); err != nil {
		t.Fatal(err)
	}
	if view = reopened.Snapshot("alice"); view[0].ChargedBytes != 4 || view[0].ResetGeneration != 12 {
		t.Fatal("old config reset persisted usage", view)
	}
}
func TestUserStreamQuotaCountsBothDirectionsAndAcceptedBytes(t *testing.T) {
	m := usageManager(t, nil, 9)
	lease := usageLease(t, m)
	raw, peer := net.Pipe()
	defer peer.Close()
	conn := lease.WrapConn(raw)
	defer conn.Close()
	server := make(chan error, 1)
	go func() {
		request := make([]byte, 4)
		_, err := io.ReadFull(peer, request)
		if err == nil && !bytes.Equal(request, []byte("ping")) {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			_, err = peer.Write([]byte("reply-too-long"))
		}
		server <- err
	}()
	if n, err := conn.Write([]byte("ping")); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	response := make([]byte, 32)
	n, err := conn.Read(response)
	if n != 5 || !errors.Is(err, ErrQuota) || string(response[:n]) != "reply" {
		t.Fatal(n, err)
	}
	// Every byte that moved is charged; the lease settles what it reserved
	// later (credit.go).
	if view := m.Snapshot("alice"); view[0].ChargedBytes != 9 || view[0].UploadBytes+view[0].DownloadBytes+view[0].ReservedBytes != 9 {
		t.Fatal(view)
	}
	if sessions := m.Sessions("alice"); len(sessions) != 1 || sessions[0].MeteredUploadBytes > 4 || sessions[0].MeteredDownloadBytes > 5 || !sessions[0].MeteringHealthy {
		t.Fatal("live flow counters count more than the settled application bytes", sessions)
	}
	if _, err = conn.Write([]byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatal(err)
	}
	// The refused write settled the upload credit: the live counter has it.
	if sessions := m.Sessions("alice"); len(sessions) != 1 || sessions[0].MeteredUploadBytes != 4 {
		t.Fatal("the settled upload is not counted", sessions)
	}
	_ = conn.Close()
	// Closing settles the rest exactly.
	if view := m.Snapshot("alice"); view[0].UploadBytes != 4 || view[0].DownloadBytes != 5 || view[0].ReservedBytes != 0 || view[0].ChargedBytes != 9 {
		t.Fatal("close did not settle exactly", view)
	}
	select {
	case <-server:
	case <-time.After(time.Second):
		t.Fatal("stream server did not stop")
	}
}
func TestUserDeadlineInterruptsRateWaitAndPolicyExpiry(t *testing.T) {
	m := usageManager(t, nil, 0)
	u := usageUser(0)
	u.UploadBytesPerSecond = 1
	u.MaxSessions = 1
	if err := m.Apply(context.Background(), map[string]configstore.User{"alice": u}); err != nil {
		t.Fatal(err)
	}
	l := usageLease(t, m)
	raw, peer := net.Pipe()
	defer peer.Close()
	conn := l.WrapConn(raw)
	defer conn.Close()
	if _, err := m.Acquire(context.Background(), "alice", SessionInfo{InboundID: "entry", Network: "tcp"}); !errors.Is(err, ErrCapacity) {
		t.Fatal("session limit ignored", err)
	}
	if !l.policy.upload.AllowN(time.Now(), maxPacket) {
		t.Fatal("rate fixture could not consume burst")
	}
	result := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("x")); result <- err }()
	_ = conn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("rate wait ignored changed write deadline")
	}
	if m.Snapshot("alice")[0].ChargedBytes != 0 {
		t.Fatal("deadline consumed traffic quota")
	}
}
