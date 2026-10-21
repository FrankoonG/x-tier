package xrayrt

import (
	"context"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestSessionStreamLeaseKeepsGenerationAcrossCarrierReconnect(t *testing.T) {
	backend := newFakeBackend()
	var tags []string
	manager := NewManager(backend, func(_ context.Context, tag, _, _ string) (net.Conn, error) {
		tags = append(tags, tag)
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	})
	defer manager.Close()
	config := testGenerationConfig(t)
	if _, err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	lease, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	first, err := lease.Dial(context.Background(), "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	if _, err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if len(backend.removedIDs()) != 0 {
		t.Fatal("session's generation was removed between paths")
	}
	second, err := lease.Dial(context.Background(), "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = second.Close()
	if !reflect.DeepEqual(tags, []string{"gen-1/edge", "gen-1/edge"}) {
		t.Fatalf("reconnect changed generation: %v", tags)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(backend.removedIDs(), []uint64{1}) {
		t.Fatal("session did not release the retired generation")
	}
	if _, err := lease.Dial(context.Background(), "example.test:443"); err == nil {
		t.Fatal("closed session lease still dialed")
	}
}

func TestSessionStreamLeaseClosesLateDialAfterPinClose(t *testing.T) {
	started, unblock := make(chan struct{}), make(chan struct{})
	client, peer := net.Pipe()
	defer peer.Close()
	manager := NewManager(newFakeBackend(), func(_ context.Context, _, _, _ string) (net.Conn, error) {
		close(started)
		<-unblock // A dialer may return a connection after cancellation.
		return client, nil
	})
	defer manager.CloseNow()
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	lease, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := lease.Dial(context.Background(), "example.test:443")
		if conn != nil {
			_ = conn.Close()
		}
		done <- err
	}()
	<-started
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	close(unblock)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("closed session returned a late physical carrier")
		}
	case <-time.After(time.Second):
		t.Fatal("late carrier retirement did not finish")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("late carrier was not closed")
	}
	if err := manager.CloseNow(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerShutdownClosesSessionPins(t *testing.T) {
	manager := NewManager(newFakeBackend(), nil)
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	lease, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.CloseNow(); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if status := manager.Status(); len(status.Draining) != 0 {
		t.Fatal("closed session pin kept a generation alive")
	}
}

func TestSessionStreamLeaseSeparatesAttemptFromCarrierLifetime(t *testing.T) {
	var carrierContext context.Context
	manager := NewManager(newFakeBackend(), func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		carrierContext = ctx
		left, right := net.Pipe()
		_ = right.Close()
		return left, nil
	})
	defer manager.CloseNow()
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	lease, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	attempt, cancelAttempt := context.WithCancel(context.Background())
	carrier, err := lease.Dial(attempt, "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	cancelAttempt() // Rendr does this immediately after successful reattach.
	if carrierContext.Err() != nil {
		t.Fatal("successful carrier inherited a finished attempt's cancellation")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-carrierContext.Done():
	case <-time.After(time.Second):
		t.Fatal("session close did not cancel Xray carrier context")
	}
}

func TestSessionStreamLeaseCallerCancellationClosesLateDial(t *testing.T) {
	started := make(chan struct{})
	left, right := net.Pipe()
	defer right.Close()
	manager := NewManager(newFakeBackend(), func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return left, nil
	})
	defer manager.CloseNow()
	if _, err := manager.Apply(context.Background(), testGenerationConfig(t)); err != nil {
		t.Fatal(err)
	}
	lease, err := manager.PinStream("edge")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		connection, err := lease.Dial(ctx, "example.test:443")
		if connection != nil {
			_ = connection.Close()
		}
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled call returned a late carrier")
		}
	case <-time.After(time.Second):
		t.Fatal("caller cancellation did not reach Xray dial")
	}
	if manager.Status().Current.RefCount != 1 {
		t.Fatal("canceled attempt retained a connection generation ref")
	}
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := right.Read(make([]byte, 1)); err == nil {
		t.Fatal("late returned connection was left open")
	}
}
