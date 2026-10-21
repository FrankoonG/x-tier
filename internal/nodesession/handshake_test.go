package nodesession

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Models carriers that accept deadline setters without implementing them.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (noDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (noDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

func TestHandshakeWatchdogStopsBindingStallsWithoutCarrierDeadlines(t *testing.T) {
	for _, side := range []role{clientRole, serverRole} {
		name := "client-awaiting-confirmation"
		if side == serverRole {
			name = "server-awaiting-binding"
		}
		t.Run(name, func(t *testing.T) {
			f := newPairFixture(t)
			cfg, peerCfg, peerSide := f.client, f.server, serverRole
			if side == serverRole {
				cfg, peerCfg, peerSide = f.server, f.client, clientRole
			}
			cfg.HandshakeBudget = 300 * time.Millisecond
			assertStalledBindingAborts(t, cfg, side, peerCfg, peerSide, time.Second)
		})
	}
}

func TestInitialAuthorizationExpiryBoundsBindingWatchdog(t *testing.T) {
	f := newPairFixture(t)
	expiry := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	setFixtureValidity(f, expiry)
	// A zero budget keeps the production 15s maximum. The much earlier
	// authorization expiry must actively abort this stalled binding exchange.
	assertStalledBindingAborts(t, f.server, serverRole, f.client, clientRole, 3*time.Second)
}

func assertStalledBindingAborts(t *testing.T, cfg Config, side role, peerCfg Config, peerSide role, bound time.Duration) {
	t.Helper()
	view, err := verifyView(context.Background(), peerCfg, peerSide, HandshakePhase)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := certificateFor(peerCfg, view)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	result := make(chan connectResult, 1)
	started := time.Now()
	go func() {
		conn, err := connect(context.Background(), noDeadlineConn{a}, cfg, side)
		result <- connectResult{conn, err}
	}()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{cert}, NextProtos: []string{ALPN}, SessionTicketsDisabled: true,
		InsecureSkipVerify: true, ClientAuth: tls.RequireAnyClientCert}
	var peer *tls.Conn
	if peerSide == clientRole {
		peer = tls.Client(noDeadlineConn{b}, tlsConfig)
	} else {
		peer = tls.Server(noDeadlineConn{b}, tlsConfig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	if err := peer.HandshakeContext(ctx); err != nil {
		t.Fatal("test did not reach the post-TLS binding exchange", err)
	}
	if side == clientRole {
		if _, err := readFrame(peer, 1); err != nil {
			t.Fatal("client did not send its binding before the stall", err)
		}
	}
	select {
	case outcome := <-result:
		if outcome.connection != nil || !errors.Is(outcome.err, ErrBinding) {
			t.Fatalf("stalled binding returned conn=%v err=%v", outcome.connection != nil, outcome.err)
		}
	case <-ctx.Done():
		t.Fatal("binding stall outlived its active watchdog")
	}
	if time.Since(started) > bound || cfg.Owner.InUse() != 0 {
		t.Fatal("failed handshake retained its owner slot or exceeded the bound")
	}
}

func TestReadySessionOutlivesHandshakeBudgetAndCleanup(t *testing.T) {
	f := newPairFixture(t)
	f.ignoreDeadlines = true
	f.client.HandshakeBudget, f.server.HandshakeBudget = 200*time.Millisecond, 200*time.Millisecond
	client, server := connectedFixture(t, f)
	select {
	case <-client.Done():
		t.Fatal("handshake cleanup aborted a ready client")
	case <-server.Done():
		t.Fatal("handshake cleanup aborted a ready server")
	case <-time.After(300 * time.Millisecond):
	}
	written := make(chan error, 1)
	go func() { _, err := client.Write([]byte("still-ready")); written <- err }()
	var payload [11]byte
	if _, err := io.ReadFull(server, payload[:]); err != nil || string(payload[:]) != "still-ready" {
		t.Fatal("ready session failed after its handshake budget", err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	f.clientRevoke()
	awaitDone(t, client.Done())
	if f.client.Owner.InUse() != 0 {
		t.Fatal("lifetime revocation watcher was removed with handshake watchdog")
	}
}

func TestAbortWatchdogStopJoinsStartedCallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entered, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	stop := abortOnCancellation(ctx, func() { close(entered); <-release })
	cancel()
	awaitDone(t, entered)
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned while the abort callback could still close a connection")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	awaitDone(t, stopped)
	stop() // Deferred cleanup may call stop again after explicit success cleanup.
}

func TestHandshakeBudgetCannotExceedMaximum(t *testing.T) {
	for _, budget := range []time.Duration{-1, HandshakeTimeout + time.Nanosecond} {
		f := newPairFixture(t)
		f.client.HandshakeBudget = budget
		client, server, ce, se := connectFixture(t, f)
		if client != nil || server != nil || !errors.Is(ce, ErrConfig) || se == nil {
			t.Fatal("invalid handshake budget was admitted")
		}
	}
}
