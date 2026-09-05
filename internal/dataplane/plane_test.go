package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/proxy"
)

const testVLESSUUID = "d342d11e-d424-4583-b36e-524ab1f0afa4"

func TestTwoPlanesCarryAuthenticatedSOCKSThroughRemoteXrayEgress(t *testing.T) {
	origin, originDone := startHalfCloseOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)

	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 2<<20)
	for index := range payload {
		payload[index] = byte(index * 29)
	}
	want := sha256.Sum256(payload)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	closeWriter, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("SOCKS connection %T does not support CloseWrite", conn)
	}
	if err := closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(response); got != hex.EncodeToString(want[:]) {
		t.Fatalf("origin response = %q, want %x", got, want)
	}
	select {
	case got := <-originDone:
		if got != want {
			t.Fatalf("origin hash = %x, want %x", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("origin did not observe request EOF")
	}

	aStatus := a.Status()
	bStatus := b.Status()
	if aStatus.AppliedRevision != 1 || aStatus.Rendr.TotalClient != 1 {
		t.Fatalf("entry status = %+v", aStatus)
	}
	if bStatus.AppliedRevision != 1 || bStatus.Rendr.TotalAccepted != 1 {
		t.Fatalf("terminal status = %+v", bStatus)
	}
	assertBoundListener(t, aStatus, "xtier-user-socks", aSOCKS)
	assertBoundListener(t, bStatus, "xtier-node-vless", bCarrier)
}

func TestTwoPlanesSupportCertifiedConcurrentSOCKSStreams(t *testing.T) {
	const sessions = 256
	origin := startEchoOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)

	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	connections := make([]net.Conn, sessions)
	connectionsClosed := false
	closeConnections := func() {
		if connectionsClosed {
			return
		}
		connectionsClosed = true
		for _, conn := range connections {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	defer closeConnections()
	dialer, err := proxy.SOCKS5(
		"tcp",
		aSOCKS,
		&proxy.Auth{User: "terminal", Password: "entry-secret"},
		&net.Dialer{Timeout: 30 * time.Second},
	)
	if err != nil {
		t.Fatal(err)
	}
	// Establish each stream completely before opening the next one. This keeps
	// the assertion focused on active-stream capacity; burst admission is
	// covered separately by the VM regression probe.
	for index := range sessions {
		conn, dialErr := dialer.Dial("tcp", origin)
		if dialErr != nil {
			t.Fatalf("SOCKS dial %d/%d: %v", index+1, sessions, dialErr)
		}
		connections[index] = conn
		time.Sleep(25 * time.Millisecond)
	}

	var aStatus, bStatus Status
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		aStatus, bStatus = a.Status(), b.Status()
		if aStatus.Rendr.ActiveClient == sessions && bStatus.Rendr.ActiveAccepted == sessions {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if aStatus.Rendr.ActiveClient != sessions || bStatus.Rendr.ActiveAccepted != sessions {
		t.Fatalf(
			"active sessions client=%d/%d server=%d/%d client_error=%q server_error=%q",
			aStatus.Rendr.ActiveClient, aStatus.Rendr.TotalClient,
			bStatus.Rendr.ActiveAccepted, bStatus.Rendr.TotalAccepted,
			aStatus.Rendr.LastError, bStatus.Rendr.LastError,
		)
	}

	transferResults := make(chan error, sessions)
	for index, conn := range connections {
		go func() {
			if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				transferResults <- err
				return
			}
			payload := []byte{byte(index), byte(index >> 8)}
			if _, err := conn.Write(payload); err != nil {
				transferResults <- err
				return
			}
			response := make([]byte, len(payload))
			_, err := io.ReadFull(conn, response)
			if err == nil && !bytes.Equal(response, payload) {
				err = errors.New("echo payload mismatch")
			}
			transferResults <- err
		}()
	}
	var transferFailures []string
	for range sessions {
		if err := <-transferResults; err != nil {
			transferFailures = append(transferFailures, err.Error())
		}
	}
	if len(transferFailures) != 0 {
		t.Fatalf(
			"concurrent SOCKS transfers failed=%d first=%q client=%+v server=%+v",
			len(transferFailures), transferFailures[0], a.Status().Rendr, b.Status().Rendr,
		)
	}
	halfCloseResults := make(chan error, sessions)
	for _, conn := range connections {
		go func() {
			closer, ok := conn.(interface{ CloseWrite() error })
			if !ok {
				halfCloseResults <- rendradapter.ErrHalfCloseUnsupported
				return
			}
			if err := closer.CloseWrite(); err != nil {
				halfCloseResults <- err
				return
			}
			if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				halfCloseResults <- err
				return
			}
			var trailing [1]byte
			n, err := conn.Read(trailing[:])
			if n != 0 || !errors.Is(err, io.EOF) {
				err = fmt.Errorf("read after half-close = (%d, %v), want (0, EOF)", n, err)
			} else {
				err = nil
			}
			halfCloseResults <- err
		}()
	}
	for range sessions {
		if err := <-halfCloseResults; err != nil {
			t.Fatalf("concurrent SOCKS half-close: %v", err)
		}
	}
	closeConnections()
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		aStatus, bStatus = a.Status(), b.Status()
		if aStatus.Rendr.ActiveClient == 0 && bStatus.Rendr.ActiveAccepted == 0 &&
			aStatus.Rendr.PendingCleanup == 0 && bStatus.Rendr.PendingCleanup == 0 &&
			xrayStatusQuiescent(aStatus.Xray) && xrayStatusQuiescent(bStatus.Xray) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("sessions did not quiesce after close: client=%+v server=%+v", aStatus, bStatus)
}

func xrayStatusQuiescent(status xrayrt.Status) bool {
	return status.Current != nil && status.Current.RefCount == 0 && len(status.Draining) == 0
}

func TestTerminalNodeResolvesDomainOnceBeforeFixedXrayEgress(t *testing.T) {
	origin := startEchoOrigin(t)
	originHost, originPort, err := net.SplitHostPort(origin)
	if err != nil {
		t.Fatal(err)
	}
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	var lookupCalls atomic.Int32
	b.egressLookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookupCalls.Add(1)
		if network != "ip" || host != "only-b.example.test" {
			return nil, fmt.Errorf("unexpected terminal lookup %q %q", network, host)
		}
		return []netip.Addr{netip.MustParseAddr(originHost)}, nil
	}
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort("ONLY-B.example.test.", originPort))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("terminal DNS ownership")
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, response); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()
	if string(response) != string(payload) {
		t.Fatalf("response = %q, want %q", response, payload)
	}
	if calls := lookupCalls.Load(); calls != 1 {
		t.Fatalf("terminal DNS calls = %d, want 1", calls)
	}
}

func TestFixedXrayEgressSurvivesHandshakeContextCancellation(t *testing.T) {
	origin := startEchoOrigin(t)
	originHost, originPort, err := net.SplitHostPort(origin)
	if err != nil {
		t.Fatal(err)
	}
	parsedPort, err := strconv.ParseUint(originPort, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	bCarrier := reserveAddress(t)
	cfg := terminalConfig(bCarrier)
	principal := singleCarrierAccount(t, cfg)
	b, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	request := rendradapter.EgressRequest{
		Claim: rendradapter.FlowClaim{
			Origin: rendradapter.OriginClaim{
				ClaimedPeerNodeID: cfg.Peers[0].NodeID,
				InboundTag:        xrayconfig.NodeVLESSTag,
				PrincipalHandle:   principal,
				Assurance:         "xray_bearer",
			},
			FlowID:         [16]byte{1},
			PeerInstanceID: rendradapter.PeerInstanceID{1},
		},
		Destination: rendradapter.Destination{Host: originHost, Port: uint16(parsedPort)},
	}
	dialCtx, cancelDial := context.WithCancel(context.Background())
	conn, err := b.dialEgress(dialCtx, request)
	if err != nil {
		cancelDial()
		t.Fatal(err)
	}
	defer conn.Close()
	cancelDial()
	assertConnEcho(t, conn, []byte("ready session outlives handshake context"))
}

func TestTerminalNodeRejectsMixedDNSAnswersBeforeOriginDial(t *testing.T) {
	originListener, origin := listenTestOrigin(t)
	t.Cleanup(func() { _ = originListener.Close() })
	originHost, originPort, err := net.SplitHostPort(origin)
	if err != nil {
		t.Fatal(err)
	}
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	var lookupCalls atomic.Int32
	b.egressLookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookupCalls.Add(1)
		if network != "ip" || host != "mixed.example.test" {
			return nil, fmt.Errorf("unexpected terminal lookup %q %q", network, host)
		}
		return []netip.Addr{netip.MustParseAddr(originHost), netip.MustParseAddr("127.0.0.1")}, nil
	}
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort("mixed.example.test", originPort))
	if err == nil {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		_, writeErr := conn.Write([]byte("must not reach origin"))
		var one [1]byte
		_, readErr := conn.Read(one[:])
		_ = conn.Close()
		if writeErr == nil && readErr == nil {
			t.Fatal("mixed DNS answer carried application data")
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for lookupCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if calls := lookupCalls.Load(); calls != 1 {
		t.Fatalf("terminal DNS calls = %d, want 1", calls)
	}
	if err := originListener.(*net.TCPListener).SetDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	accepted, acceptErr := originListener.Accept()
	if accepted != nil {
		_ = accepted.Close()
		t.Fatal("origin accepted a connection for a mixed DNS answer")
	}
	var netErr net.Error
	if !errors.As(acceptErr, &netErr) || !netErr.Timeout() {
		t.Fatalf("origin accept error = %v, want timeout", acceptErr)
	}
}

func TestTwoPlanesPropagateOriginCloseBeforeSOCKSClientClose(t *testing.T) {
	originListener, originAddress := listenTestOrigin(t)
	t.Cleanup(func() { _ = originListener.Close() })
	originDone := make(chan error, 1)
	go func() {
		conn, acceptErr := originListener.Accept()
		if acceptErr != nil {
			originDone <- acceptErr
			return
		}
		request := make([]byte, len("request"))
		_, readErr := io.ReadFull(conn, request)
		if readErr == nil && string(request) != "request" {
			readErr = fmt.Errorf("origin request = %q", request)
		}
		if readErr == nil {
			_, readErr = conn.Write([]byte("response"))
		}
		originDone <- errors.Join(readErr, conn.Close())
	}()

	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", originAddress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("request")); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	response := make([]byte, len("response"))
	if _, err := io.ReadFull(conn, response); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if string(response) != "response" {
		_ = conn.Close()
		t.Fatalf("response = %q", response)
	}
	terminalRead := make(chan error, 1)
	go func() {
		var one [1]byte
		_, readErr := conn.Read(one[:])
		terminalRead <- readErr
	}()
	select {
	case readErr := <-terminalRead:
		if !errors.Is(readErr, io.EOF) {
			_ = conn.Close()
			t.Fatalf("terminal read = %v, want EOF", readErr)
		}
	case <-time.After(10 * time.Second):
		_ = conn.Close()
		t.Fatal("origin close did not reach the SOCKS client")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-originDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("origin did not finish")
	}
}

func TestApplyBindFailureRestoresPreviousInboundAndAppliedRevision(t *testing.T) {
	origin := startEchoOrigin(t)
	bCarrier := reserveAddress(t)
	oldSOCKS := reserveAddress(t)
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	newSOCKS := blocker.Addr().String()

	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(oldSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })
	assertSOCKSEcho(t, oldSOCKS, origin)

	metadataOnly := entryConfig(oldSOCKS, bCarrier)
	metadataOnly.Revision = 2
	metadataOnly.Node.DisplayName = "metadata-only revision"
	previousAuthorization := a.activeEgressAuthorization()
	if err := a.Apply(context.Background(), metadataOnly); err != nil {
		t.Fatal(err)
	}
	if status := a.Status(); status.AppliedRevision != 2 || status.EgressAuthorizationRevision != 2 ||
		a.activeEgressAuthorization() != previousAuthorization {
		t.Fatalf("metadata-only apply status = %+v", status)
	}

	candidate := entryConfig(newSOCKS, bCarrier)
	candidate.Revision = 3
	if err := a.Apply(context.Background(), candidate); err == nil {
		t.Fatal("bind-conflicting configuration applied")
	}
	status := a.Status()
	if status.State != "degraded" || status.AppliedRevision != 2 || status.AttemptedRevision != 3 ||
		status.EgressAuthorizationRevision != 2 || status.LastError == "" {
		t.Fatalf("failed apply status = %+v", status)
	}
	assertBoundListener(t, status, "xtier-user-socks", oldSOCKS)
	assertSOCKSEcho(t, oldSOCKS, origin)

	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	status = a.Status()
	if status.State != "running" || status.AppliedRevision != 3 ||
		status.EgressAuthorizationRevision != 3 || status.LastError != "" {
		t.Fatalf("recovered apply status = %+v", status)
	}
	assertBoundListener(t, status, "xtier-user-socks", newSOCKS)
	assertSOCKSEcho(t, newSOCKS, origin)
	if conn, err := net.DialTimeout("tcp", oldSOCKS, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("old SOCKS listener remained reachable after successful replacement")
	}
}

func TestDisabledExitPeerCandidateIsRejectedWithoutDisruptingSOCKS(t *testing.T) {
	origin := startEchoOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)

	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	candidate := entryConfig(aSOCKS, bCarrier)
	candidate.Revision = 2
	candidate.Peers[0].Enabled = false
	if err := a.Apply(context.Background(), candidate); err == nil || !strings.Contains(err.Error(), "config.inbound_exit_peer_unavailable") {
		t.Fatalf("disabled exit peer candidate error = %v", err)
	}
	status := a.Status()
	if status.AppliedRevision != 1 || status.AttemptedRevision != 2 || status.LastError == "" {
		t.Fatalf("rejected candidate status = %+v", status)
	}
	assertBoundListener(t, status, "xtier-user-socks", aSOCKS)
	assertSOCKSEcho(t, aSOCKS, origin)
}

func TestDisabledExitPeerAndDependentInboundApplyAsUnavailable(t *testing.T) {
	origin := startEchoOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)

	b, err := Start(context.Background(), terminalConfig(bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })
	assertSOCKSEcho(t, aSOCKS, origin)

	disabled := entryConfig(aSOCKS, bCarrier)
	disabled.Revision = 2
	disabled.Peers[0].Enabled = false
	disabled.Peers[0].DisabledCause = "maintenance"
	disabled.NodeInbound[0].Enabled = false
	disabled.NodeInbound[0].DisabledCause = configstore.ExitPeerDisabledInboundCause
	if err := a.Apply(context.Background(), disabled); err != nil {
		t.Fatal(err)
	}
	status := a.Status()
	if status.AppliedRevision != 2 || status.AttemptedRevision != 2 || status.LastError != "" {
		t.Fatalf("disabled apply status = %+v", status)
	}
	assertListenerState(t, status, xrayconfig.UserSOCKSTag, aSOCKS, "unavailable")
	if conn, err := net.DialTimeout("tcp", aSOCKS, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("disabled dependent SOCKS listener remained reachable")
	}

	restored := entryConfig(aSOCKS, bCarrier)
	restored.Revision = 3
	if err := a.Apply(context.Background(), restored); err != nil {
		t.Fatal(err)
	}
	assertBoundListener(t, a.Status(), xrayconfig.UserSOCKSTag, aSOCKS)
	assertSOCKSEcho(t, aSOCKS, origin)
}

func TestRevokingInboundPeerClosesExistingCarrierAndRejectsNewFlows(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*configstore.Config)
	}{
		{name: "disable", mutate: func(cfg *configstore.Config) { cfg.Peers[0].Enabled = false }},
		{name: "rotate credential", mutate: func(cfg *configstore.Config) {
			profile := cfg.XrayProfiles["carrier-in"]
			profile.VLESS.UUID = "7f6ec3bb-d3bd-420f-a083-8b850bb2fe56"
			cfg.XrayProfiles["carrier-in"] = profile
		}},
		{name: "remove inbound direction", mutate: func(cfg *configstore.Config) {
			cfg.Peers[0].Direction = route.DirectionOutbound
			cfg.Peers[0].GatewayAddr = "127.0.0.1:2443"
			delete(cfg.NodeEgressGrants, cfg.Peers[0].NodeID)
		}},
		{name: "delete peer", mutate: func(cfg *configstore.Config) {
			delete(cfg.NodeEgressGrants, cfg.Peers[0].NodeID)
			cfg.Peers = nil
		}},
		{name: "reassign peer and credential", mutate: func(cfg *configstore.Config) {
			grant := cfg.NodeEgressGrants[cfg.Peers[0].NodeID]
			delete(cfg.NodeEgressGrants, cfg.Peers[0].NodeID)
			cfg.Peers[0].NodeID = "node-0000000000000000000000000000000c"
			grant.SourceNodeID = cfg.Peers[0].NodeID
			cfg.NodeEgressGrants[grant.SourceNodeID] = grant
			profile := cfg.XrayProfiles["carrier-in"]
			profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
			cfg.XrayProfiles["carrier-in"] = profile
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			origin, accepted, received := startObservedEchoOrigin(t)
			bCarrier := reserveAddress(t)
			aSOCKS := reserveAddress(t)
			b, err := Start(context.Background(), terminalConfig(bCarrier))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, b) })
			a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, a) })

			dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dialer.Dial("tcp", origin)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			before := []byte("before-revocation")
			if _, err := conn.Write(before); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, len(before))
			if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != string(before) {
				t.Fatalf("pre-revocation echo=%q err=%v", echo, err)
			}
			select {
			case <-accepted:
			case <-time.After(2 * time.Second):
				t.Fatal("origin did not observe the initial flow")
			}

			previousRuntime := b.currentRendr()
			revoked := terminalConfig(bCarrier)
			revoked.Revision = 2
			test.mutate(&revoked)
			revocationDeadline := time.Now().Add(2 * time.Second)
			if err := b.Apply(context.Background(), revoked); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(revocationDeadline) {
				t.Fatal("authorization update exceeded the two-second revocation budget")
			}
			if current := b.currentRendr(); current == previousRuntime {
				t.Fatal("carrier authorization changed without rotating the rendr runtime")
			}
			_ = conn.SetDeadline(revocationDeadline)
			after := []byte("after-revocation")
			_, writeErr := conn.Write(after)
			postEcho := make([]byte, len(after))
			_, readErr := io.ReadFull(conn, postEcho)
			if writeErr == nil && readErr == nil {
				t.Fatalf("revoked carrier echoed post-revocation data: %q", postEcho)
			}
			assertOriginClosedBefore(t, received, before, revocationDeadline)
			contextDialer, ok := dialer.(proxy.ContextDialer)
			if !ok {
				t.Fatalf("SOCKS dialer %T does not support bounded dialing", dialer)
			}
			rejectCtx, cancelReject := context.WithTimeout(context.Background(), 2*time.Second)
			rejectedConn, rejectedErr := contextDialer.DialContext(rejectCtx, "tcp", origin)
			cancelReject()
			if rejectedConn != nil {
				_ = rejectedConn.SetDeadline(time.Now().Add(2 * time.Second))
				probe := []byte("new-flow-after-revocation")
				_, writeErr := rejectedConn.Write(probe)
				echo := make([]byte, len(probe))
				_, readErr := io.ReadFull(rejectedConn, echo)
				_ = rejectedConn.Close()
				if writeErr == nil && readErr == nil {
					t.Fatalf("revoked peer carried a new SOCKS payload: %q", echo)
				}
			}
			if rejectedErr == nil && rejectedConn == nil {
				t.Fatal("SOCKS dial returned neither a connection nor an error")
			}
			select {
			case <-accepted:
				t.Fatal("origin accepted a post-revocation flow")
			case <-time.After(250 * time.Millisecond):
			}
			restored := terminalConfig(bCarrier)
			restored.Revision = 3
			if err := b.Apply(context.Background(), restored); err != nil {
				t.Fatalf("restore admitted peer for bounded cleanup: %v", err)
			}
		})
	}
}

func TestFailStopClosesAcceptedSessionAndSameRevisionRestoresTraffic(t *testing.T) {
	origin, accepted, received := startObservedEchoOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	bConfig := terminalConfig(bCarrier)
	b, err := Start(context.Background(), bConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, b) })
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })
	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before := []byte("before-fail-stop")
	if _, err := conn.Write(before); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(before))
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != string(before) {
		t.Fatalf("pre-fail-stop echo=%q err=%v", echo, err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("origin did not observe the initial flow")
	}

	previousRuntime := b.currentRendr()
	revocationDeadline := time.Now().Add(2 * time.Second)
	if err := b.FailStop(context.Background(), "config.read_failed_fail_closed"); err != nil {
		t.Fatal(err)
	}
	if time.Now().After(revocationDeadline) {
		t.Fatal("fail-stop exceeded the two-second revocation budget")
	}
	_ = conn.SetDeadline(revocationDeadline)
	after := []byte("after-fail-stop")
	_, writeErr := conn.Write(after)
	postEcho := make([]byte, len(after))
	_, readErr := io.ReadFull(conn, postEcho)
	if writeErr == nil && readErr == nil {
		t.Fatalf("fail-stopped carrier echoed data: %q", postEcho)
	}
	assertOriginClosedBefore(t, received, before, revocationDeadline)

	if err := b.Apply(context.Background(), bConfig); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	if current := b.currentRendr(); current == previousRuntime {
		t.Fatal("same-revision recovery reused the revoked rendr runtime")
	}
	status := b.Status()
	if status.State != "running" || status.FailStopped || status.LastError != "" || status.LastErrorCode != "" {
		t.Fatalf("recovered status=%+v", status)
	}
	assertBoundListener(t, status, xrayconfig.NodeVLESSTag, bCarrier)

	recovered, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatalf("dial after same-revision recovery: %v", err)
	}
	recoveredPayload := []byte("after-recovery")
	_ = recovered.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := recovered.Write(recoveredPayload); err != nil {
		_ = recovered.Close()
		t.Fatal(err)
	}
	recoveredEcho := make([]byte, len(recoveredPayload))
	if _, err := io.ReadFull(recovered, recoveredEcho); err != nil || string(recoveredEcho) != string(recoveredPayload) {
		_ = recovered.Close()
		t.Fatalf("recovered echo=%q err=%v", recoveredEcho, err)
	}
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("origin did not accept the recovered flow")
	}
	assertOriginClosedBefore(t, received, recoveredPayload, time.Now().Add(2*time.Second))
}

func TestAddingInboundPeerDoesNotRotateRendrRuntime(t *testing.T) {
	origin := startEchoOrigin(t)
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	cfg := terminalConfig(bCarrier)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	entry, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, entry) })
	dialer, err := proxy.SOCKS5("tcp", aSOCKS, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before-peer-addition"))
	previous := plane.currentRendr()
	candidate := terminalConfig(bCarrier)
	candidate.Revision = 2
	profile := vlessProfile("carrier-c")
	profile.VLESS.UUID = "866c1e04-b137-48a7-a24a-16839ed97c40"
	candidate.XrayProfiles[profile.ID] = profile
	candidate.Peers = append(candidate.Peers, configstore.PeerConfig{
		Name: "C", NodeID: "node-0000000000000000000000000000000c",
		Direction: route.DirectionInbound, XrayProfileID: profile.ID,
		Enabled: true, RendrCapable: true,
	})
	if err := plane.Apply(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	if current := plane.currentRendr(); current != previous {
		t.Fatal("pure inbound authorization addition disrupted the rendr runtime")
	}
	assertConnEcho(t, conn, []byte("after-peer-addition"))
}

func TestCarrierAdmissionLimitsAreFailClosed(t *testing.T) {
	if maxActiveCarriersPerPeer < rendradapter.CertifiedConcurrentStreams ||
		maxActiveCarriersPerPeer*2 > rendradapter.MaxAcceptedSessions ||
		rendradapter.MaxAcceptedSessions > rendradapter.MaxActiveSessions-rendradapter.MaxClientSessions {
		t.Fatalf(
			"per-peer carrier limit=%d does not support certified concurrency within global limit=%d",
			maxActiveCarriersPerPeer,
			rendradapter.MaxAcceptedSessions,
		)
	}
	tests := []struct {
		name     string
		active   int
		peerUsed int
	}{
		{name: "global", active: rendradapter.MaxAcceptedSessions, peerUsed: 1},
		{name: "per peer", active: maxActiveCarriersPerPeer, peerUsed: maxActiveCarriersPerPeer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := &Plane{
				activeCarriers: make(map[*closeObservedConn]carrierAuthorization, test.active),
				carrierCounts:  map[string]int{"node-a": test.peerUsed},
			}
			p.routes.Store(&routeTable{carrierPeers: map[string]string{"account-a": "node-a"}})
			for index := 0; index < test.active; index++ {
				peer := fmt.Sprintf("other-%d", index)
				if index < test.peerUsed {
					peer = "node-a"
				}
				p.activeCarriers[&closeObservedConn{}] = carrierAuthorization{peerNodeID: peer}
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			err := p.Handoff(context.Background(), xraybridge.CarrierRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: "account-a",
			}, left)
			if !errors.Is(err, ErrCarrierAdmissionLimit) {
				t.Fatalf("Handoff error = %v, want admission limit", err)
			}
		})
	}
}

func TestCarrierAdmissionEnforcesPerPeerAndGlobalCaps(t *testing.T) {
	runtime := newFakeRendrRuntime("running")
	runtime.acceptCarrier = true
	runtime.injected = make(chan net.Conn, rendradapter.MaxAcceptedSessions)
	plane := &Plane{
		rendr:          runtime,
		activeCarriers: make(map[*closeObservedConn]carrierAuthorization),
		carrierCounts:  make(map[string]int),
	}
	plane.routes.Store(&routeTable{carrierPeers: map[string]string{
		"account-a": "node-a",
		"account-b": "node-b",
		"account-c": "node-c",
	}})

	type admittedCarrier struct {
		peer  net.Conn
		owned net.Conn
		done  <-chan error
	}
	admitted := make([]admittedCarrier, 0, rendradapter.MaxAcceptedSessions)
	cleanup := func() {
		plane.revokeAllCarriers()
		for _, carrier := range admitted {
			if carrier.peer != nil {
				_ = carrier.peer.Close()
			}
		}
		for _, carrier := range admitted {
			if carrier.done == nil {
				continue
			}
			select {
			case <-carrier.done:
			case <-time.After(5 * time.Second):
				t.Errorf("admitted carrier did not release")
			}
		}
	}
	defer cleanup()

	admit := func(account string) {
		t.Helper()
		left, right := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
			}, left)
		}()
		select {
		case owned := <-runtime.injected:
			admitted = append(admitted, admittedCarrier{peer: right, owned: owned, done: done})
		case err := <-done:
			_ = right.Close()
			t.Fatalf("carrier %s was rejected before admission: %v", account, err)
		case <-time.After(5 * time.Second):
			_ = left.Close()
			_ = right.Close()
			t.Fatalf("carrier %s admission timed out", account)
		}
	}
	reject := func(account string) {
		t.Helper()
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		done := make(chan error, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			done <- plane.Handoff(ctx, xraybridge.CarrierRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
			}, left)
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrCarrierAdmissionLimit) {
				t.Fatalf("carrier %s rejection error=%v want=%v", account, err, ErrCarrierAdmissionLimit)
			}
		case <-runtime.injected:
			cancel()
			<-done
			t.Fatalf("carrier %s unexpectedly entered the rendr runtime", account)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("carrier %s rejection timed out", account)
		}
	}

	for range maxActiveCarriersPerPeer {
		admit("account-b")
	}
	reject("account-b")
	for range maxActiveCarriersPerPeer {
		admit("account-a")
	}
	reject("account-c")

	plane.carrierMu.Lock()
	active := len(plane.activeCarriers)
	aCount := plane.carrierCounts["node-a"]
	bCount := plane.carrierCounts["node-b"]
	plane.carrierMu.Unlock()
	if active != rendradapter.MaxAcceptedSessions ||
		aCount != maxActiveCarriersPerPeer || bCount != maxActiveCarriersPerPeer {
		t.Fatalf("carrier accounting active=%d A=%d B=%d", active, aCount, bCount)
	}

	releasedIndex := maxActiveCarriersPerPeer
	released := admitted[releasedIndex]
	if err := released.owned.Close(); err != nil {
		t.Fatalf("release account-a carrier: %v", err)
	}
	_ = released.peer.Close()
	select {
	case <-released.done:
	case <-time.After(5 * time.Second):
		t.Fatal("released account-a carrier did not return from Handoff")
	}
	admitted[releasedIndex] = admittedCarrier{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		plane.carrierMu.Lock()
		active = len(plane.activeCarriers)
		aCount = plane.carrierCounts["node-a"]
		plane.carrierMu.Unlock()
		if active == rendradapter.MaxAcceptedSessions-1 && aCount == maxActiveCarriersPerPeer-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("released carrier accounting active=%d A=%d", active, aCount)
		}
		time.Sleep(time.Millisecond)
	}
	admit("account-a")
	reject("account-c")

	cleanup()
	admitted = nil
	plane.carrierMu.Lock()
	active = len(plane.activeCarriers)
	peerCounts := len(plane.carrierCounts)
	plane.carrierMu.Unlock()
	if active != 0 || peerCounts != 0 {
		t.Fatalf("carrier accounting after revocation active=%d peer_counts=%d", active, peerCounts)
	}
}

func TestApplyRejectsRevisionRollbackWithoutChangingRuntime(t *testing.T) {
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	newer := entryConfig(aSOCKS, bCarrier)
	newer.Revision = 2
	newer.System.LogLevel = "debug"
	if err := a.Apply(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	before := a.Status()
	stale := entryConfig(aSOCKS, bCarrier)
	stale.Revision = 1
	stale.XrayProfiles["terminal-socks"].SOCKS.Password = "revoked-password"
	if err := a.Apply(context.Background(), stale); err == nil {
		t.Fatal("stale revision unexpectedly applied")
	}
	after := a.Status()
	if after.State != "degraded" || after.AppliedRevision != 2 || after.AttemptedRevision != 1 ||
		!strings.Contains(after.LastError, "dataplane.revision_regression") ||
		after.LastErrorCode != "dataplane.revision_regression" ||
		after.Xray.Current == nil || before.Xray.Current == nil || after.Xray.Current.Generation != before.Xray.Current.Generation {
		t.Fatalf("stale apply changed runtime status: before=%+v after=%+v", before, after)
	}
}

func TestApplyRejectsSameRevisionContentMismatchAndRestoresIdempotently(t *testing.T) {
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	original := entryConfig(aSOCKS, bCarrier)
	a, err := Start(context.Background(), original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	before := a.Status()
	drifted := original
	drifted.System.LogLevel = "debug"
	if err := a.Apply(context.Background(), drifted); err == nil || !strings.Contains(err.Error(), "dataplane.revision_content_mismatch") {
		t.Fatalf("same-revision drift error=%v", err)
	}
	failed := a.Status()
	if failed.State != "degraded" || failed.AppliedRevision != original.Revision ||
		failed.AttemptedRevision != original.Revision || failed.AppliedDigest != before.AppliedDigest ||
		failed.AttemptedDigest == failed.AppliedDigest ||
		!strings.Contains(failed.LastError, "dataplane.revision_content_mismatch") ||
		failed.LastErrorCode != "dataplane.revision_content_mismatch" ||
		failed.Xray.Current == nil || before.Xray.Current == nil ||
		failed.Xray.Current.Generation != before.Xray.Current.Generation {
		t.Fatalf("same-revision drift changed runtime: before=%+v failed=%+v", before, failed)
	}

	if err := a.Apply(context.Background(), original); err != nil {
		t.Fatalf("restore identical applied content: %v", err)
	}
	restored := a.Status()
	if restored.State != "running" || restored.LastError != "" || restored.LastErrorCode != "" ||
		restored.AppliedDigest != before.AppliedDigest || restored.AttemptedDigest != before.AppliedDigest ||
		restored.Xray.Current == nil || restored.Xray.Current.Generation != before.Xray.Current.Generation {
		t.Fatalf("idempotent restore changed generation or retained failure: before=%+v restored=%+v", before, restored)
	}
}

func TestApplySameRevisionReplacesFailedRendrRuntime(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatalf("close original rendr runtime: %v", err)
	}
	failed := newFakeRendrRuntime("failed")
	replacement := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return replacement, nil }
	plane.lifecycleMu.Unlock()

	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	if got := plane.currentRendr(); got != replacement {
		t.Fatalf("active rendr runtime = %T %p, want replacement %p", got, got, replacement)
	}
	if replacement.setDialersCalls != 1 {
		t.Fatalf("replacement SetDialers calls = %d, want 1", replacement.setDialersCalls)
	}
	select {
	case <-failed.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("failed rendr runtime was not retired")
	}
	deadline := time.Now().Add(time.Second)
	for {
		retirements, retirementErr := plane.rendrRetirementSnapshot()
		if retirementErr != nil {
			t.Fatalf("rendr retirement error=%v", retirementErr)
		}
		if len(retirements) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("completed rendr retirement remained retained")
		}
		time.Sleep(time.Millisecond)
	}
	if status := plane.Status(); status.State != "running" || status.Rendr.State != "running" {
		t.Fatalf("recovered plane status = %+v", status)
	}
	if err := plane.Close(); err != nil {
		t.Fatalf("close recovered plane: %v", err)
	}
}

func TestStatusSurfacesCompletedRendrRetirementFailure(t *testing.T) {
	plane, err := Start(context.Background(), configstore.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	hardRetirementErr := errors.New("injected sensitive retirement detail")
	retirementErr := errors.Join(
		rendradapter.ErrShutdownIncomplete,
		context.DeadlineExceeded,
		hardRetirementErr,
	)
	done := make(chan struct{})
	close(done)
	retired := newFakeRendrRuntime("stopping")
	plane.lifecycleMu.Lock()
	plane.retirements = append(plane.retirements, &rendrRetirement{
		runtime: retired,
		done:    done,
		err:     retirementErr,
	})
	plane.lifecycleMu.Unlock()
	status := plane.Status()
	if status.State != "degraded" || status.LastErrorCode != "runtime.rendr_retirement_failed" {
		t.Fatalf("retirement failure status=%+v", status)
	}
	if strings.Contains(status.LastError, "sensitive") {
		t.Fatalf("retirement detail leaked through status: %q", status.LastError)
	}
	retired.mu.Lock()
	retired.state = "stopped"
	retired.mu.Unlock()
	recovered := plane.Status()
	if recovered.State != "running" || recovered.LastError != "" || recovered.LastErrorCode != "" {
		t.Fatalf("status after retirement completed=%+v", recovered)
	}
	if err := plane.Close(); !errors.Is(err, hardRetirementErr) || errors.Is(err, rendradapter.ErrShutdownIncomplete) {
		t.Fatalf("Close error=%v, want only completed hard retirement failure", err)
	}
}

func TestRendrRotationRefusesWhilePreviousRetirementIsPending(t *testing.T) {
	current := newFakeRendrRuntime("running")
	replacement := newFakeRendrRuntime("running")
	factoryCalls := 0
	plane := &Plane{
		ctx:   context.Background(),
		rendr: current,
		rendrFactory: func(context.Context) (rendrRuntime, error) {
			factoryCalls++
			return replacement, nil
		},
	}
	pendingDone := make(chan struct{})
	plane.retirements = append(plane.retirements, &rendrRetirement{
		runtime: newFakeRendrRuntime("stopping"),
		done:    pendingDone,
	})

	if _, _, err := plane.prepareRendrRotation(context.Background(), nil); !errors.Is(err, ErrRendrRetirementCapacity) {
		t.Fatalf("prepareRendrRotation error=%v want=%v", err, ErrRendrRetirementCapacity)
	}
	if factoryCalls != 0 {
		t.Fatalf("rotation capacity invoked factory %d times", factoryCalls)
	}
	installed, err := plane.installRendrRotation(context.Background(), current, replacement)
	if installed || !errors.Is(err, ErrRendrRetirementCapacity) || plane.rendr != current {
		t.Fatalf("install with pending retirement installed=%t err=%v current_changed=%t", installed, err, plane.rendr != current)
	}

	current.mu.Lock()
	current.state = "failed"
	current.mu.Unlock()
	if err := plane.ensureRendrRunning(context.Background()); !errors.Is(err, ErrRendrRetirementCapacity) {
		t.Fatalf("ensureRendrRunning error=%v want=%v", err, ErrRendrRetirementCapacity)
	}
	if factoryCalls != 0 {
		t.Fatalf("restart capacity invoked factory %d times", factoryCalls)
	}
	close(pendingDone)
}

func TestStoppedRetirementClearsResolvedShutdownTimeout(t *testing.T) {
	plane, err := Start(context.Background(), configstore.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	close(done)
	plane.lifecycleMu.Lock()
	plane.retirements = append(plane.retirements, &rendrRetirement{
		runtime: newFakeRendrRuntime("stopped"),
		done:    done,
		err:     errors.Join(rendradapter.ErrShutdownIncomplete, context.DeadlineExceeded),
	})
	plane.lifecycleMu.Unlock()
	if status := plane.Status(); status.State != "running" || status.LastErrorCode != "" {
		t.Fatalf("resolved retirement timeout status=%+v", status)
	}
	if err := plane.Close(); err != nil {
		t.Fatalf("resolved retirement timeout poisoned Plane.Close: %v", err)
	}
}

func TestRetirementRecoveryCannotReopenStoppedPlane(t *testing.T) {
	plane, err := Start(context.Background(), configstore.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	retirementErr := errors.New("injected retirement failure")
	done := make(chan struct{})
	close(done)
	retired := newFakeRendrRuntime("stopping")
	plane.lifecycleMu.Lock()
	plane.retirements = append(plane.retirements, &rendrRetirement{
		runtime: retired,
		done:    done,
		err:     retirementErr,
	})
	plane.lifecycleMu.Unlock()
	if status := plane.Status(); status.State != "degraded" || status.LastErrorCode != "runtime.rendr_retirement_failed" {
		t.Fatalf("retirement failure status=%+v", status)
	}
	if err := plane.Close(); !errors.Is(err, retirementErr) {
		t.Fatalf("Close error=%v, want retirement failure", err)
	}
	retired.mu.Lock()
	retired.state = "stopped"
	retired.mu.Unlock()
	if status := plane.Status(); status.State != "stopped" {
		t.Fatalf("retirement recovery reopened stopped plane: %+v", status)
	}
}

func TestAuthorizationFailStopMarksInboundRemovalFailureIncomplete(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	closeCtx, cancelClose := context.WithTimeout(context.Background(), time.Second)
	if err := plane.xray.CloseContext(closeCtx); err != nil {
		cancelClose()
		t.Fatal(err)
	}
	cancelClose()
	err = plane.failStopRevocationApply(cfg.Revision+1, ErrRendrAuthorizationUpdateFailStopped)
	if err == nil {
		t.Fatal("fail-stop unexpectedly ignored inbound removal failure")
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.fail_stop_incomplete" {
		t.Fatalf("status after inbound removal failure=%+v", status)
	}
}

func TestRendrRecoveryRejectsFailedReplacementAndAppliesRestartBackoff(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	failed := newFakeRendrRuntime("failed")
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	factoryCalls := 0
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		factoryCalls++
		return newFakeRendrRuntime("failed"), nil
	}
	plane.lifecycleMu.Unlock()
	firstErr := plane.Apply(context.Background(), cfg)
	if firstErr == nil || !strings.Contains(firstErr.Error(), "prepared rendr runtime is failed") {
		t.Fatalf("failed replacement error=%v", firstErr)
	}
	secondErr := plane.Apply(context.Background(), cfg)
	if secondErr == nil || !strings.Contains(secondErr.Error(), "restart backoff active") {
		t.Fatalf("restart backoff error=%v", secondErr)
	}
	if factoryCalls != 1 || plane.currentRendr() != failed {
		t.Fatalf("recovery churned runtimes: factory_calls=%d current=%p failed=%p", factoryCalls, plane.currentRendr(), failed)
	}
	closePlane(t, plane)
}

func TestRendrRecoveryRevocationTimeoutFailStopsAuthorizationUpdate(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	failed := newFakeRendrRuntime("failed")
	failed.closeRelease = release
	replacement := newFakeRendrRuntime("running")
	factoryCalls := 0
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		factoryCalls++
		if factoryCalls == 1 {
			return replacement, nil
		}
		return newFakeRendrRuntime("running"), nil
	}
	plane.lifecycleMu.Unlock()
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err = plane.Apply(applyCtx, revoked)
	cancelApply()
	if !errors.Is(err, ErrRendrRevocationIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Apply error=%v, want failed-runtime revocation timeout", err)
	}
	if factoryCalls != 1 {
		t.Fatalf("rendr factory calls=%d, want recovery only", factoryCalls)
	}
	select {
	case <-failed.closeStarted:
	default:
		t.Fatal("failed runtime revocation did not start")
	}
	if calls := failed.forceCallCount(); calls == 0 {
		t.Fatal("failed runtime revocation timeout did not force close")
	}
	select {
	case <-replacement.closeStarted:
	default:
		t.Fatal("replacement runtime was not fail-stopped")
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after failed-runtime revocation timeout=%+v, want empty", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.fail_stop_incomplete" {
		t.Fatalf("status after failed-runtime revocation timeout=%+v", status)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after failed-runtime revocation timeout=%v, want none", tags)
	}
}

func TestRendrRecoveryFactoryFailureFailStopsAuthorizationUpdate(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	failed := newFakeRendrRuntime("failed")
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		return nil, errors.New("injected recovery factory failure")
	}
	plane.lifecycleMu.Unlock()
	t.Cleanup(func() { closePlane(t, plane) })
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	err = plane.Apply(context.Background(), revoked)
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) || !strings.Contains(err.Error(), "recovery factory failure") {
		t.Fatalf("Apply error=%v, want fail-stopped recovery factory failure", err)
	}
	select {
	case <-failed.closeStarted:
	default:
		t.Fatal("failed runtime was not revoked after recovery factory failure")
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after recovery factory failure=%+v, want empty", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.authorization_update_fail_stopped" {
		t.Fatalf("status after recovery factory failure=%+v", status)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after recovery factory failure=%v, want none", tags)
	}
}

func TestFailStopRevokesCarriersClosesInboundAndSameRevisionRecovers(t *testing.T) {
	carrierAddress := reserveAddress(t)
	cfg := terminalConfig(carrierAddress)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	runtime := newFakeRendrRuntime("running")
	runtime.acceptCarrier = true
	runtime.injected = make(chan net.Conn, 1)
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.lifecycleMu.Unlock()

	account := singleCarrierAccount(t, cfg)
	left, right := net.Pipe()
	defer right.Close()
	handoffDone := make(chan error, 1)
	go func() {
		handoffDone <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
		}, left)
	}()
	select {
	case <-runtime.injected:
	case <-time.After(time.Second):
		t.Fatal("carrier was not injected into the active rendr runtime")
	}
	if err := plane.FailStop(context.Background(), "config.read_failed_fail_closed"); err != nil {
		t.Fatal(err)
	}
	failStopped := plane.Status()
	if failStopped.LastErrorCode != "config.read_failed_fail_closed" {
		t.Fatalf("fail-stop error code=%q", failStopped.LastErrorCode)
	}
	select {
	case err := <-handoffDone:
		if err != nil {
			t.Fatalf("revoked carrier handoff error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("fail-stop did not revoke the active carrier")
	}
	plane.carrierMu.Lock()
	active, peerCounts := len(plane.activeCarriers), len(plane.carrierCounts)
	plane.carrierMu.Unlock()
	if active != 0 || peerCounts != 0 {
		t.Fatalf("carrier accounting after fail-stop: active=%d peers=%d", active, peerCounts)
	}
	if conn, dialErr := net.DialTimeout("tcp", carrierAddress, 100*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatal("managed node inbound remained reachable after fail-stop")
	}
	newLeft, newRight := net.Pipe()
	defer newLeft.Close()
	defer newRight.Close()
	if err := plane.Handoff(context.Background(), xraybridge.CarrierRequest{
		InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
	}, newLeft); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("new carrier after fail-stop error=%v", err)
	}
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	status := plane.Status()
	if status.State != "running" || status.LastError != "" {
		t.Fatalf("recovered status=%+v", status)
	}
	assertBoundListener(t, status, xrayconfig.NodeVLESSTag, carrierAddress)
	closePlane(t, plane)
}

func TestFailStopRevokesBeforeAnyRendrFactoryWork(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	active := newFakeRendrRuntime("running")
	factoryCalls := 0
	plane.lifecycleMu.Lock()
	plane.rendr = active
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		factoryCalls++
		return nil, errors.New("factory must not run during fail-stop")
	}
	plane.lifecycleMu.Unlock()

	if err := plane.FailStop(context.Background(), "config.read_failed_fail_closed"); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 0 {
		t.Fatalf("fail-stop invoked rendr factory %d times before revocation", factoryCalls)
	}
	select {
	case <-active.closeStarted:
	default:
		t.Fatal("fail-stop did not synchronously cancel the active rendr runtime")
	}
	if status := plane.Status(); !status.FailStopped || status.LastErrorCode != "config.read_failed_fail_closed" {
		t.Fatalf("fail-stop status=%+v", status)
	}
	closePlane(t, plane)
}

func TestAuthorizationRevocationTimeoutFailStopsAndSameRevisionRecovers(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	blocked := newFakeRendrRuntime("running")
	blocked.closeRelease = release
	replacement := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendr = blocked
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return replacement, nil }
	plane.lifecycleMu.Unlock()

	oldAccount := singleCarrierAccount(t, cfg)
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	started := time.Now()
	err = plane.Apply(applyCtx, revoked)
	cancelApply()
	if !errors.Is(err, ErrRendrRevocationIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Apply error = %v, want incomplete revocation deadline", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("failed authorization update exceeded its bounded recovery: %s", elapsed)
	}
	if calls := blocked.forceCallCount(); calls == 0 {
		t.Fatal("authorization revocation timeout did not force close the old runtime")
	}
	if current := plane.currentRendr(); current != replacement {
		t.Fatalf("current runtime=%p, want fail-stopped replacement %p", current, replacement)
	}
	if status := replacement.Status(); status.State != "stopping" {
		t.Fatalf("replacement state=%q, want stopping", status.State)
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after incomplete revocation=%+v, want fail-stopped empty table", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.fail_stop_incomplete" {
		t.Fatalf("status after incomplete revocation=%+v", status)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after incomplete revocation=%v, want none", tags)
	}
	left, right := net.Pipe()
	if err := plane.Handoff(context.Background(), xraybridge.CarrierRequest{
		InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: oldAccount,
	}, left); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("old carrier after incomplete revocation error=%v", err)
	}
	_ = left.Close()
	_ = right.Close()

	unblock()
	recovery := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return recovery, nil }
	plane.lifecycleMu.Unlock()
	if err := plane.Apply(context.Background(), revoked); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	if current := plane.currentRendr(); current != recovery {
		t.Fatalf("current runtime after recovery=%p, want %p", current, recovery)
	}
	status = plane.Status()
	if status.State != "running" || status.FailStopped || status.LastError != "" || status.LastErrorCode != "" {
		t.Fatalf("recovered status=%+v", status)
	}
}

func TestAuthorizationRotationFactoryTimeoutFailStopsAndCleansLateRuntime(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	runtimeRelease := make(chan struct{})
	factoryRelease := make(chan struct{})
	var runtimeReleaseOnce, factoryReleaseOnce sync.Once
	unblockRuntime := func() { runtimeReleaseOnce.Do(func() { close(runtimeRelease) }) }
	unblockFactory := func() { factoryReleaseOnce.Do(func() { close(factoryRelease) }) }
	t.Cleanup(func() {
		unblockRuntime()
		unblockFactory()
		closePlane(t, plane)
	})
	blocked := newFakeRendrRuntime("running")
	blocked.closeRelease = runtimeRelease
	late := newFakeRendrRuntime("running")
	factoryEntered := make(chan struct{})
	var factoryEnterOnce sync.Once
	plane.lifecycleMu.Lock()
	plane.rendr = blocked
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		factoryEnterOnce.Do(func() { close(factoryEntered) })
		<-factoryRelease
		return late, nil
	}
	plane.lifecycleMu.Unlock()

	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile
	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	started := time.Now()
	err = plane.Apply(applyCtx, revoked)
	cancelApply()
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) ||
		!errors.Is(err, ErrRendrRevocationIncomplete) ||
		!errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Apply error=%v, want bounded factory and revocation failure", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("authorization update waited for blocked factory: %s", elapsed)
	}
	select {
	case <-factoryEntered:
	default:
		t.Fatal("authorization rotation did not invoke the replacement factory")
	}
	select {
	case <-blocked.closeStarted:
	default:
		t.Fatal("factory timeout did not synchronously initiate old runtime revocation")
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after factory timeout=%+v, want fail-stopped empty table", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.fail_stop_incomplete" {
		t.Fatalf("status after factory timeout=%+v", status)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after factory timeout=%v, want none", tags)
	}

	unblockRuntime()
	unblockFactory()
	select {
	case <-late.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("late factory runtime was not retired")
	}
	recovery := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return recovery, nil }
	plane.lifecycleMu.Unlock()
	if err := plane.Apply(context.Background(), revoked); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	if current := plane.currentRendr(); current != recovery {
		t.Fatalf("current runtime after recovery=%p, want %p", current, recovery)
	}
	status = plane.Status()
	if status.State != "running" || status.FailStopped || status.LastError != "" || status.LastErrorCode != "" {
		t.Fatalf("recovered status=%+v", status)
	}
}

func TestAuthorizationRotationBindingTimeoutFailStopsAndCleansLateRuntime(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	active := newFakeRendrRuntime("running")
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	replacement := newFakeRendrRuntime("running")
	replacement.setDialersStart = make(chan struct{})
	replacement.setDialersWait = release
	plane.lifecycleMu.Lock()
	plane.rendr = active
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return replacement, nil }
	plane.lifecycleMu.Unlock()
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	started := time.Now()
	err = plane.Apply(applyCtx, revoked)
	cancelApply()
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) ||
		!errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Apply error=%v, want bounded binding failure with fail-stop", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("authorization update waited for blocked SetDialers: %s", elapsed)
	}
	select {
	case <-replacement.setDialersStart:
	default:
		t.Fatal("replacement SetDialers did not start")
	}
	select {
	case <-active.closeStarted:
	default:
		t.Fatal("binding timeout did not initiate old runtime revocation")
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after binding timeout=%+v, want fail-stopped empty table", routes)
	}
	if status := plane.Status(); !status.FailStopped || status.LastErrorCode != "runtime.authorization_update_fail_stopped" {
		t.Fatalf("status after binding timeout=%+v", status)
	}

	unblock()
	select {
	case <-replacement.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("late bound replacement was not retired")
	}
	recovery := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return recovery, nil }
	plane.lifecycleMu.Unlock()
	if err := plane.Apply(context.Background(), revoked); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	if current := plane.currentRendr(); current != recovery {
		t.Fatalf("current runtime after recovery=%p, want %p", current, recovery)
	}
}

func TestAuthorizationRotationSetupFailureRevokesBeforeBlockedCleanup(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	active := newFakeRendrRuntime("running")
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	replacement := newFakeRendrRuntime("running")
	replacement.setDialersErr = errors.New("injected replacement setup failure")
	replacement.closeRelease = release
	plane.lifecycleMu.Lock()
	plane.rendr = active
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return replacement, nil }
	plane.lifecycleMu.Unlock()
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	started := time.Now()
	err = plane.Apply(context.Background(), revoked)
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) || !strings.Contains(err.Error(), "replacement setup failure") {
		t.Fatalf("Apply error=%v, want fail-stopped replacement setup failure", err)
	}
	if elapsed := time.Since(started); elapsed >= 500*time.Millisecond {
		t.Fatalf("authorization revocation waited for replacement cleanup: %s", elapsed)
	}
	for name, runtime := range map[string]*fakeRendrRuntime{"active": active, "replacement": replacement} {
		select {
		case <-runtime.closeStarted:
		default:
			t.Fatalf("%s runtime retirement did not start", name)
		}
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after replacement setup failure=%+v, want empty", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.authorization_update_fail_stopped" {
		t.Fatalf("status after replacement setup failure=%+v", status)
	}
	retirements, _ := plane.rendrRetirementSnapshot()
	if len(retirements) == 0 {
		t.Fatal("blocked replacement cleanup was not retained")
	}

	unblock()
	deadline := time.Now().Add(time.Second)
	for {
		retirements, retirementErr := plane.rendrRetirementSnapshot()
		if retirementErr != nil {
			t.Fatalf("replacement retirement error after release=%v", retirementErr)
		}
		if len(retirements) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("replacement retirement remained tracked after cleanup completed")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAuthorizationRotationInstallRejectionLeavesFailStoppedRoutes(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	current := newFakeRendrRuntime("running")
	current.closeRelease = release
	changed := newFakeRendrRuntime("running")
	changed.closeRelease = release
	replacement := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendr = current
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		plane.lifecycleMu.Lock()
		plane.rendr = changed
		plane.lifecycleMu.Unlock()
		return replacement, nil
	}
	plane.lifecycleMu.Unlock()
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err = plane.Apply(applyCtx, revoked)
	cancelApply()
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) ||
		!errors.Is(err, ErrRendrRevocationIncomplete) ||
		!strings.Contains(err.Error(), "runtime changed during rotation") {
		t.Fatalf("Apply error=%v, want fail-stopped install rejection", err)
	}
	for name, runtime := range map[string]*fakeRendrRuntime{
		"prepared current": current, "changed current": changed, "replacement": replacement,
	} {
		select {
		case <-runtime.closeStarted:
		default:
			t.Fatalf("%s runtime retirement did not start", name)
		}
	}
	if calls := current.forceCallCount(); calls == 0 {
		t.Fatal("prepared current runtime was not force-closed after its revocation timeout")
	}
	if calls := changed.forceCallCount(); calls == 0 {
		t.Fatal("changed current runtime was not force-closed after its revocation timeout")
	}
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.carrierPeers) != 0 {
		t.Fatalf("routes after install rejection=%+v, want empty", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.fail_stop_incomplete" {
		t.Fatalf("status after install rejection=%+v", status)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after install rejection=%v, want none", tags)
	}
}

func TestFailStopDoesNotWaitForBlockedCarrierClose(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	runtime := newFakeRendrRuntime("running")
	runtime.acceptCarrier = true
	runtime.injected = make(chan net.Conn, 1)
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.lifecycleMu.Unlock()

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		closePlane(t, plane)
	})
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	entered := make(chan struct{})
	blocking := &blockingTestCloseConn{Conn: left, release: release, entered: entered}
	handoffDone := make(chan error, 1)
	account := singleCarrierAccount(t, cfg)
	go func() {
		handoffDone <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
		}, blocking)
	}()
	select {
	case <-runtime.injected:
	case <-time.After(time.Second):
		t.Fatal("carrier was not injected into the active rendr runtime")
	}

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 500*time.Millisecond)
	started := time.Now()
	err = plane.FailStop(stopCtx, "config.read_failed_fail_closed")
	cancelStop()
	if err != nil {
		t.Fatalf("FailStop: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 400*time.Millisecond {
		t.Fatalf("fail-stop waited for carrier Close: %s", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fail-stop did not start carrier retirement")
	}
	select {
	case err := <-handoffDone:
		t.Fatalf("handoff returned before transport Close completed: %v", err)
	default:
	}

	unblock()
	select {
	case err := <-handoffDone:
		if err != nil {
			t.Fatalf("handoff after Close release: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handoff did not finish after carrier Close was released")
	}
}

func TestCarrierInterruptDoesNotWaitBehindCloseFirst(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	entered := make(chan struct{})
	observed := newCloseObservedConn(&blockingTestCloseConn{
		Conn: left, release: release, entered: entered,
	})
	closeDone := make(chan error, 1)
	go func() { closeDone <- observed.Close() }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Close did not enter the blocking transport")
	}

	interruptDone := make(chan struct{})
	go func() {
		observed.Interrupt()
		close(interruptDone)
	}()
	select {
	case <-interruptDone:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Interrupt waited behind the Close-first transport")
	}
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned before transport release: %v", err)
	default:
	}

	unblock()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close after release: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after transport release")
	}
}

func TestFailStopDoesNotWaitForBlockedUserDial(t *testing.T) {
	peerAddress := reserveAddress(t)
	socksAddress := reserveAddress(t)
	cfg := entryConfig(socksAddress, peerAddress)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	runtime := newFakeRendrRuntime("running")
	runtime.dialStarted = make(chan struct{})
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.lifecycleMu.Unlock()

	dialCtx, cancelDial := context.WithCancel(context.Background())
	dialDone := make(chan error, 1)
	go func() {
		_, dialErr := plane.Dial(dialCtx, xraybridge.UserRequest{
			InboundTag: xrayconfig.UserSOCKSTag,
			Target:     xnet.TCPDestination(xnet.DomainAddress("blocked.example.test"), 443),
		})
		dialDone <- dialErr
	}()
	select {
	case <-runtime.dialStarted:
	case <-time.After(time.Second):
		t.Fatal("user dial did not enter the blocked runtime")
	}
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 500*time.Millisecond)
	started := time.Now()
	stopDone := make(chan error, 1)
	go func() { stopDone <- plane.FailStop(stopCtx, "config.read_failed_fail_closed") }()
	select {
	case err = <-stopDone:
		cancelStop()
		if err != nil {
			t.Fatalf("fail-stop behind blocked Dial: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		cancelStop()
		cancelDial()
		select {
		case <-stopDone:
		case <-time.After(time.Second):
		}
		t.Fatal("blocked Dial retained the apply lock across runtime I/O")
	}
	if elapsed := time.Since(started); elapsed >= 400*time.Millisecond {
		t.Fatalf("blocked Dial held the apply lock for %s", elapsed)
	}
	cancelDial()
	select {
	case err := <-dialDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked Dial error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Dial did not honor cancellation")
	}
	closePlane(t, plane)
}

func TestFailStoppedStatusRemainsNonAppliedDuringSameRevisionRecovery(t *testing.T) {
	carrierAddress := reserveAddress(t)
	cfg := terminalConfig(carrierAddress)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := plane.FailStop(context.Background(), "config.read_failed_fail_closed"); err != nil {
		t.Fatal(err)
	}
	plane.applyMu.Lock()
	applyDone := make(chan error, 1)
	go func() { applyDone <- plane.Apply(context.Background(), cfg) }()
	deadline := time.Now().Add(time.Second)
	var applying Status
	for time.Now().Before(deadline) {
		applying = plane.Status()
		if applying.State == "applying" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if applying.State != "applying" || !applying.FailStopped || applying.ObservationFresh {
		plane.applyMu.Unlock()
		t.Fatalf("fail-stop recovery status=%+v", applying)
	}
	plane.applyMu.Unlock()
	if err := <-applyDone; err != nil {
		t.Fatal(err)
	}
	recovered := plane.Status()
	if recovered.State != "running" || recovered.FailStopped || recovered.LastError != "" || recovered.LastErrorCode != "" {
		t.Fatalf("recovered status=%+v", recovered)
	}
	closePlane(t, plane)
}

func TestLateApplyCannotCommitRunningStateAfterCloseBegins(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	candidate := cfg
	candidate.Revision++
	plane.applyMu.Lock()
	applyDone := make(chan error, 1)
	go func() { applyDone <- plane.Apply(context.Background(), candidate) }()
	deadline := time.Now().Add(time.Second)
	applyingObserved := false
	for time.Now().Before(deadline) {
		if status := plane.Status(); status.State == "applying" {
			applyingObserved = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !applyingObserved {
		plane.applyMu.Unlock()
		t.Fatal("Apply did not reach the blocked publish phase")
	}
	plane.beginClose()
	plane.applyMu.Unlock()
	select {
	case err := <-applyDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("late Apply error=%v, want closed lifecycle", err)
		}
	case <-time.After(time.Second):
		t.Fatal("late Apply remained blocked")
	}
	if status := plane.Status(); status.State == "running" {
		t.Fatalf("late Apply restored running state after close: %+v", status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := plane.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHandoffCancellationClosesTransferredCarrier(t *testing.T) {
	carrierAddress := reserveAddress(t)
	cfg := terminalConfig(carrierAddress)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	runtime := newFakeRendrRuntime("running")
	runtime.acceptCarrier = true
	runtime.injected = make(chan net.Conn, 1)
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.lifecycleMu.Unlock()
	left, right := net.Pipe()
	defer right.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	account := singleCarrierAccount(t, cfg)
	go func() {
		done <- plane.Handoff(ctx, xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
		}, left)
	}()
	select {
	case <-runtime.injected:
	case <-time.After(time.Second):
		t.Fatal("carrier was not transferred")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handoff error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handoff ignored cancellation")
	}
	if err := right.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
		var one [1]byte
		if _, err := right.Read(one[:]); err == nil {
			t.Fatal("transferred carrier remained open after handoff cancellation")
		}
	}
	plane.carrierMu.Lock()
	active, peerCounts := len(plane.activeCarriers), len(plane.carrierCounts)
	plane.carrierMu.Unlock()
	if active != 0 || peerCounts != 0 {
		t.Fatalf("carrier accounting after cancellation: active=%d peers=%d", active, peerCounts)
	}
	closePlane(t, plane)
}

func TestRendrSelfHealRevokesOldRuntimeCarriersAndReleasesAccounting(t *testing.T) {
	carrierAddress := reserveAddress(t)
	cfg := terminalConfig(carrierAddress)
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	failed := newFakeRendrRuntime("running")
	failed.acceptCarrier = true
	failed.injected = make(chan net.Conn, 1)
	replacement := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return replacement, nil }
	plane.lifecycleMu.Unlock()

	left, right := net.Pipe()
	defer right.Close()
	handoffDone := make(chan error, 1)
	account := singleCarrierAccount(t, cfg)
	go func() {
		handoffDone <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: account,
		}, left)
	}()
	select {
	case <-failed.injected:
	case <-time.After(time.Second):
		t.Fatal("carrier was not injected into the old rendr runtime")
	}
	failed.mu.Lock()
	failed.state = "failed"
	failed.mu.Unlock()
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("self-heal: %v", err)
	}
	select {
	case err := <-handoffDone:
		if err != nil {
			t.Fatalf("old carrier handoff error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("self-heal left the old runtime carrier active")
	}
	plane.carrierMu.Lock()
	active, peerCounts := len(plane.activeCarriers), len(plane.carrierCounts)
	plane.carrierMu.Unlock()
	if active != 0 || peerCounts != 0 {
		t.Fatalf("carrier accounting after self-heal: active=%d peers=%d", active, peerCounts)
	}
	select {
	case <-failed.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("old rendr runtime retirement did not start")
	}
	closePlane(t, plane)
}

func TestPlaneCloseReportsBlockedRetiredRendrRuntime(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	retired := newFakeRendrRuntime("failed")
	retired.closeRelease = release
	replacement := newFakeRendrRuntime("running")
	plane.lifecycleMu.Lock()
	plane.rendr = replacement
	plane.lifecycleMu.Unlock()
	plane.retireRendrRuntime(retired)
	select {
	case <-retired.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("retired rendr runtime did not begin closing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	err = plane.CloseContext(ctx)
	cancel()
	if !errors.Is(err, xrayrt.ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		unblock()
		t.Fatalf("CloseContext error=%v, want blocked retirement evidence", err)
	}
	unblock()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := plane.CloseContext(ctx); err != nil {
		t.Fatalf("close after retirement release: %v", err)
	}
}

func TestPlaneCloseContextBoundsBlockedRendrShutdown(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatalf("close original rendr runtime: %v", err)
	}
	release := make(chan struct{})
	blocked := newFakeRendrRuntime("running")
	blocked.closeRelease = release
	plane.lifecycleMu.Lock()
	plane.rendr = blocked
	plane.lifecycleMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	started := time.Now()
	err = plane.CloseContext(ctx)
	cancel()
	if !errors.Is(err, xrayrt.ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CloseContext error = %v, want incomplete deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("CloseContext exceeded deadline by too much: %s", elapsed)
	}
	select {
	case <-blocked.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("rendr shutdown did not start")
	}
	forceStarted := time.Now()
	if err := plane.ForceClose(); !errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		t.Fatalf("ForceClose error = %v, want incomplete shutdown", err)
	}
	if elapsed := time.Since(forceStarted); elapsed > time.Second {
		t.Fatalf("ForceClose blocked for %s", elapsed)
	}
	close(release)
}

func TestPlaneCloseTracksFactoryThatIgnoresCancellation(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	factoryRelease := make(chan struct{})
	var releaseOnce sync.Once
	unblockFactory := func() { releaseOnce.Do(func() { close(factoryRelease) }) }
	t.Cleanup(func() {
		unblockFactory()
		closePlane(t, plane)
	})
	late := newFakeRendrRuntime("running")
	factoryEntered := make(chan struct{})
	var enterOnce sync.Once
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		enterOnce.Do(func() { close(factoryEntered) })
		<-factoryRelease
		return late, nil
	}
	plane.lifecycleMu.Unlock()
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile
	applyDone := make(chan error, 1)
	go func() { applyDone <- plane.Apply(context.Background(), revoked) }()
	select {
	case <-factoryEntered:
	case <-time.After(time.Second):
		t.Fatal("authorization update did not enter the blocked factory")
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err = plane.CloseContext(closeCtx)
	cancelClose()
	if !errors.Is(err, xrayrt.ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CloseContext error=%v, want incomplete blocked factory evidence", err)
	}
	select {
	case <-late.closeStarted:
		t.Fatal("late runtime existed before the blocked factory was released")
	default:
	}

	unblockFactory()
	select {
	case <-late.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("late runtime was not retired after factory release")
	}
	select {
	case <-applyDone:
	case <-time.After(time.Second):
		t.Fatal("Apply did not return after plane cancellation")
	}
	finalCtx, cancelFinal := context.WithTimeout(context.Background(), 5*time.Second)
	err = plane.CloseContext(finalCtx)
	cancelFinal()
	if err != nil {
		t.Fatalf("CloseContext after factory release: %v", err)
	}
}

func TestPlaneForceCloseCanRetryLateFactoryRetirement(t *testing.T) {
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	factoryRelease := make(chan struct{})
	lateRelease := make(chan struct{})
	var factoryReleaseOnce, lateReleaseOnce sync.Once
	unblockFactory := func() { factoryReleaseOnce.Do(func() { close(factoryRelease) }) }
	unblockLate := func() { lateReleaseOnce.Do(func() { close(lateRelease) }) }
	t.Cleanup(func() {
		unblockFactory()
		unblockLate()
		_ = plane.ForceClose()
	})
	late := newFakeRendrRuntime("running")
	late.closeRelease = lateRelease
	factoryEntered := make(chan struct{})
	var enterOnce sync.Once
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		enterOnce.Do(func() { close(factoryEntered) })
		<-factoryRelease
		return late, nil
	}
	plane.lifecycleMu.Unlock()
	revoked := terminalConfig(cfg.NodeInbound[0].Listen)
	revoked.Revision = 2
	profile := revoked.XrayProfiles["carrier-in"]
	profile.VLESS.UUID = "3de4b54c-c036-48ca-b0d8-58f6e8cd8907"
	revoked.XrayProfiles["carrier-in"] = profile
	applyDone := make(chan error, 1)
	go func() { applyDone <- plane.Apply(context.Background(), revoked) }()
	select {
	case <-factoryEntered:
	case <-time.After(time.Second):
		t.Fatal("authorization update did not enter the blocked factory")
	}

	if err := plane.ForceClose(); !errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		t.Fatalf("first ForceClose error=%v, want incomplete factory evidence", err)
	}
	plane.closeMu.Lock()
	closed := plane.closed
	plane.closeMu.Unlock()
	if closed {
		t.Fatal("incomplete ForceClose permanently closed the Plane")
	}
	unblockFactory()
	select {
	case <-late.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("late factory runtime was not retired")
	}
	select {
	case <-applyDone:
	case <-time.After(time.Second):
		t.Fatal("Apply did not return after plane cancellation")
	}
	if calls := late.forceCallCount(); calls != 0 {
		t.Fatalf("late runtime force calls before retry=%d, want 0", calls)
	}
	if err := plane.ForceClose(); !errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		t.Fatalf("second ForceClose error=%v, want blocked retirement evidence", err)
	}
	if calls := late.forceCallCount(); calls == 0 {
		t.Fatal("ForceClose retry did not capture late factory retirement")
	}
	unblockLate()
	finalCtx, cancelFinal := context.WithTimeout(context.Background(), time.Second)
	err = plane.CloseContext(finalCtx)
	cancelFinal()
	if errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		t.Fatalf("final CloseContext remained incomplete after release: %v", err)
	}
}

func TestPlaneForceCloseCanInterruptBlockedGracefulClose(t *testing.T) {
	cfg := configstore.DefaultConfig()
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	original := plane.currentRendr()
	if err := closeRendrRuntime(original); err != nil {
		t.Fatalf("close original rendr runtime: %v", err)
	}
	release := make(chan struct{})
	blocked := newFakeRendrRuntime("running")
	blocked.closeRelease = release
	plane.lifecycleMu.Lock()
	plane.rendr = blocked
	plane.lifecycleMu.Unlock()

	gracefulResult := make(chan error, 1)
	go func() { gracefulResult <- plane.CloseContext(context.Background()) }()
	select {
	case <-blocked.closeStarted:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("graceful Rendr shutdown did not start")
	}

	forceResult := make(chan error, 1)
	go func() { forceResult <- plane.ForceClose() }()
	select {
	case err := <-forceResult:
		if !errors.Is(err, xrayrt.ErrShutdownIncomplete) {
			close(release)
			t.Fatalf("ForceClose error = %v, want incomplete Rendr evidence", err)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("ForceClose waited behind the blocked graceful-close mutex")
	}
	close(release)
	select {
	case <-gracefulResult:
	case <-time.After(time.Second):
		t.Fatal("graceful close did not return after Rendr release")
	}
}

func TestStatusPreservesObservedAtUntilReconcileTransition(t *testing.T) {
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	first := a.Status()
	time.Sleep(20 * time.Millisecond)
	second := a.Status()
	if !first.ObservationFresh || !second.ObservationFresh || first.ObservedAt.IsZero() || !second.ObservedAt.Equal(first.ObservedAt) {
		t.Fatalf("status read changed reconciliation observation time: first=%s second=%s", first.ObservedAt, second.ObservedAt)
	}
	a.reconcileMu.Lock()
	stale := a.Status()
	a.reconcileMu.Unlock()
	if stale.ObservationFresh || !stale.ObservedAt.Equal(second.ObservedAt) {
		t.Fatalf("contended status did not expose stale observation: %+v", stale)
	}
}

func TestFailedReconcileRedactsCredentialFromRuntimeStatus(t *testing.T) {
	bCarrier := reserveAddress(t)
	aSOCKS := reserveAddress(t)
	a, err := Start(context.Background(), entryConfig(aSOCKS, bCarrier))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })

	candidate := entryConfig(aSOCKS, bCarrier)
	candidate.Revision = 2
	candidate.XrayProfiles["carrier-b"] = configstore.XrayProfile{
		ID: "carrier-b", Kind: "vless", VLESS: &configstore.VLESSProfile{
			UUID: "credential-that-must-not-escape", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true,
		},
	}
	if err := a.Apply(context.Background(), candidate); err == nil {
		t.Fatal("invalid credential unexpectedly applied")
	}
	status := a.Status()
	if status.LastError == "" || strings.Contains(status.LastError, "credential-that-must-not-escape") {
		t.Fatalf("runtime error was not redacted: %q", status.LastError)
	}
}

func assertBoundListener(t *testing.T, status Status, tag, address string) {
	assertListenerState(t, status, tag, address, "bound")
}

func assertListenerState(t *testing.T, status Status, tag, address, state string) {
	t.Helper()
	for _, listener := range status.Listeners {
		if listener.Tag == tag {
			if listener.State != state || listener.Listen != address {
				t.Fatalf("listener %s = %+v, want %s at %s", tag, listener, state, address)
			}
			return
		}
	}
	t.Fatalf("listener %s missing from status: %+v", tag, status.Listeners)
}

func entryConfig(socksAddress, peerAddress string) configstore.Config {
	cfg := configstore.DefaultConfig()
	cfg.Revision = 1
	cfg.XrayProfiles = map[string]configstore.XrayProfile{
		"carrier-b": vlessProfile("carrier-b"),
		"terminal-socks": {
			ID:   "terminal-socks",
			Kind: "socks",
			SOCKS: &configstore.SOCKSProfile{
				Username: "terminal",
				Password: "entry-secret",
			},
		},
	}
	cfg.Peers = []configstore.PeerConfig{{
		Name:          "B",
		NodeID:        "node-0000000000000000000000000000000b",
		Direction:     route.DirectionOutbound,
		GatewayAddr:   peerAddress,
		XrayProfileID: "carrier-b",
		Enabled:       true,
		RendrCapable:  true,
	}}
	cfg.NodeInbound = []configstore.InboundConfig{{
		Kind:          "socks",
		Purpose:       "user",
		Listen:        socksAddress,
		Enabled:       true,
		XrayProfileID: "terminal-socks",
		ExitPeer:      "B",
	}}
	return cfg
}

func terminalConfig(carrierAddress string) configstore.Config {
	cfg := configstore.DefaultConfig()
	cfg.Revision = 1
	sourceNodeID := "node-0000000000000000000000000000000a"
	cfg.XrayProfiles = map[string]configstore.XrayProfile{
		"carrier-in": vlessProfile("carrier-in"),
	}
	cfg.Peers = []configstore.PeerConfig{{
		Name: "A", NodeID: sourceNodeID,
		Direction: route.DirectionInbound, XrayProfileID: "carrier-in",
		Enabled: true, RendrCapable: true,
	}}
	cfg.NodeInbound = []configstore.InboundConfig{{
		Kind:    "node-vless",
		Purpose: "node",
		Listen:  carrierAddress,
		Enabled: true,
	}}
	cfg.NodeEgressGrants[sourceNodeID] = configstore.NodeEgressGrant{
		SourceNodeID: sourceNodeID,
		Network:      "tcp",
		AllowCIDRs:   []string{"0.0.0.0/0"},
		AllowPrivateCIDRs: []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},
		AllowPorts: []configstore.EgressPortRange{{From: 1, To: 65535}},
	}
	return cfg
}

func vlessProfile(id string) configstore.XrayProfile {
	return configstore.XrayProfile{
		ID:   id,
		Kind: "vless",
		VLESS: &configstore.VLESSProfile{
			UUID:                   testVLESSUUID,
			Transport:              "tcp",
			Security:               "none",
			AllowInsecurePlaintext: true,
		},
	}
}

func singleCarrierAccount(t *testing.T, cfg configstore.Config) string {
	t.Helper()
	compiled, err := xrayconfig.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.CarrierPeers) != 1 {
		t.Fatalf("carrier account count=%d, want 1", len(compiled.CarrierPeers))
	}
	for account := range compiled.CarrierPeers {
		return account
	}
	return ""
}

func reserveAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func startHalfCloseOrigin(t *testing.T) (string, <-chan [sha256.Size]byte) {
	t.Helper()
	listener, address := listenTestOrigin(t)
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan [sha256.Size]byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		payload, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		digest := sha256.Sum256(payload)
		done <- digest
		_, _ = io.WriteString(conn, hex.EncodeToString(digest[:]))
	}()
	return address, done
}

func startObservedEchoOrigin(t *testing.T) (string, <-chan struct{}, <-chan []byte) {
	t.Helper()
	listener, address := listenTestOrigin(t)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan struct{}, 8)
	done := make(chan []byte, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func(conn net.Conn) {
				defer conn.Close()
				var received []byte
				buffer := make([]byte, 4096)
				for {
					count, readErr := conn.Read(buffer)
					if count > 0 {
						received = append(received, buffer[:count]...)
						if _, writeErr := conn.Write(buffer[:count]); writeErr != nil {
							done <- received
							return
						}
					}
					if readErr != nil {
						done <- received
						return
					}
				}
			}(conn)
		}
	}()
	return address, accepted, done
}

func assertOriginClosedBefore(t *testing.T, received <-chan []byte, want []byte, deadline time.Time) {
	t.Helper()
	select {
	case all := <-received:
		if string(all) != string(want) {
			t.Fatalf("origin received data after revocation: %q", all)
		}
		return
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.Fatal("origin did not observe revoked carrier closure within the revocation budget")
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case all := <-received:
		if string(all) != string(want) {
			t.Fatalf("origin received data after revocation: %q", all)
		}
	case <-timer.C:
		t.Fatal("origin did not observe revoked carrier closure within the revocation budget")
	}
}

func startEchoOrigin(t *testing.T) string {
	t.Helper()
	listener, address := listenTestOrigin(t)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return address
}

func listenTestOrigin(t *testing.T) (net.Listener, string) {
	t.Helper()
	host := testOriginIPv4(t)
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("listen test origin on %s: %v", host, err)
	}
	return listener, listener.Addr().String()
}

func testOriginIPv4(t *testing.T) string {
	t.Helper()
	probe, err := net.Dial("udp4", "192.0.2.1:9")
	if err == nil {
		local, ok := probe.LocalAddr().(*net.UDPAddr)
		_ = probe.Close()
		if ok && local.IP.IsGlobalUnicast() && !local.IP.IsLoopback() && !local.IP.IsLinkLocalUnicast() {
			return local.IP.String()
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("enumerate interfaces for test origin: %v", err)
	}
	for _, networkInterface := range interfaces {
		addresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, raw := range addresses {
			address, _, parseErr := net.ParseCIDR(raw.String())
			if parseErr != nil {
				continue
			}
			if address != nil && address.To4() != nil && address.IsGlobalUnicast() && !address.IsLoopback() && !address.IsLinkLocalUnicast() {
				return address.String()
			}
		}
	}
	t.Fatal("no non-loopback IPv4 address is available for the test origin")
	return ""
}

func assertSOCKSEcho(t *testing.T, socksAddress, origin string) {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", socksAddress, &proxy.Auth{User: "terminal", Password: "entry-secret"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("previous runtime remains authoritative")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo=%q, want %q", got, payload)
	}
}

func assertConnEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo=%q, want %q", got, payload)
	}
}

func closePlane(t *testing.T, plane *Plane) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- plane.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Close timed out")
	}
}

type fakeRendrRuntime struct {
	mu              sync.Mutex
	state           string
	setDialersCalls int
	egressDialer    rendradapter.EgressDialer
	setDialersErr   error
	setDialersStart chan struct{}
	setDialersOnce  sync.Once
	setDialersWait  <-chan struct{}
	dialStarted     chan struct{}
	dialStartOnce   sync.Once
	dialRelease     <-chan struct{}
	acceptCarrier   bool
	injected        chan net.Conn
	closeStarted    chan struct{}
	closeStartOnce  sync.Once
	closeRelease    <-chan struct{}
	forceCalls      int
}

type blockingTestCloseConn struct {
	net.Conn
	release   <-chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
}

func (c *blockingTestCloseConn) Close() error {
	c.enterOnce.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func newFakeRendrRuntime(state string) *fakeRendrRuntime {
	return &fakeRendrRuntime{state: state, closeStarted: make(chan struct{})}
}

func (r *fakeRendrRuntime) SetDialers(_ rendradapter.StreamDialer, egress rendradapter.EgressDialer) error {
	r.mu.Lock()
	r.setDialersCalls++
	r.egressDialer = egress
	err := r.setDialersErr
	started := r.setDialersStart
	wait := r.setDialersWait
	r.mu.Unlock()
	if started != nil {
		r.setDialersOnce.Do(func() { close(started) })
	}
	if wait != nil {
		<-wait
	}
	return err
}

func (r *fakeRendrRuntime) boundEgressDialer() rendradapter.EgressDialer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.egressDialer
}

func (r *fakeRendrRuntime) Dial(ctx context.Context, _ string, _ rendradapter.Destination) (net.Conn, error) {
	if r.dialStarted == nil {
		return nil, errors.New("fake rendr dial is unavailable")
	}
	r.dialStartOnce.Do(func() { close(r.dialStarted) })
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.dialRelease:
		return nil, errors.New("fake rendr dial released")
	}
}

func (r *fakeRendrRuntime) InjectCarrier(_ context.Context, _ rendradapter.OriginClaim, conn net.Conn) error {
	if !r.acceptCarrier {
		return errors.New("fake rendr carrier injection is unavailable")
	}
	if r.injected != nil {
		select {
		case r.injected <- conn:
		default:
		}
	}
	return nil
}

func (r *fakeRendrRuntime) Status() rendradapter.RuntimeStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return rendradapter.RuntimeStatus{State: r.state, ObservedAt: time.Now().UTC()}
}

func (r *fakeRendrRuntime) BeginClose() {
	r.closeStartOnce.Do(func() {
		r.mu.Lock()
		r.state = "stopping"
		r.mu.Unlock()
		close(r.closeStarted)
	})
}

func (r *fakeRendrRuntime) RevokeContext(ctx context.Context) error {
	r.BeginClose()
	if r.closeRelease != nil {
		select {
		case <-r.closeRelease:
		case <-ctx.Done():
			return errors.Join(rendradapter.ErrShutdownIncomplete, ctx.Err())
		}
	}
	return nil
}

func (r *fakeRendrRuntime) CloseContext(ctx context.Context) error {
	r.BeginClose()
	if r.closeRelease != nil {
		select {
		case <-r.closeRelease:
		case <-ctx.Done():
			return errors.Join(rendradapter.ErrShutdownIncomplete, ctx.Err())
		}
	}
	r.mu.Lock()
	r.state = "stopped"
	r.mu.Unlock()
	return nil
}

func (r *fakeRendrRuntime) ForceClose() error {
	r.mu.Lock()
	r.forceCalls++
	blocked := r.closeRelease != nil
	if !blocked {
		r.state = "stopped"
	}
	r.mu.Unlock()
	if blocked {
		return rendradapter.ErrShutdownIncomplete
	}
	return nil
}

func (r *fakeRendrRuntime) forceCallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forceCalls
}
