package rendradapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/rendr"
)

var testOriginClaim = OriginClaim{
	Assurance:         OriginAssuranceXrayBearer,
	ClaimedPeerNodeID: "node-a",
	InboundTag:        "xtier-node-vless",
	PrincipalHandle:   "xp.node-a",
}

func TestOriginAndFlowClaimsValidateBearerBoundary(t *testing.T) {
	if err := testOriginClaim.Validate(); err != nil {
		t.Fatalf("valid origin claim: %v", err)
	}
	for name, claim := range map[string]OriginClaim{
		"missing assurance":  {ClaimedPeerNodeID: "node-a", InboundTag: "xtier-node-vless", PrincipalHandle: "xp.node-a"},
		"stronger assurance": {Assurance: "node_session", ClaimedPeerNodeID: "node-a", InboundTag: "xtier-node-vless", PrincipalHandle: "xp.node-a"},
		"missing peer":       {Assurance: OriginAssuranceXrayBearer, InboundTag: "xtier-node-vless", PrincipalHandle: "xp.node-a"},
		"missing inbound":    {Assurance: OriginAssuranceXrayBearer, ClaimedPeerNodeID: "node-a", PrincipalHandle: "xp.node-a"},
		"missing principal":  {Assurance: OriginAssuranceXrayBearer, ClaimedPeerNodeID: "node-a", InboundTag: "xtier-node-vless"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := claim.Validate(); err == nil {
				t.Fatal("invalid origin claim succeeded")
			}
		})
	}
	valid := FlowClaim{
		Origin:         testOriginClaim,
		FlowID:         [16]byte{1},
		PeerInstanceID: PeerInstanceID{1},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid flow claim: %v", err)
	}
	invalidFlow := valid
	invalidFlow.FlowID = [16]byte{}
	if err := invalidFlow.Validate(); err == nil {
		t.Fatal("zero flow ID succeeded")
	}
	invalidPeer := valid
	invalidPeer.PeerInstanceID = PeerInstanceID{}
	if err := invalidPeer.Validate(); err == nil {
		t.Fatal("zero peer instance ID succeeded")
	}
}

func TestRuntimeCarriesTargetAndBidirectionalBytes(t *testing.T) {
	echo := startEcho(t)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	wireRuntimes(t, client, server, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		if got := net.JoinHostPort(request.Destination.Host, itoa(request.Destination.Port)); got != echo.Addr().String() {
			t.Fatalf("egress target = %s, want %s", got, echo.Addr())
		}
		if request.Claim.Origin != testOriginClaim {
			t.Fatalf("egress origin = %+v, want %+v", request.Claim.Origin, testOriginClaim)
		}
		if request.Claim.FlowID == ([16]byte{}) {
			t.Fatal("egress flow ID is zero")
		}
		if request.Claim.PeerInstanceID == (PeerInstanceID{}) {
			t.Fatal("egress peer instance ID is zero")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	})

	conn, err := client.Dial(context.Background(), "peer-b", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	want := sha256.Sum256(payload)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(got); sum != want {
		t.Fatalf("payload hash = %x, want %x", sum, want)
	}
	if status := client.Status(); status.TotalClient != 1 || status.ActiveClient != 1 || status.PacketSupported ||
		status.StreamCarrier != "unknown" || status.MobilityMode != "redial_attach" || status.EndpointOwned {
		t.Fatalf("client status = %+v", status)
	}
}

func TestRuntimeSupportsCertifiedConcurrentStreams(t *testing.T) {
	const sessions = CertifiedConcurrentStreams
	echo := startEcho(t)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	wireRuntimes(t, client, server, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	})

	connections := make([]net.Conn, sessions)
	cancels := make([]context.CancelFunc, sessions)
	connectionsClosed := false
	closeConnections := func() {
		if connectionsClosed {
			return
		}
		connectionsClosed = true
		for index, conn := range connections {
			if conn != nil {
				_ = conn.Close()
				connections[index] = nil
			}
			if cancels[index] != nil {
				cancels[index]()
				cancels[index] = nil
			}
		}
	}
	defer closeConnections()
	// Establish each stream completely before opening the next one. This keeps
	// the assertion focused on active-stream capacity; burst admission is
	// covered separately by the VM regression probe.
	for index := range sessions {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		conn, err := client.Dial(ctx, "peer-b", Destination{Host: "concurrency.test", Port: 443})
		if err != nil {
			cancel()
			t.Fatalf("dial %d/%d: %v", index+1, sessions, err)
		}
		connections[index] = conn
		cancels[index] = cancel
		time.Sleep(25 * time.Millisecond)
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
	transferFailures := make([]string, 0)
	for range sessions {
		if err := <-transferResults; err != nil {
			transferFailures = append(transferFailures, err.Error())
		}
	}
	clientStatus := client.Status()
	serverStatus := server.Status()
	if len(transferFailures) != 0 {
		t.Fatalf(
			"concurrent transfers failed=%d first=%q client=%+v server=%+v",
			len(transferFailures), transferFailures[0], clientStatus, serverStatus,
		)
	}
	if clientStatus.ActiveClient != sessions || serverStatus.ActiveAccepted != sessions {
		t.Fatalf("active sessions client=%d server=%d, want %d", clientStatus.ActiveClient, serverStatus.ActiveAccepted, sessions)
	}
	halfCloseResults := make(chan error, sessions)
	for _, conn := range connections {
		go func() {
			closer, ok := conn.(interface{ CloseWrite() error })
			if !ok {
				halfCloseResults <- ErrHalfCloseUnsupported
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
			t.Fatalf("concurrent half-close: %v", err)
		}
	}
	closeConnections()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		clientStatus, serverStatus = client.Status(), server.Status()
		if clientStatus.ActiveClient == 0 && serverStatus.ActiveAccepted == 0 &&
			clientStatus.PendingCleanup == 0 && serverStatus.PendingCleanup == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("sessions did not quiesce after close: client=%+v server=%+v", clientStatus, serverStatus)
}

func TestRuntimeAcceptedCapacityCannotStarveClientDial(t *testing.T) {
	echo := startEcho(t)
	sourceA := newTestRuntime(t)
	sourceB := newTestRuntime(t)
	middle := newTestRuntime(t)
	target := newTestRuntime(t)
	egress := func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}
	wireRuntimes(t, sourceA, middle, egress)
	wireRuntimes(t, sourceB, middle, egress)

	connections := make([]net.Conn, MaxAcceptedSessions)
	cancels := make([]context.CancelFunc, MaxAcceptedSessions)
	defer func() {
		for index, conn := range connections {
			if conn != nil {
				_ = conn.Close()
			}
			if cancels[index] != nil {
				cancels[index]()
			}
		}
	}()
	for index := range MaxAcceptedSessions {
		source := sourceA
		if index >= CertifiedConcurrentStreams {
			source = sourceB
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		conn, err := source.Dial(ctx, "middle", Destination{Host: "accepted-capacity.test", Port: 443})
		if err != nil {
			cancel()
			t.Fatalf("fill accepted session %d/%d: %v", index+1, MaxAcceptedSessions, err)
		}
		connections[index] = conn
		cancels[index] = cancel
		time.Sleep(25 * time.Millisecond)
	}
	waitRuntimeStatus(t, middle, func(status RuntimeStatus) bool {
		return status.ActiveAccepted == MaxAcceptedSessions
	})

	overflow := newTestRuntime(t)
	wireRuntimes(t, overflow, middle, egress)
	overflowCtx, cancelOverflow := context.WithTimeout(context.Background(), 5*time.Second)
	_, err := overflow.Dial(overflowCtx, "middle", Destination{Host: "accepted-overflow.test", Port: 443})
	cancelOverflow()
	if err == nil {
		t.Fatal("accepted-side capacity admitted an overflow session")
	}
	middleStatus := waitRuntimeStatus(t, middle, func(status RuntimeStatus) bool {
		return status.RejectedAccepted >= 1
	})
	if middleStatus.ActiveAccepted != MaxAcceptedSessions || middleStatus.LastError != "" {
		t.Fatalf("accepted capacity status=%+v", middleStatus)
	}

	if err := connections[0].Close(); err != nil {
		t.Fatalf("release accepted capacity slot: %v", err)
	}
	connections[0] = nil
	cancels[0]()
	cancels[0] = nil
	waitRuntimeStatus(t, middle, func(status RuntimeStatus) bool {
		return status.ActiveAccepted == MaxAcceptedSessions-1
	})
	recoveredCtx, cancelRecovered := context.WithTimeout(context.Background(), 2*time.Minute)
	recovered, err := overflow.Dial(recoveredCtx, "middle", Destination{Host: "accepted-recovery.test", Port: 443})
	if err != nil {
		cancelRecovered()
		t.Fatalf("accepted side did not recover after overflow rejection: %v", err)
	}
	defer func() {
		_ = recovered.Close()
		cancelRecovered()
	}()
	waitRuntimeStatus(t, middle, func(status RuntimeStatus) bool {
		return status.ActiveAccepted == MaxAcceptedSessions
	})

	streamToTarget := streamDialerToRuntime(target)
	if err := middle.SetDialers(streamToTarget, egress); err != nil {
		t.Fatal(err)
	}
	if err := target.SetDialers(streamToTarget, egress); err != nil {
		t.Fatal(err)
	}
	localConnections := make([]net.Conn, MaxClientSessions)
	localCancels := make([]context.CancelFunc, MaxClientSessions)
	defer func() {
		for index, conn := range localConnections {
			if conn != nil {
				_ = conn.Close()
			}
			if localCancels[index] != nil {
				localCancels[index]()
			}
		}
	}()
	for index := range MaxClientSessions {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		conn, err := middle.Dial(ctx, "target", Destination{Host: "local-client.test", Port: 443})
		if err != nil {
			cancel()
			t.Fatalf("local client dial %d/%d was starved by accepted capacity: %v", index+1, MaxClientSessions, err)
		}
		localConnections[index] = conn
		localCancels[index] = cancel
		time.Sleep(25 * time.Millisecond)
	}
	payload := []byte("accepted-capacity-keeps-local-client-reserve")
	if err := localConnections[0].SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := localConnections[0].Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(localConnections[0], response); err != nil || !bytes.Equal(response, payload) {
		t.Fatalf("local client echo response=%q err=%v", response, err)
	}
	if _, err := middle.Dial(context.Background(), "target", Destination{Host: "client-overflow.test", Port: 443}); !errors.Is(err, ErrSessionCapacity) {
		t.Fatalf("client direction overflow error=%v want=%v", err, ErrSessionCapacity)
	}
	middleStatus = middle.Status()
	if middleStatus.ActiveAccepted != MaxAcceptedSessions ||
		middleStatus.ActiveClient != MaxClientSessions ||
		middleStatus.RejectedAccepted != 1 || middleStatus.RejectedClient != 1 ||
		middleStatus.LastError != "" {
		t.Fatalf("partitioned runtime status=%+v", middleStatus)
	}

	revokeCtx, cancelRevoke := context.WithTimeout(context.Background(), 2*time.Second)
	started := time.Now()
	err = middle.RevokeContext(revokeCtx)
	cancelRevoke()
	if err != nil {
		t.Fatalf("mixed-capacity RevokeContext: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("mixed-capacity revocation exceeded authorization barrier: %s", elapsed)
	}
	for index, conn := range localConnections {
		if _, err := conn.Write([]byte{byte(index)}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-revocation local client %d Write error=%v want=%v", index, err, net.ErrClosed)
		}
	}
	select {
	case <-middle.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("mixed-capacity runtime cleanup did not finish")
	}
	middleStatus = middle.Status()
	if middleStatus.ActiveClient != 0 || middleStatus.ActiveAccepted != 0 || middleStatus.PendingCleanup != 0 {
		t.Fatalf("mixed-capacity runtime did not quiesce: %+v", middleStatus)
	}
	if err := closeTestConnections(localConnections, localCancels); err != nil {
		t.Fatalf("close local client set: %v", err)
	}
	if err := actionableCloseError(recovered.Close()); err != nil {
		t.Fatalf("close recovered accepted peer: %v", err)
	}
	cancelRecovered()
	if err := closeTestConnections(connections, cancels); err != nil {
		t.Fatalf("close accepted source set: %v", err)
	}
	for name, runtime := range map[string]*Runtime{
		"source-a": sourceA,
		"source-b": sourceB,
		"target":   target,
		"overflow": overflow,
	} {
		status := waitRuntimeStatusWithin(t, runtime, 10*time.Second, func(status RuntimeStatus) bool {
			return status.ActiveClient == 0 && status.ActiveAccepted == 0 && status.PendingCleanup == 0
		})
		if status.State != "running" {
			t.Fatalf("%s runtime changed state during peer cleanup: %+v", name, status)
		}
	}
}

func TestRendrLifecyclePacingIsolatesRuntimeBudgets(t *testing.T) {
	for _, test := range []struct {
		name   string
		limit  int
		invoke func(*blockingRendrLifecycleConn, *Runtime) error
	}{
		{name: "write half", limit: maxConcurrentRuntimeRendrWriteHalfCallbacks, invoke: func(conn *blockingRendrLifecycleConn, owner *Runtime) error {
			return closeRendrWriteHalf(conn, owner)
		}},
		{name: "full close", limit: maxConcurrentRuntimeRendrCloseCallbacks, invoke: func(conn *blockingRendrLifecycleConn, owner *Runtime) error {
			return closeRendrConnection(conn, owner)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			retiring := newLifecycleBudgetRuntimeForTest()
			retiring.closing.Store(true)
			live := newLifecycleBudgetRuntimeForTest()
			release := make(chan struct{})
			entered := make(chan struct{}, test.limit)
			results := make(chan error, test.limit)
			connections := make([]net.Conn, 0, 2*(test.limit+1))
			var releaseOnce sync.Once
			received := 0
			defer func() {
				releaseOnce.Do(func() { close(release) })
				for received < test.limit {
					if err := <-results; err != nil {
						t.Errorf("blocked lifecycle callback: %v", err)
					}
					received++
				}
				for _, conn := range connections {
					_ = conn.Close()
				}
			}()

			for range test.limit {
				left, right := net.Pipe()
				connections = append(connections, left, right)
				conn := &blockingRendrLifecycleConn{
					Conn:    fakeRendrConn{Conn: left},
					release: release,
					entered: entered,
				}
				go func() { results <- test.invoke(conn, retiring) }()
			}
			for range test.limit {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("blocked lifecycle callback did not enter")
				}
			}

			left, right := net.Pipe()
			connections = append(connections, left, right)
			promptRelease := make(chan struct{})
			close(promptRelease)
			extraRetiring := &blockingRendrLifecycleConn{
				Conn:    fakeRendrConn{Conn: left},
				release: promptRelease,
				entered: make(chan struct{}, 1),
			}
			extraRetiringResult := make(chan error, 1)
			go func() { extraRetiringResult <- test.invoke(extraRetiring, retiring) }()
			select {
			case <-extraRetiringResult:
				t.Fatal("runtime-owned lifecycle callback exceeded its adapter budget")
			case <-time.After(50 * time.Millisecond):
			}

			liveLeft, liveRight := net.Pipe()
			connections = append(connections, liveLeft, liveRight)
			livePrompt := &blockingRendrLifecycleConn{
				Conn:    fakeRendrConn{Conn: liveLeft},
				release: promptRelease,
				entered: make(chan struct{}, 1),
			}
			liveResult := make(chan error, 1)
			go func() { liveResult <- test.invoke(livePrompt, live) }()
			select {
			case err := <-liveResult:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("retiring runtime lifecycle work blocked an independent live runtime")
			}

			releaseOnce.Do(func() { close(release) })
			for received < test.limit {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
				received++
			}
			select {
			case err := <-extraRetiringResult:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("paced runtime-owned lifecycle callback did not resume")
			}
		})
	}
}

func TestRejectedRendrCleanupHasIndependentBudget(t *testing.T) {
	owner := newLifecycleBudgetRuntimeForTest()
	release := make(chan struct{})
	entered := make(chan struct{}, maxConcurrentRuntimeRendrRejectCallbacks)
	connections := make([]net.Conn, 0, 2*(maxConcurrentRuntimeRendrRejectCallbacks+2))
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(release) })
		owner.sessionCloseWG.Wait()
		for _, conn := range connections {
			_ = conn.Close()
		}
	}()

	for range maxConcurrentRuntimeRendrRejectCallbacks {
		left, right := net.Pipe()
		connections = append(connections, left, right)
		conn := &blockingRendrLifecycleConn{
			Conn: fakeRendrConn{Conn: left}, release: release, entered: entered,
		}
		owner.retireUnadmittedAccepted(conn)
	}
	for range maxConcurrentRuntimeRendrRejectCallbacks {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("rejected cleanup callback did not enter")
		}
	}
	left, right := net.Pipe()
	connections = append(connections, left, right)
	overflow := &blockingRendrLifecycleConn{
		Conn: fakeRendrConn{Conn: left}, release: release, entered: entered,
	}
	overflowScheduled := make(chan struct{})
	go func() {
		owner.retireUnadmittedAccepted(overflow)
		close(overflowScheduled)
	}()
	select {
	case <-overflowScheduled:
		t.Fatal("rejected cleanup producer bypassed its bounded budget")
	case <-time.After(50 * time.Millisecond):
	}

	left, right = net.Pipe()
	connections = append(connections, left, right)
	promptRelease := make(chan struct{})
	close(promptRelease)
	prompt := &blockingRendrLifecycleConn{
		Conn: fakeRendrConn{Conn: left}, release: promptRelease, entered: make(chan struct{}, 1),
	}
	promptResult := make(chan error, 1)
	go func() { promptResult <- closeRendrConnection(prompt, owner) }()
	select {
	case err := <-promptResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("rejected cleanup budget blocked admitted-session lifecycle work")
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case <-overflowScheduled:
	case <-time.After(5 * time.Second):
		t.Fatal("bounded rejected cleanup did not resume after capacity released")
	}
}

func newLifecycleBudgetRuntimeForTest() *Runtime {
	return &Runtime{
		ctx:                     context.Background(),
		rendrWriteHalfCallbacks: make(chan struct{}, maxConcurrentRuntimeRendrWriteHalfCallbacks),
		rendrCloseCallbacks:     make(chan struct{}, maxConcurrentRuntimeRendrCloseCallbacks),
		rendrRejectCallbacks:    make(chan struct{}, maxConcurrentRuntimeRendrRejectCallbacks),
	}
}

func TestRuntimeDirectionAdmissionCapsAreIndependent(t *testing.T) {
	for _, primary := range []string{"accepted", "client"} {
		t.Run(primary+" full", func(t *testing.T) {
			runtime := &Runtime{}
			beginAccepted := func() error { return runtime.beginAcceptedSession() }
			finishAccepted := func() {
				runtime.wg.Done()
				runtime.finishSession(&runtime.activeAccepted)
			}
			beginClient := func() error { return runtime.beginClientAttempt() }
			finishClient := func() {
				runtime.dialWG.Done()
				runtime.finishSession(&runtime.activeClient)
			}

			beginPrimary, finishPrimary, primaryLimit := beginAccepted, finishAccepted, MaxAcceptedSessions
			beginSecondary, finishSecondary := beginClient, finishClient
			if primary == "client" {
				beginPrimary, finishPrimary, primaryLimit = beginClient, finishClient, MaxClientSessions
				beginSecondary, finishSecondary = beginAccepted, finishAccepted
			}
			for index := range primaryLimit {
				if err := beginPrimary(); err != nil {
					t.Fatalf("primary admission %d/%d: %v", index+1, primaryLimit, err)
				}
			}
			if err := beginPrimary(); !errors.Is(err, ErrSessionCapacity) {
				t.Fatalf("over-capacity primary admission error=%v want=%v", err, ErrSessionCapacity)
			}
			secondaryLimit := MaxClientSessions
			if primary == "client" {
				secondaryLimit = MaxAcceptedSessions
			}
			for index := range secondaryLimit {
				if err := beginSecondary(); err != nil {
					t.Fatalf("secondary admission %d/%d: %v", index+1, secondaryLimit, err)
				}
			}
			if err := beginSecondary(); !errors.Is(err, ErrSessionCapacity) {
				t.Fatalf("over-capacity secondary admission error=%v want=%v", err, ErrSessionCapacity)
			}

			status := runtime.Status()
			if runtime.activeSessions != MaxActiveSessions || status.LastError != "" ||
				status.RejectedClient != 1 || status.RejectedAccepted != 1 {
				t.Fatalf("partitioned capacity status=%+v active_sessions=%d", status, runtime.activeSessions)
			}
			finishPrimary()
			if err := beginPrimary(); err != nil {
				t.Fatalf("primary admission did not use its released direction slot: %v", err)
			}
			if err := beginPrimary(); !errors.Is(err, ErrSessionCapacity) {
				t.Fatalf("primary direction cap did not reassert: %v", err)
			}

			for range primaryLimit {
				finishPrimary()
			}
			for range secondaryLimit {
				finishSecondary()
			}
			if runtime.activeSessions != 0 || runtime.activeClient.Load() != 0 || runtime.activeAccepted.Load() != 0 {
				t.Fatalf(
					"direction capacities did not drain: sessions=%d clients=%d accepted=%d",
					runtime.activeSessions, runtime.activeClient.Load(), runtime.activeAccepted.Load(),
				)
			}
		})
	}
}

func TestRuntimeRevokesMaximumClientCapacityWithinAuthorizationBarrier(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peers := make([]net.Conn, 0, MaxClientSessions)
	clients := make([]*trackedConn, 0, MaxClientSessions)
	defer func() {
		for _, peer := range peers {
			_ = peer.Close()
		}
		_ = runtime.Close()
	}()
	for range MaxClientSessions {
		left, right := net.Pipe()
		peers = append(peers, right)
		clients = append(clients, admitTrackedClientForTest(runtime, left))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	started := time.Now()
	err = runtime.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("RevokeContext at capacity: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("RevokeContext exceeded authorization barrier: %s", elapsed)
	}
	for index, client := range clients {
		if _, err := client.Write([]byte{byte(index)}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-revocation client %d Write error=%v want=%v", index, err, net.ErrClosed)
		}
	}
	select {
	case <-runtime.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not finish maximum-capacity cleanup")
	}
	status := runtime.Status()
	if status.ActiveClient != 0 || status.ActiveAccepted != 0 || status.PendingCleanup != 0 {
		t.Fatalf("runtime did not quiesce after capacity revocation: %+v", status)
	}
}

func TestRuntimeCloseBudgetCoversMaximumPacedCleanup(t *testing.T) {
	headroom := time.Duration(
		int64(runtimeCloseTimeout) * int64(maxConcurrentRuntimeRendrCloseCallbacks) / int64(MaxActiveSessions),
	)
	const minimumPerCloseHeadroom = 100 * time.Millisecond
	if headroom < minimumPerCloseHeadroom {
		t.Fatalf("paced close headroom=%s want>=%s", headroom, minimumPerCloseHeadroom)
	}
	closeDelay := headroom / 10
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	peers := make([]net.Conn, 0, MaxActiveSessions)
	defer func() {
		for _, peer := range peers {
			_ = peer.Close()
		}
		_ = runtime.Close()
	}()
	for range MaxActiveSessions {
		left, right := net.Pipe()
		peers = append(peers, right)
		tracked := admitTrackedClientForTest(runtime, &delayedRendrCloseConn{
			Conn:  fakeRendrConn{Conn: left},
			delay: closeDelay,
		})
		tracked.rendrOwner = runtime
	}

	ctx, cancel := context.WithTimeout(context.Background(), runtimeCloseTimeout)
	started := time.Now()
	err = runtime.CloseContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("maximum paced cleanup: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= runtimeCloseTimeout {
		t.Fatalf("maximum paced cleanup exceeded close budget: %s", elapsed)
	}
	status := runtime.Status()
	if status.State != "stopped" || status.ActiveClient != 0 || status.PendingCleanup != 0 {
		t.Fatalf("maximum paced cleanup status=%+v", status)
	}
}

func TestRuntimeStatusReportsPendingCleanupTasks(t *testing.T) {
	runtime := &Runtime{}
	started := make(chan struct{})
	release := make(chan struct{})
	runtime.scheduleSessionTask(func() {
		close(started)
		<-release
	})
	<-started
	if got := runtime.Status().PendingCleanup; got != 1 {
		t.Fatalf("pending cleanup tasks=%d, want 1", got)
	}
	close(release)
	runtime.sessionCloseWG.Wait()
	if got := runtime.Status().PendingCleanup; got != 0 {
		t.Fatalf("pending cleanup tasks after join=%d, want 0", got)
	}
}

func TestRuntimeReportsSafeTerminalDialFailure(t *testing.T) {
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	const (
		targetHost = "only-b.test"
		secret     = "credential=do-not-disclose"
	)
	want := errors.New("dial " + targetHost + " denied: " + secret)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) {
		return nil, want
	})
	_, err := client.Dial(context.Background(), "peer-b", Destination{Host: targetHost, Port: 443})
	if !errors.Is(err, errTerminalUnavailable) {
		t.Fatalf("Dial error = %v, want terminal unavailable", err)
	}
	for _, sensitive := range []string{targetHost, secret, want.Error()} {
		if contains(err.Error(), sensitive) {
			t.Fatalf("Dial error leaked %q: %v", sensitive, err)
		}
	}

	clientStatus := client.Status()
	if clientStatus.LastError != RuntimeStatusErrorEgressUnavailable {
		t.Fatalf("client LastError = %q, want %q", clientStatus.LastError, RuntimeStatusErrorEgressUnavailable)
	}
	serverStatus := waitRuntimeStatus(t, server, func(status RuntimeStatus) bool {
		return status.LastError != ""
	})
	if serverStatus.LastError != RuntimeStatusErrorEgressUnavailable {
		t.Fatalf("server LastError = %q, want %q", serverStatus.LastError, RuntimeStatusErrorEgressUnavailable)
	}
	for _, status := range []RuntimeStatus{clientStatus, serverStatus} {
		if contains(status.LastError, targetHost) || contains(status.LastError, secret) {
			t.Fatalf("status leaked sensitive terminal failure: %+v", status)
		}
	}
}

func TestRuntimeReportsFailedWhenAcceptLoopTerminates(t *testing.T) {
	runtime := newTestRuntime(t)
	if err := runtime.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	status := waitRuntimeStatus(t, runtime, func(status RuntimeStatus) bool {
		return status.State == "failed"
	})
	if status.LastError != RuntimeStatusErrorCarrier {
		t.Fatalf("failed accept status=%+v", status)
	}
}

func TestAcceptedSessionOpenHandshakeHasDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, right := net.Pipe()
	defer right.Close()
	runtime := &Runtime{ctx: ctx, handshakeTimeout: 50 * time.Millisecond}
	done := make(chan error, 1)
	go func() { done <- runtime.serveAccepted(fakeRendrConn{Conn: left}, testOriginClaim) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled open handshake succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("stalled open handshake was not bounded")
	}
}

func TestAcceptedSessionTimeoutNeverAcknowledgesSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, right := net.Pipe()
	defer right.Close()
	upstream, upstreamPeer := net.Pipe()
	defer upstreamPeer.Close()
	runtime := &Runtime{ctx: ctx, handshakeTimeout: 40 * time.Millisecond}
	runtime.egressDialer = func(dialCtx context.Context, _ EgressRequest) (net.Conn, error) {
		<-dialCtx.Done()
		return upstream, nil
	}
	flowID := [16]byte{1}
	accepted := fakeRendrConn{
		Conn:   left,
		flowID: flowID,
		status: rendr.Status{Peer: rendr.PeerStatus{InstanceID: rendr.InstanceID{1}}},
	}
	done := make(chan error, 1)
	go func() { done <- runtime.serveAccepted(accepted, testOriginClaim) }()
	if err := writeOpen(right, Destination{Host: "deadline.example.test", Port: 443}); err != nil {
		t.Fatal(err)
	}
	if err := right.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 8)
	if _, err := io.ReadFull(right, header); err == nil && bytes.Equal(header[:4], ackMagic[:]) && ackCode(header[4]) == ackOK {
		t.Fatal("timed-out accepted session emitted ackOK")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("serveAccepted error = %v, want deadline exceeded", err)
		}
		if category := categoryOf(err); category != runtimeErrorHandshakeTimeout {
			t.Fatalf("serveAccepted category = %v, want handshake timeout", category)
		}
	case <-time.After(time.Second):
		t.Fatal("timed-out accepted session did not return")
	}
	runtime.sessionCloseWG.Wait()
}

func TestAcceptedSessionDeadlineClearFailureNeverAcknowledgesSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, right := net.Pipe()
	defer right.Close()
	upstream, upstreamPeer := net.Pipe()
	defer upstreamPeer.Close()
	clearFailure := errors.New("injected deadline clear failure")
	acceptedConn := &deadlineClearFailureConn{Conn: left, err: clearFailure}
	runtime := &Runtime{ctx: ctx, handshakeTimeout: time.Second}
	runtime.egressDialer = func(context.Context, EgressRequest) (net.Conn, error) {
		return upstream, nil
	}
	accepted := fakeRendrConn{
		Conn:   acceptedConn,
		flowID: [16]byte{1},
		status: rendr.Status{Peer: rendr.PeerStatus{InstanceID: rendr.InstanceID{1}}},
	}
	done := make(chan error, 1)
	go func() { done <- runtime.serveAccepted(accepted, testOriginClaim) }()
	if err := right.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writeOpen(right, Destination{Host: "deadline-clear.example.test", Port: 443}); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 8)
	if _, err := io.ReadFull(right, header); err == nil && bytes.Equal(header[:4], ackMagic[:]) && ackCode(header[4]) == ackOK {
		t.Fatal("deadline-clear failure emitted ackOK")
	}
	select {
	case err := <-done:
		if !errors.Is(err, clearFailure) {
			t.Fatalf("serveAccepted error = %v, want deadline clear failure", err)
		}
		if category := categoryOf(err); category != runtimeErrorCarrier {
			t.Fatalf("serveAccepted category = %v, want carrier", category)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline-clear failure did not return")
	}
	runtime.sessionCloseWG.Wait()
}

func TestConnectionCancellationWatcherStopJoinsInterrupt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	interruptEntered := make(chan struct{})
	releaseInterrupt := make(chan struct{})
	watcher := watchConnectionCancellation(ctx, nil, func() {
		close(interruptEntered)
		<-releaseInterrupt
	})
	cancel()
	select {
	case <-interruptEntered:
	case <-time.After(time.Second):
		t.Fatal("cancellation interrupt did not start")
	}
	stopped := make(chan struct{})
	go func() {
		watcher.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("watcher Stop returned before interrupt callback exited")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseInterrupt)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("watcher Stop did not return after interrupt callback exited")
	}
}

func TestOpenSessionUsesRuntimeHandshakeTimeout(t *testing.T) {
	const timeout = 40 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, right := net.Pipe()
	defer right.Close()
	runtime := &Runtime{ctx: ctx, handshakeTimeout: timeout}

	readOpenDone := make(chan error, 1)
	go func() {
		_, err := readOpen(right)
		readOpenDone <- err
	}()
	started := time.Now()
	err := runtime.openSession(context.Background(), left, Destination{Host: "timeout.test", Port: 443})
	elapsed := time.Since(started)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("openSession error = %v, want context deadline exceeded", err)
	}
	if category := categoryOf(err); category != runtimeErrorHandshakeTimeout {
		t.Fatalf("openSession category = %v, want handshake timeout", category)
	}
	if elapsed < timeout/2 || elapsed > 500*time.Millisecond {
		t.Fatalf("openSession elapsed = %s, configured timeout = %s", elapsed, timeout)
	}
	select {
	case err := <-readOpenDone:
		if err != nil {
			t.Fatalf("readOpen: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("open frame reader did not finish")
	}
}

type fakeRendrConn struct {
	net.Conn
	flowID [16]byte
	status rendr.Status
}

func (fakeRendrConn) Paths() []rendr.PathInfo { return nil }
func (c fakeRendrConn) FlowID() [16]byte      { return c.flowID }
func (c fakeRendrConn) Status() rendr.Status  { return c.status }

type deadlineClearFailureConn struct {
	net.Conn
	err error
}

func (c *deadlineClearFailureConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return c.err
	}
	return c.Conn.SetDeadline(deadline)
}

func TestRuntimeDialCancellationInterruptsOpenHandshake(t *testing.T) {
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) {
		close(entered)
		<-release
		return nil, errors.New("blocked terminal dial released")
	})

	ctx, cancel := context.WithCancel(context.Background())
	dialed := make(chan error, 1)
	go func() {
		_, err := client.Dial(ctx, "peer-b", Destination{Host: "blocked.test", Port: 443})
		dialed <- err
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal dial was not reached")
	}
	cancel()
	select {
	case err := <-dialed:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Dial error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Dial did not stop after its context was canceled")
	}
	if status := client.Status(); status.ActiveClient != 0 || status.TotalClient != 0 {
		t.Fatalf("client status after canceled open = %+v", status)
	}
}

func TestRuntimeCloseClosesActiveClientSessions(t *testing.T) {
	echo := startEcho(t)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	wireRuntimes(t, client, server, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	})

	conn, err := client.Dial(context.Background(), "peer-b", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	if status := client.Status(); status.ActiveClient != 1 {
		t.Fatalf("active clients before Close = %d, want 1", status.ActiveClient)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if status := client.Status(); status.State != "stopped" || status.ActiveClient != 0 {
		t.Fatalf("client status after Close = %+v", status)
	}
	if _, err := conn.Write([]byte("closed")); err == nil {
		t.Fatal("write on a session owned by a closed runtime succeeded")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second session Close: %v", err)
	}
}

func TestRuntimeRevokeContextWaitsForApplicationSessions(t *testing.T) {
	echo := startEcho(t)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	wireRuntimes(t, client, server, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	})
	conn, err := client.Dial(context.Background(), "peer-b", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("before-revocation")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, response); err != nil || string(response) != string(payload) {
		t.Fatalf("pre-revocation response=%q err=%v", response, err)
	}
	waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.ActiveAccepted == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err = server.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	status := server.Status()
	if (status.State != "stopping" && status.State != "stopped") || status.ActiveAccepted != 0 || status.ActiveClient != 0 {
		t.Fatalf("post-revocation status=%+v", status)
	}
}

func TestRuntimeClientRevocationDoesNotWaitForTransportClose(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	release := make(chan struct{})
	entered := make(chan struct{})
	blocking := &blockingRendrLifecycleConn{Conn: fakeRendrConn{Conn: left}, release: release, entered: entered}
	tracked := admitTrackedClientForTest(runtime, blocking)
	tracked.rendrOwner = runtime

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	started := time.Now()
	err = runtime.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("RevokeContext: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 500*time.Millisecond {
		t.Fatalf("client revocation waited for transport Close: %s", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("runtime did not start client transport retirement")
	}
	if status := runtime.Status(); status.ActiveClient != 0 {
		t.Fatalf("active clients after revocation = %d, want 0", status.ActiveClient)
	}
	if _, err := tracked.Write([]byte("must-not-pass-after-revocation")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-revocation Write error = %v, want net.ErrClosed", err)
	}

	close(release)
	select {
	case <-runtime.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not finish after client Close was released")
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("completed Close: %v", err)
	}
}

func TestRuntimeRevocationInterruptsOpeningClientBeforeBlockedClose(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	entered := make(chan struct{})
	blocking := &blockingRendrLifecycleConn{Conn: fakeRendrConn{Conn: left}, release: release, entered: entered}
	if err := runtime.beginClientAttempt(); err != nil {
		t.Fatalf("opening client attempt was rejected: %v", err)
	}
	openRead := make(chan error, 1)
	go func() {
		_, readErr := readOpen(right)
		openRead <- readErr
	}()
	attemptDone := make(chan error, 1)
	go func() {
		defer runtime.dialWG.Done()
		defer runtime.finishSession(&runtime.activeClient)
		var interruptOnce sync.Once
		interrupt := func() {
			interruptOnce.Do(func() { runtime.scheduleSessionConnInterrupt(blocking, runtime) })
		}
		openErr := runtime.openSession(context.Background(), blocking, Destination{Host: "pending.test", Port: 443}, interrupt)
		interrupt()
		attemptDone <- openErr
	}()
	select {
	case err := <-openRead:
		if err != nil {
			t.Fatalf("read opening frame: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("opening client did not write its request")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err = runtime.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("RevokeContext: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("opening client transport Close was not attempted")
	}
	select {
	case err := <-attemptDone:
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			t.Fatalf("opening client error=%v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("opening client remained blocked behind transport Close")
	}
	if status := runtime.Status(); status.ActiveClient != 0 {
		t.Fatalf("active clients after opening revocation=%d, want 0", status.ActiveClient)
	}
	select {
	case <-runtime.closed:
		t.Fatal("runtime reported complete while opening transport Close remained blocked")
	default:
	}

	unblock()
	select {
	case <-runtime.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not finish after opening transport Close was released")
	}
}

func TestRuntimeRevocationInterruptsAcceptedHandshakeBeforeBlockedClose(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	closeEntered := make(chan struct{})
	readEntered := make(chan struct{})
	observed := &readEnteredConn{Conn: left, entered: readEntered}
	blocking := &blockingCloseConn{Conn: observed, release: release, entered: closeEntered}
	conn := fakeRendrConn{Conn: blocking}
	runtime.admissionMu.Lock()
	runtime.activeAccepted.Add(1)
	runtime.activeSessions++
	runtime.wg.Add(1)
	runtime.admissionMu.Unlock()
	acceptedDone := make(chan error, 1)
	go func() {
		defer runtime.wg.Done()
		defer runtime.finishSession(&runtime.activeAccepted)
		acceptedDone <- runtime.serveAccepted(conn, testOriginClaim)
	}()
	select {
	case <-readEntered:
	case <-time.After(time.Second):
		t.Fatal("accepted session did not enter its opening handshake")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err = runtime.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("RevokeContext: %v", err)
	}
	select {
	case <-closeEntered:
	case <-time.After(time.Second):
		t.Fatal("accepted handshake transport Close was not attempted")
	}
	select {
	case err := <-acceptedDone:
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			t.Fatalf("accepted handshake error=%v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted handshake remained blocked behind transport Close")
	}
	if status := runtime.Status(); status.ActiveAccepted != 0 {
		t.Fatalf("active accepted sessions after revocation=%d, want 0", status.ActiveAccepted)
	}
	select {
	case <-runtime.closed:
		t.Fatal("runtime reported complete while accepted transport Close remained blocked")
	default:
	}

	unblock()
	select {
	case <-runtime.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not finish after accepted transport Close was released")
	}
}

func TestRuntimeRejectingUnadmittedAcceptDoesNotWaitForBlockedClose(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	entered := make(chan struct{})
	blocking := &blockingRendrLifecycleConn{Conn: fakeRendrConn{Conn: left}, release: release, entered: entered}
	started := time.Now()
	runtime.retireUnadmittedAccepted(blocking)
	if elapsed := time.Since(started); elapsed >= 100*time.Millisecond {
		t.Fatalf("unadmitted accept retirement blocked for %s", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("unadmitted accepted connection Close was not attempted")
	}
	drained := make(chan struct{})
	go func() {
		runtime.sessionCloseWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("transport cleanup completed before blocked Close was released")
	default:
	}
	unblock()
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("unadmitted accept cleanup was not tracked to completion")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeCloseContextBoundsBrokenConnectionClose(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	release := make(chan struct{})
	entered := make(chan struct{})
	blocking := &blockingRendrLifecycleConn{Conn: fakeRendrConn{Conn: left}, release: release, entered: entered}
	tracked := admitTrackedClientForTest(runtime, blocking)
	tracked.rendrOwner = runtime

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	started := time.Now()
	err = runtime.CloseContext(ctx)
	cancel()
	if !errors.Is(err, ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CloseContext error = %v, want incomplete deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("CloseContext exceeded its deadline by too much: %s", elapsed)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("broken connection Close was not attempted")
	}
	if err := runtime.ForceClose(); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatalf("ForceClose error = %v, want incomplete shutdown", err)
	}
	close(release)
	select {
	case <-runtime.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not finish after broken Close was released")
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("completed Close: %v", err)
	}
}

func admitTrackedClientForTest(runtime *Runtime, conn net.Conn) *trackedConn {
	tracked := &trackedConn{Conn: conn}
	tracked.release = func() { runtime.releaseClient(tracked) }
	tracked.finishApplication = func() { runtime.finishSession(&runtime.activeClient) }
	tracked.interruptApplication = func() {
		runtime.scheduleSessionTask(func() { _ = conn.SetDeadline(time.Now()) })
	}
	runtime.admissionMu.Lock()
	runtime.clientsMu.Lock()
	runtime.clients[tracked] = struct{}{}
	runtime.clientsWG.Add(1)
	runtime.activeSessions++
	runtime.activeClient.Add(1)
	runtime.clientsMu.Unlock()
	runtime.admissionMu.Unlock()
	return tracked
}

func TestOpenProtocolRejectsInvalidAndOversizedFrames(t *testing.T) {
	if err := (Destination{Host: "", Port: 80}).Validate(); err == nil {
		t.Fatal("empty host accepted")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() {
		header := make([]byte, 12)
		copy(header[:4], openMagic[:])
		header[4] = openVersion
		header[5] = openNetworkTCP
		header[10] = 1
		header[11] = 254
		_, _ = left.Write(header)
	}()
	if _, err := readOpen(right); err == nil {
		t.Fatal("oversized target was accepted")
	}
}

func TestAckUsesFixedSafeClassifications(t *testing.T) {
	cases := []struct {
		name    string
		code    ackCode
		message string
		wantErr error
	}{
		{name: "success", code: ackOK, message: ""},
		{name: "invalid request", code: ackInvalidRequest, message: "invalid request", wantErr: errTerminalInvalidRequest},
		{name: "egress unavailable", code: ackEgressUnavailable, message: "egress unavailable", wantErr: errTerminalUnavailable},
		{name: "egress timeout", code: ackEgressTimeout, message: "egress timeout", wantErr: errTerminalTimeout},
		{name: "session failure", code: ackSessionFailure, message: "session failed", wantErr: errTerminalSessionFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var frame bytes.Buffer
			if err := writeAck(&frame, tc.code); err != nil {
				t.Fatal(err)
			}
			payload := frame.Bytes()
			if len(payload) != 8+len(tc.message) || ackCode(payload[4]) != tc.code || string(payload[8:]) != tc.message {
				t.Fatalf("ACK frame = %x, code/message = %d/%q", payload, tc.code, tc.message)
			}
			err := readAck(bytes.NewReader(payload))
			if tc.wantErr == nil && err != nil {
				t.Fatalf("readAck: %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("readAck error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	const untrusted = "target=private.example credential=super-secret"
	header := make([]byte, 8)
	copy(header[:4], ackMagic[:])
	header[4] = byte(ackEgressUnavailable)
	binary.BigEndian.PutUint16(header[6:8], uint16(len(untrusted)))
	frame := append(header, []byte(untrusted)...)
	err := readAck(bytes.NewReader(frame))
	if !errors.Is(err, errInvalidAck) {
		t.Fatalf("untrusted ACK error = %v, want invalid acknowledgement", err)
	}
	if contains(err.Error(), untrusted) || contains(err.Error(), "super-secret") {
		t.Fatalf("untrusted ACK text was reflected: %v", err)
	}
}

func TestWriteFullTreatsCompleteWriteWithErrorAsDelivered(t *testing.T) {
	injected := errors.New("writer reported an error after accepting all bytes")
	writer := &fullWriteErrorWriter{err: injected}
	if err := writeAck(writer, ackOK); err != nil {
		t.Fatalf("writeAck returned an error after a complete write: %v", err)
	}
	if err := readAck(bytes.NewReader(writer.Bytes())); err != nil {
		t.Fatalf("delivered ACK frame is invalid: %v", err)
	}
}

func TestSuccessAckWriteIsTheCancellationLinearizationPoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	left, right := net.Pipe()
	defer right.Close()
	conn := &cancelAfterWriteConn{Conn: left, cancel: cancel}
	runtime := &Runtime{ctx: ctx}
	readDone := make(chan error, 1)
	go func() {
		frame := make([]byte, 8)
		_, err := io.ReadFull(right, frame)
		if err == nil {
			err = readAck(bytes.NewReader(frame))
		}
		readDone <- err
	}()
	if err := runtime.writeSuccessAck(conn, nil); err != nil {
		t.Fatalf("writeSuccessAck after complete delivery: %v", err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("client did not receive ackOK: %v", err)
	}
	runtime.sessionCloseWG.Wait()
}

func TestSuccessAckTimeoutPreservesDeadlineClassification(t *testing.T) {
	runtime := &Runtime{ctx: context.Background()}
	conn := newBlockingAckConn()
	started := time.Now()
	err := runtime.writeSuccessAck(conn, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("writeSuccessAck error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed < ackWriteTimeout/2 || elapsed > ackWriteTimeout+time.Second {
		t.Fatalf("ACK timeout elapsed = %s, configured = %s", elapsed, ackWriteTimeout)
	}
	runtime.sessionCloseWG.Wait()
}

func TestRuntimeStatusErrorCategoriesAreStable(t *testing.T) {
	cases := []struct {
		category runtimeErrorCategory
		want     string
	}{
		{category: runtimeErrorCanceled, want: RuntimeStatusErrorCanceled},
		{category: runtimeErrorCarrier, want: RuntimeStatusErrorCarrier},
		{category: runtimeErrorHandshakeTimeout, want: RuntimeStatusErrorHandshakeTimeout},
		{category: runtimeErrorProtocol, want: RuntimeStatusErrorProtocol},
		{category: runtimeErrorEgressUnavailable, want: RuntimeStatusErrorEgressUnavailable},
		{category: runtimeErrorEgressTimeout, want: RuntimeStatusErrorEgressTimeout},
		{category: runtimeErrorStream, want: RuntimeStatusErrorStream},
		{category: runtimeErrorInternal, want: RuntimeStatusErrorInternal},
		{category: runtimeErrorCategory(255), want: RuntimeStatusErrorInternal},
	}
	seen := make(map[string]struct{}, len(cases))
	for _, tc := range cases {
		got := tc.category.statusMessage()
		if got != tc.want {
			t.Fatalf("category %d message = %q, want %q", tc.category, got, tc.want)
		}
		if tc.category != runtimeErrorCategory(255) {
			if _, duplicate := seen[got]; duplicate {
				t.Fatalf("duplicate status category message %q", got)
			}
			seen[got] = struct{}{}
		}
	}
}

func TestRendrDialErrorClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want runtimeErrorCategory
	}{
		{name: "carrier", err: errors.New("dial failed"), want: runtimeErrorCarrier},
		{name: "protocol version", err: fmt.Errorf("peer rejected: %w", rendr.ErrPeerProtoVersion), want: runtimeErrorProtocol},
		{name: "peer protocol", err: rendr.ErrPeerProtocol, want: runtimeErrorProtocol},
		{name: "dial cleanup capacity", err: rendr.ErrDialCleanupCapacity, want: runtimeErrorInternal},
		{name: "factory capacity", err: &rendr.FactoryError{FactoryID: "xray-stream", Kind: rendr.FactoryKindStream, Reason: rendr.FactoryReasonCapacity}, want: runtimeErrorInternal},
		{name: "listener callback", err: &rendr.ListenerCallbackError{Source: "xray-stream", Operation: rendr.ListenerCallbackAccept, Reason: rendr.ListenerCallbackResourceLimited}, want: runtimeErrorInternal},
		{name: "migration observer limit", err: rendr.ErrMigrationObserverLimit, want: runtimeErrorInternal},
		{name: "canceled cleanup capacity", err: errors.Join(context.Canceled, rendr.ErrDialCleanupCapacity), want: runtimeErrorInternal},
		{name: "deadline factory capacity", err: errors.Join(context.DeadlineExceeded, &rendr.FactoryError{FactoryID: "xray-stream", Kind: rendr.FactoryKindStream, Reason: rendr.FactoryReasonCapacity}), want: runtimeErrorInternal},
		{name: "canceled", err: context.Canceled, want: runtimeErrorCanceled},
		{name: "deadline", err: context.DeadlineExceeded, want: runtimeErrorCanceled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRendrDialError(tc.err); got != tc.want {
				t.Fatalf("category = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestUnsupportedPacketSessionsAreDrained(t *testing.T) {
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) {
		return nil, errors.New("packet rejection must not reach x-tier egress")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	packet, dialErr := client.runtime.DialPacket(ctx, rendr.SessionConfig{Root: rendr.Path(
		"packet-rejected",
		rendr.PathSpec{
			Transport: xrayStreamFactory,
			Address:   "packet-rejected",
			Opts:      map[string]string{"name": "packet-rejected"},
		},
	)})
	if packet != nil {
		defer packet.Close()
	}
	if dialErr != nil && !errors.Is(dialErr, net.ErrClosed) && !errors.Is(dialErr, context.Canceled) {
		t.Fatalf("DialPacket rejection = %v", dialErr)
	}
	status := waitRuntimeStatus(t, server, func(status RuntimeStatus) bool {
		return status.LastError == RuntimeStatusErrorProtocol && status.AcceptedFlowIDs == 0
	})
	if status.ActiveAccepted != 0 || status.TotalAccepted != 0 || status.PacketSupported {
		t.Fatalf("unsupported packet session reached x-tier acceptance: %+v", status)
	}
}

func TestActionableCloseErrorPreservesHardJoinedFailure(t *testing.T) {
	hard := errors.New("hard teardown failure")
	err := fmt.Errorf("outer close: %w", errors.Join(
		fmt.Errorf("graceful: %w", rendr.ErrGracefulCloseTimeout),
		fmt.Errorf("closed: %w", net.ErrClosed),
		fmt.Errorf("actionable: %w", hard),
	))
	filtered := actionableCloseError(err)
	if !errors.Is(filtered, hard) {
		t.Fatalf("filtered error = %v, want hard teardown failure", filtered)
	}
	if errors.Is(filtered, rendr.ErrGracefulCloseTimeout) || errors.Is(filtered, net.ErrClosed) {
		t.Fatalf("filtered error retained benign leaves: %v", filtered)
	}
	if got := actionableCloseError(errors.Join(rendr.ErrGracefulCloseTimeout, net.ErrClosed)); got != nil {
		t.Fatalf("all-benign close error = %v, want nil", got)
	}
}

func TestRuntimeStatusRedactsCarrierError(t *testing.T) {
	runtime := newTestRuntime(t)
	const secret = "peer-token=do-not-disclose"
	if err := runtime.SetDialers(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("carrier authentication failed: " + secret)
	}, func(context.Context, EgressRequest) (net.Conn, error) {
		return nil, errors.New("unused")
	}); err != nil {
		t.Fatal(err)
	}
	_, err := runtime.Dial(context.Background(), "peer-secret", Destination{Host: "private.test", Port: 443})
	if err == nil {
		t.Fatal("Dial succeeded")
	}
	status := runtime.Status()
	if status.LastError != RuntimeStatusErrorCarrier {
		t.Fatalf("LastError = %q, want %q", status.LastError, RuntimeStatusErrorCarrier)
	}
	if contains(status.LastError, secret) || contains(status.LastError, "peer-secret") || contains(status.LastError, "private.test") {
		t.Fatalf("LastError leaked connection details: %q", status.LastError)
	}
}

func TestProxyStreamHardErrorInterruptsBothDirections(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "arbitrary hard error", err: errors.New("injected hard read failure")},
		{name: "first closed error", err: net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leftPipe, leftPeer := net.Pipe()
			rightPipe, rightPeer := net.Pipe()
			defer leftPeer.Close()
			defer rightPeer.Close()
			left := newReadErrorConn(leftPipe, tc.err)
			right := newObservedReadConn(rightPipe)

			done := make(chan error, 1)
			go func() { done <- proxyStream(context.Background(), left, right) }()
			select {
			case err := <-done:
				if !errors.Is(err, tc.err) {
					t.Fatalf("proxyStream error = %v, want %v", err, tc.err)
				}
			case <-time.After(time.Second):
				t.Fatal("proxyStream did not wake its blocked copy direction")
			}
			for name, signal := range map[string]<-chan struct{}{
				"left deadline":   left.deadlineSet,
				"right deadline":  right.deadlineSet,
				"right read exit": right.readExited,
			} {
				select {
				case <-signal:
				default:
					t.Fatalf("proxyStream returned before %s", name)
				}
			}
			_ = left.Close()
			_ = right.Close()
		})
	}
}

func TestProxyStreamCancellationDoesNotWaitForBlockedHalfClose(t *testing.T) {
	leftPipe, leftPeer := net.Pipe()
	rightPipe, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	release := make(chan struct{})
	entered := make(chan struct{})
	var releaseOnce sync.Once
	unblockHalfClose := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblockHalfClose)
	left := newObservedReadConn(leftPipe)
	right := &blockingHalfCloseConn{Conn: rightPipe, release: release, entered: entered}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- proxyStream(ctx, left, right) }()

	if err := leftPeer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("proxy did not enter the terminal half-close")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("proxyStream error=%v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("proxyStream cancellation waited for blocked CloseWrite")
	}
	unblockHalfClose()
}

func TestRuntimeRevocationDoesNotWaitForTransportClose(t *testing.T) {
	echo := startEcho(t)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	release := make(chan struct{})
	entered := make(chan struct{})
	var releaseOnce sync.Once
	unblockClose := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblockClose)
	wireRuntimes(t, client, server, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
		if err != nil {
			return nil, err
		}
		return &blockingCloseConn{Conn: conn, release: release, entered: entered}, nil
	})

	conn, err := client.Dial(context.Background(), "peer-b", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("before-blocked-close")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, response); err != nil || !bytes.Equal(response, payload) {
		t.Fatalf("pre-revocation response=%q err=%v", response, err)
	}
	waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.ActiveAccepted == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err = server.RevokeContext(ctx)
	cancel()
	if err != nil {
		t.Fatalf("revocation waited for transport Close: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("runtime did not start transport retirement")
	}
	if status := server.Status(); status.ActiveAccepted != 0 || status.ActiveClient != 0 {
		t.Fatalf("post-revocation status=%+v", status)
	}
	unblockClose()
}

func TestProxyStreamPreservesBidirectionalHalfClose(t *testing.T) {
	left, leftPeer := tcpConnPair(t)
	right, rightPeer := tcpConnPair(t)
	deadline := time.Now().Add(2 * time.Second)
	for _, conn := range []*net.TCPConn{left, leftPeer, right, rightPeer} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan error, 1)
	go func() { done <- proxyStream(context.Background(), left, right) }()
	request := []byte("request-before-half-close")
	if _, err := leftPeer.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := leftPeer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	gotRequest, err := io.ReadAll(rightPeer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRequest, request) {
		t.Fatalf("request = %q, want %q", gotRequest, request)
	}

	response := []byte("response-after-request-eof")
	if _, err := rightPeer.Write(response); err != nil {
		t.Fatal(err)
	}
	if err := rightPeer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	gotResponse, err := io.ReadAll(leftPeer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotResponse, response) {
		t.Fatalf("response = %q, want %q", gotResponse, response)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("proxyStream: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("proxyStream did not finish after both half-closes")
	}
}

func TestProxyStreamRejectsEndpointWithoutHalfClose(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	done := make(chan error, 1)
	go func() { done <- proxyStream(context.Background(), left, right) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrHalfCloseUnsupported) {
			t.Fatalf("proxyStream error = %v, want ErrHalfCloseUnsupported", err)
		}
	case <-time.After(time.Second):
		t.Fatal("proxyStream did not reject missing CloseWrite support")
	}
}

func TestProxyStreamMissingHalfCloseDoesNotWaitForBlockedClose(t *testing.T) {
	leftPipe, leftPeer := net.Pipe()
	rightPipe, rightPeer := net.Pipe()
	t.Cleanup(func() { _ = leftPeer.Close() })
	t.Cleanup(func() { _ = rightPeer.Close() })
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	entered := make(chan struct{})
	left := &blockingCloseOnlyConn{Conn: leftPipe, release: release, entered: entered}
	done := make(chan error, 1)
	go func() { done <- proxyStream(context.Background(), left, rightPipe) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrHalfCloseUnsupported) {
			t.Fatalf("proxyStream error=%v, want ErrHalfCloseUnsupported", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("missing half-close path waited for transport Close")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("missing half-close path did not start transport retirement")
	}
	unblock()
}

func TestRuntimeHardProxyErrorReleasesAcceptedSlot(t *testing.T) {
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	hardErr := errors.New("write failure credential=do-not-disclose")
	upstream := newBlockingWriteErrorConn(hardErr)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) {
		return upstream, nil
	})
	waitRuntimeStatus(t, server, func(status RuntimeStatus) bool {
		return status.ActiveAccepted == 0 && len(server.acceptedSlots) == acceptedAdmissionSlots-MaxAcceptedSessions
	})
	baselineSlots := len(server.acceptedSlots)

	conn, err := client.Dial(context.Background(), "peer-b", Destination{Host: "slot.test", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("trigger hard proxy error")); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("trigger write: %v", err)
	}
	select {
	case <-upstream.writeEntered:
	case <-time.After(time.Second):
		t.Fatal("terminal write was not attempted")
	}
	status := waitRuntimeStatus(t, server, func(status RuntimeStatus) bool {
		return status.ActiveAccepted == 0 && status.LastError != ""
	})
	if status.LastError != RuntimeStatusErrorStream {
		t.Fatalf("LastError = %q, want %q", status.LastError, RuntimeStatusErrorStream)
	}
	if len(server.acceptedSlots) != baselineSlots {
		t.Fatalf("accepted slots in use = %d, want idle baseline %d", len(server.acceptedSlots), baselineSlots)
	}
	if contains(status.LastError, "credential") || contains(status.LastError, "slot.test") {
		t.Fatalf("LastError leaked proxy failure: %q", status.LastError)
	}
}

type readErrorConn struct {
	net.Conn
	err          error
	closeOnce    sync.Once
	deadlineOnce sync.Once
	closed       chan struct{}
	deadlineSet  chan struct{}
}

type fullWriteErrorWriter struct {
	bytes.Buffer
	err error
}

func (w *fullWriteErrorWriter) Write(payload []byte) (int, error) {
	written, _ := w.Buffer.Write(payload)
	return written, w.err
}

type cancelAfterWriteConn struct {
	net.Conn
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelAfterWriteConn) Write(payload []byte) (int, error) {
	written, err := c.Conn.Write(payload)
	if written == len(payload) {
		c.once.Do(c.cancel)
	}
	return written, err
}

type blockingAckConn struct {
	writeStarted chan struct{}
	closed       chan struct{}
	writeOnce    sync.Once
	closeOnce    sync.Once
}

func newBlockingAckConn() *blockingAckConn {
	return &blockingAckConn{writeStarted: make(chan struct{}), closed: make(chan struct{})}
}

func (c *blockingAckConn) Read([]byte) (int, error) { return 0, net.ErrClosed }
func (c *blockingAckConn) Write([]byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })
	<-c.closed
	return 0, net.ErrClosed
}
func (c *blockingAckConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (*blockingAckConn) LocalAddr() net.Addr              { return testAddr("local") }
func (*blockingAckConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (*blockingAckConn) SetDeadline(time.Time) error      { return nil }
func (*blockingAckConn) SetReadDeadline(time.Time) error  { return nil }
func (*blockingAckConn) SetWriteDeadline(time.Time) error { return nil }

func newReadErrorConn(conn net.Conn, err error) *readErrorConn {
	return &readErrorConn{
		Conn:        conn,
		err:         err,
		closed:      make(chan struct{}),
		deadlineSet: make(chan struct{}),
	}
}

func (c *readErrorConn) Read([]byte) (int, error) { return 0, c.err }

func (c *readErrorConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *readErrorConn) SetDeadline(deadline time.Time) error {
	c.deadlineOnce.Do(func() { close(c.deadlineSet) })
	return c.Conn.SetDeadline(deadline)
}

func (*readErrorConn) CloseWrite() error { return nil }

type observedReadConn struct {
	net.Conn
	closeOnce    sync.Once
	deadlineOnce sync.Once
	readExitOnce sync.Once
	closed       chan struct{}
	deadlineSet  chan struct{}
	readExited   chan struct{}
}

func newObservedReadConn(conn net.Conn) *observedReadConn {
	return &observedReadConn{
		Conn:        conn,
		closed:      make(chan struct{}),
		deadlineSet: make(chan struct{}),
		readExited:  make(chan struct{}),
	}
}

func (c *observedReadConn) Read(payload []byte) (int, error) {
	n, err := c.Conn.Read(payload)
	c.readExitOnce.Do(func() { close(c.readExited) })
	return n, err
}

func (c *observedReadConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *observedReadConn) SetDeadline(deadline time.Time) error {
	c.deadlineOnce.Do(func() { close(c.deadlineSet) })
	return c.Conn.SetDeadline(deadline)
}

func (*observedReadConn) CloseWrite() error { return nil }

type blockingWriteErrorConn struct {
	err          error
	closeOnce    sync.Once
	writeOnce    sync.Once
	closed       chan struct{}
	writeEntered chan struct{}
}

type blockingCloseConn struct {
	net.Conn
	release   <-chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
}

type blockingRendrLifecycleConn struct {
	rendr.Conn
	release   <-chan struct{}
	entered   chan<- struct{}
	enterOnce sync.Once
}

type delayedRendrCloseConn struct {
	rendr.Conn
	delay time.Duration
}

func (c *delayedRendrCloseConn) Close() error {
	time.Sleep(c.delay)
	return c.Conn.Close()
}

func (c *blockingRendrLifecycleConn) enter() {
	c.enterOnce.Do(func() { c.entered <- struct{}{} })
	<-c.release
}

func (c *blockingRendrLifecycleConn) Close() error {
	c.enter()
	return c.Conn.Close()
}

func (c *blockingRendrLifecycleConn) CloseWrite() error {
	c.enter()
	return nil
}

type blockingHalfCloseConn struct {
	net.Conn
	release   <-chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
}

type blockingCloseOnlyConn struct {
	net.Conn
	release   <-chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
}

func (c *blockingCloseOnlyConn) Close() error {
	c.enterOnce.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

type readEnteredConn struct {
	net.Conn
	entered   chan struct{}
	enterOnce sync.Once
}

func (c *readEnteredConn) Read(payload []byte) (int, error) {
	c.enterOnce.Do(func() { close(c.entered) })
	return c.Conn.Read(payload)
}

func (c *blockingHalfCloseConn) CloseWrite() error {
	c.enterOnce.Do(func() { close(c.entered) })
	<-c.release
	return nil
}

func (c *blockingCloseConn) Close() error {
	c.enterOnce.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func (c *blockingCloseConn) CloseWrite() error {
	closer, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return ErrHalfCloseUnsupported
	}
	return closer.CloseWrite()
}

func newBlockingWriteErrorConn(err error) *blockingWriteErrorConn {
	return &blockingWriteErrorConn{
		err:          err,
		closed:       make(chan struct{}),
		writeEntered: make(chan struct{}),
	}
}

func (c *blockingWriteErrorConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingWriteErrorConn) Write([]byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeEntered) })
	return 0, c.err
}

func (c *blockingWriteErrorConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (*blockingWriteErrorConn) CloseWrite() error { return nil }

func (*blockingWriteErrorConn) LocalAddr() net.Addr              { return testAddr("local") }
func (*blockingWriteErrorConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (*blockingWriteErrorConn) SetDeadline(time.Time) error      { return nil }
func (*blockingWriteErrorConn) SetReadDeadline(time.Time) error  { return nil }
func (*blockingWriteErrorConn) SetWriteDeadline(time.Time) error { return nil }

type testAddr string

func (address testAddr) Network() string { return "test" }
func (address testAddr) String() string  { return string(address) }

func tcpConnPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *net.TCPConn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	peer, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	var proxy *net.TCPConn
	select {
	case proxy = <-accepted:
	case err := <-acceptErr:
		_ = peer.Close()
		_ = listener.Close()
		t.Fatal(err)
	case <-time.After(time.Second):
		_ = peer.Close()
		_ = listener.Close()
		t.Fatal("TCP pair accept timed out")
	}
	if err := listener.Close(); err != nil {
		_ = proxy.Close()
		_ = peer.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = peer.Close()
	})
	return proxy, peer
}

func waitRuntimeStatus(t *testing.T, runtime *Runtime, condition func(RuntimeStatus) bool) RuntimeStatus {
	return waitRuntimeStatusWithin(t, runtime, 2*time.Second, condition)
}

func waitRuntimeStatusWithin(
	t *testing.T,
	runtime *Runtime,
	timeout time.Duration,
	condition func(RuntimeStatus) bool,
) RuntimeStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		status := runtime.Status()
		if condition(status) {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("runtime status condition not reached: %+v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func closeTestConnections(connections []net.Conn, cancels []context.CancelFunc) error {
	var closeErr error
	for index, conn := range connections {
		if conn != nil {
			closeErr = errors.Join(closeErr, actionableCloseError(conn.Close()))
		}
		if index < len(cancels) && cancels[index] != nil {
			cancels[index]()
		}
	}
	return closeErr
}

func newTestRuntime(t *testing.T) *Runtime {
	t.Helper()
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := runtime.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return runtime
}

func wireRuntimes(t *testing.T, client, server *Runtime, egress EgressDialer) {
	t.Helper()
	stream := streamDialerToRuntime(server)
	if err := client.SetDialers(stream, func(context.Context, EgressRequest) (net.Conn, error) {
		return nil, errors.New("client egress must not be used")
	}); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDialers(stream, egress); err != nil {
		t.Fatal(err)
	}
}

func streamDialerToRuntime(server *Runtime) StreamDialer {
	return func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		left, right := net.Pipe()
		accepted := make(chan error, 1)
		go func() { accepted <- server.InjectCarrier(ctx, testOriginClaim, right) }()
		select {
		case err := <-accepted:
			if err != nil {
				_ = left.Close()
				_ = right.Close()
				return nil, err
			}
			return left, nil
		case <-ctx.Done():
			_ = left.Close()
			_ = right.Close()
			return nil, ctx.Err()
		}
	}
}

func startEcho(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
	return listener
}

func destinationFromAddr(t *testing.T, address string) Destination {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	value, err := net.LookupPort("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	return Destination{Host: host, Port: uint16(value)}
}

func itoa(port uint16) string { return net.JoinHostPort("", "")[1:1] + fmtUint(port) }

func fmtUint(port uint16) string {
	var buffer [5]byte
	end := len(buffer)
	value := int(port)
	for value > 0 {
		end--
		buffer[end] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[end:])
}

func contains(value, part string) bool {
	for index := 0; index+len(part) <= len(value); index++ {
		if value[index:index+len(part)] == part {
			return true
		}
	}
	return false
}

func TestRuntimeCloseIsIdempotent(t *testing.T) {
	runtime, err := NewRuntime(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- runtime.Close() }()
	go func() { done <- runtime.Close() }()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Close timed out")
		}
	}
}
