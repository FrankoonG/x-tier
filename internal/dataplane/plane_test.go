package dataplane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/proxy"
)

const testVLESSUUID = "d342d11e-d424-4583-b36e-524ab1f0afa4"

func xrayStatusQuiescent(status xrayrt.Status) bool {
	return status.Current != nil && status.Current.RefCount == 0 && len(status.Draining) == 0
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
	previousAuthorization := a.Status().EgressAuthorizationDigest
	if err := a.Apply(context.Background(), metadataOnly); err != nil {
		t.Fatal(err)
	}
	if status := a.Status(); status.AppliedRevision != 2 || status.EgressAuthorizationRevision != 2 ||
		status.EgressAuthorizationDigest != previousAuthorization {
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
	assertBoundListener(t, status, "xtier-inbound/user/user-socks", oldSOCKS)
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
	assertBoundListener(t, status, "xtier-inbound/user/user-socks", newSOCKS)
	assertSOCKSEcho(t, newSOCKS, origin)
	if conn, err := net.DialTimeout("tcp", oldSOCKS, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("old SOCKS listener remained reachable after successful replacement")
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
	stale.Inbounds[0].Native.Settings = json.RawMessage(`{"auth":"password","accounts":[{"user":"terminal","pass":"revoked-password"}],"udp":false}`)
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
	// A listener bound to a route dials through the rendr runtime.
	cfg := bindTestIntent(t, withTestRouteIdentity(t, entryConfig(socksAddress, peerAddress)), []string{"tcp"})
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
	plane.rendr = pinnedFakeRendrRuntime{runtime}
	plane.lifecycleMu.Unlock()

	dialCtx, cancelDial := context.WithCancel(context.Background())
	dialDone := make(chan error, 1)
	go func() {
		_, dialErr := plane.Dial(dialCtx, xraybridge.UserRequest{
			InboundTag: configstore.InboundRuntimeTag(cfg.Inbounds[0]),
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
	candidate.Inbounds[0].Native.Settings = json.RawMessage(`{"auth":"password","accounts":[{"user":"terminal","pass":"credential-that-must-not-escape"}],"udp":false,"typo":true}`)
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

// entryConfig is one plane with a user SOCKS listener that exits through
// this node. Before realm directories exist no route can reach another node,
// so the second address is unused.
func entryConfig(socksAddress, _ string) configstore.Config {
	cfg := configstore.DefaultConfig()
	cfg.Revision = 1
	cfg.Inbounds = []configstore.InboundConfig{{
		ID:       "user-socks",
		Protocol: "socks",
		Purpose:  "user",
		Listen:   socksAddress,
		Enabled:  true,
		Native:   &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"terminal","pass":"entry-secret"}],"udp":false}`)},
	}}
	return cfg
}

// terminalConfig is one plane with a node listener. It has no account
// before realm keys exist and waits for a realm.
func terminalConfig(carrierAddress string) configstore.Config {
	cfg := configstore.DefaultConfig()
	cfg.Revision = 1
	cfg.Inbounds = []configstore.InboundConfig{{
		Kind:    "node-vless",
		Purpose: "node",
		Listen:  carrierAddress,
		Enabled: true,
	}}
	return cfg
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
	revokeCalls     int
	revokeMatch     func(rendradapter.OriginClaim) bool
	revokeRelease   <-chan struct{}
	claims          chan rendradapter.OriginClaim
}

func (r *fakeRendrRuntime) revocations() (int, func(rendradapter.OriginClaim) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revokeCalls, r.revokeMatch
}

// pinnedFakeRendrRuntime lets a route-bound dial, which pins its outbound,
// reach the fake runtime's blocking Dial.
type pinnedFakeRendrRuntime struct{ *fakeRendrRuntime }

func (r pinnedFakeRendrRuntime) DialWithCarrier(ctx context.Context, tag string, target rendradapter.Destination, binding *rendradapter.CarrierBinding) (net.Conn, error) {
	conn, err := r.Dial(ctx, tag, target)
	if binding != nil && binding.Release != nil {
		_ = binding.Release()
	}
	return conn, err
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

func (r *fakeRendrRuntime) InjectCarrier(_ context.Context, claim rendradapter.OriginClaim, conn net.Conn) error {
	if !r.acceptCarrier {
		return errors.New("fake rendr carrier injection is unavailable")
	}
	if r.claims != nil {
		select {
		case r.claims <- claim:
		default:
		}
	}
	if r.injected != nil {
		select {
		case r.injected <- conn:
		default:
		}
	}
	return nil
}

func (r *fakeRendrRuntime) RevokeOrigins(ctx context.Context, match func(rendradapter.OriginClaim) bool) error {
	r.mu.Lock()
	r.revokeCalls++
	r.revokeMatch = match
	release := r.revokeRelease
	r.mu.Unlock()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return errors.Join(rendradapter.ErrRevocationIncomplete, ctx.Err())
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
