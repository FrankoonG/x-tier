package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
)

var testSource = netip.MustParseAddr("192.0.2.10")

// startPrincipalPlane starts a plane with one node inbound whose principal
// table follows the configuration revision, and swaps its rendr runtime
// for a fake that accepts carriers. A replacement runtime from the factory
// accepts carriers too.
func startPrincipalPlane(t *testing.T, tables map[int64]map[string]realm.Principal) (*Plane, *fakeRendrRuntime, configstore.Config) {
	t.Helper()
	plane, runtime, cfg := startUnclosedPrincipalPlane(t, tables)
	t.Cleanup(func() { closePlane(t, plane) })
	return plane, runtime, cfg
}

// startUnclosedPrincipalPlane is startPrincipalPlane for a test that owns
// the plane's shutdown.
func startUnclosedPrincipalPlane(t *testing.T, tables map[int64]map[string]realm.Principal) (*Plane, *fakeRendrRuntime, configstore.Config) {
	t.Helper()
	usePrincipalTables(t, tables)
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := closeRendrRuntime(plane.currentRendr()); err != nil {
		t.Fatal(err)
	}
	runtime := newCarrierFakeRuntime()
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return newCarrierFakeRuntime(), nil }
	plane.lifecycleMu.Unlock()
	return plane, runtime, cfg
}

func newCarrierFakeRuntime() *fakeRendrRuntime {
	runtime := newFakeRendrRuntime("running")
	runtime.acceptCarrier = true
	runtime.injected = make(chan net.Conn, 64)
	runtime.claims = make(chan rendradapter.OriginClaim, 64)
	return runtime
}

func applyRevision(plane *Plane, cfg configstore.Config, revision int64) error {
	cfg.Revision = revision
	return plane.Apply(context.Background(), cfg)
}

type heldCarrier struct {
	peer  net.Conn
	owned net.Conn
	claim rendradapter.OriginClaim
	done  <-chan error
}

func (c heldCarrier) closed(within time.Duration) bool {
	select {
	case <-c.done:
		return true
	case <-time.After(within):
		return false
	}
}

// holdCarrier hands one carrier for handle to the plane and waits until the
// runtime owns it.
func holdCarrier(t *testing.T, plane *Plane, runtime *fakeRendrRuntime, handle string, source netip.Addr) heldCarrier {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	done := make(chan error, 1)
	go func() {
		done <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: handle, Source: source,
		}, left)
	}()
	select {
	case owned := <-runtime.injected:
		return heldCarrier{peer: right, owned: owned, claim: <-runtime.claims, done: done}
	case err := <-done:
		t.Fatalf("carrier %s refused: %v", handle, err)
	case <-time.After(5 * time.Second):
		t.Fatalf("carrier %s admission timed out", handle)
	}
	return heldCarrier{}
}

func refusedCarrier(plane *Plane, handle string, source netip.Addr) error {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return plane.Handoff(ctx, xraybridge.CarrierRequest{
		InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: handle, Source: source,
	}, left)
}

// Only realm and grant principals carry, and the claim names the principal,
// never a node (10 §4.5).
func TestHandoffAdmitsOnlyCarryingPrincipals(t *testing.T) {
	member, grant, stale := memberPrincipal(2), grantPrincipal(2, 1), staleOf(memberPrincipal(1))
	plane, runtime, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant, stale),
	})
	for _, principal := range []realm.Principal{member, grant} {
		carrier := holdCarrier(t, plane, runtime, mustHandle(t, principal), testSource)
		if carrier.claim != testClaim(xrayconfig.NodeVLESSTag, principal) {
			t.Fatalf("origin claim = %+v, want principal %+v", carrier.claim, principal)
		}
	}
	if err := refusedCarrier(plane, mustHandle(t, stale), testSource); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("stale carrier = %v, want service refused", err)
	}
	for _, handle := range []string{mustHandle(t, memberPrincipal(3)), "xu.someone", ""} {
		if err := refusedCarrier(plane, handle, testSource); !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
			t.Fatalf("carrier for %q = %v, want unknown principal", handle, err)
		}
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	err := plane.Handoff(context.Background(), xraybridge.CarrierRequest{
		InboundTag: xrayconfig.UserSOCKSTag, AuthenticatedUser: mustHandle(t, member),
	}, left)
	if !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
		t.Fatalf("carrier on a non-node inbound = %v", err)
	}
}

// 11 §10.7, 12 §12.2: when an epoch takes effect, everything admitted under
// an account whose class changed ends at once; other principals keep their
// carriers, and the rendr runtime is not rotated, so client sessions and
// unaffected sessions survive.
func TestEpochChangeRevokesChangedPrincipalsWithoutRotatingRendr(t *testing.T) {
	member1, member2, grant := memberPrincipal(1), memberPrincipal(2), grantPrincipal(1, 1)
	plane, runtime, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1, grant),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), member2, grant),
	})
	kicked := holdCarrier(t, plane, runtime, mustHandle(t, member1), testSource)
	kept := holdCarrier(t, plane, runtime, mustHandle(t, grant), netip.MustParseAddr("198.51.100.20"))

	started := time.Now()
	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > rendrRevocationTimeout {
		t.Fatalf("epoch change took %s", elapsed)
	}
	if !kicked.closed(2 * time.Second) {
		t.Fatal("the demoted account's carrier survived the epoch change")
	}
	if kept.closed(100 * time.Millisecond) {
		t.Fatal("an unchanged principal's carrier was revoked")
	}
	if plane.currentRendr() != runtime {
		t.Fatal("an epoch change rotated the rendr runtime")
	}
	calls, match := runtime.revocations()
	if calls != 1 || match == nil {
		t.Fatalf("session revocation calls = %d", calls)
	}
	if !match(kicked.claim) || match(kept.claim) || match(testClaim(xrayconfig.NodeVLESSTag, member2)) {
		t.Fatal("session revocation does not select exactly the changed principal")
	}
	if _, ok := plane.forwardPolicy(kicked.claim); ok {
		t.Fatal("the demoted account's flows may still egress")
	}
	if _, ok := plane.forwardPolicy(kept.claim); !ok {
		t.Fatal("an unchanged principal lost its egress")
	}
	if err := refusedCarrier(plane, mustHandle(t, member1), testSource); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("stale account carrier after the epoch change = %v", err)
	}
	holdCarrier(t, plane, runtime, mustHandle(t, member2), testSource)
	if status := plane.Status(); status.EgressAuthorizationRevision != 2 || status.EgressAuthorizationSources != 2 {
		t.Fatalf("authorization summary = rev %d sources %d", status.EgressAuthorizationRevision, status.EgressAuthorizationSources)
	}
	plane.carrierMu.Lock()
	active := len(plane.carriers.active)
	plane.carrierMu.Unlock()
	if active != 2 {
		t.Fatalf("active carriers after revocation = %d, want 2", active)
	}
}

// useFingerprintTables stands in for the key fingerprints the inbound
// compiler publishes beside the principal table, per revision.
func useFingerprintTables(t *testing.T, tables map[int64]map[string]string) {
	t.Helper()
	previous := compiledNodeFingerprints
	compiledNodeFingerprints = func(compiled *xrayconfig.Compiled) map[string]string {
		if compiled == nil || compiled.VPNConfig == nil {
			return nil
		}
		return tables[compiled.VPNConfig.Revision]
	}
	t.Cleanup(func() { compiledNodeFingerprints = previous })
}

// 11 §10.5 rule 6: concurrent-rotation resolution replaces the key of the
// current epoch. The handle and principal stay the same; the key
// fingerprint changes, and everything admitted under the losing key ends:
// carriers, realm-channel connections, their per-request re-check and the
// carried flows. Accounts of other keys keep running.
func TestEpochKeyReplacementRevokesTheLosingKey(t *testing.T) {
	member, grant := memberPrincipal(2), grantPrincipal(2, 1)
	table := principalTable(t, xrayconfig.NodeVLESSTag, member, grant)
	memberKey := xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, mustHandle(t, member))
	grantKey := xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, mustHandle(t, grant))
	useFingerprintTables(t, map[int64]map[string]string{
		1: {memberKey: "losingkeyprintaa", grantKey: "grantkeyprintaaa"},
		2: {memberKey: "winningkeyprintb", grantKey: "grantkeyprintaaa"},
	})
	plane, runtime, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{1: table, 2: table})
	losing := holdCarrier(t, plane, runtime, mustHandle(t, member), testSource)
	kept := holdCarrier(t, plane, runtime, mustHandle(t, grant), netip.MustParseAddr("198.51.100.20"))
	if losing.claim.KeyFingerprint != "losingkeyprintaa" {
		t.Fatalf("claim fingerprint = %q", losing.claim.KeyFingerprint)
	}
	started := make(chan *RealmConn, 1)
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		started <- conn
		_, err := io.Copy(io.Discard, conn)
		return err
	})
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	channelDone := make(chan error, 1)
	go func() {
		channelDone <- plane.ServeRealm(context.Background(), xraybridge.RealmRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, member), Service: xraybridge.ServiceControl, Source: testSource,
		}, left)
	}()
	var channel *RealmConn
	select {
	case channel = <-started:
	case err := <-channelDone:
		t.Fatalf("realm channel refused: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("realm channel did not start")
	}

	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if !losing.closed(2 * time.Second) {
		t.Fatal("a carrier of the losing key survived the key replacement")
	}
	select {
	case <-channelDone:
	case <-time.After(2 * time.Second):
		t.Fatal("a realm channel of the losing key survived the key replacement")
	}
	if _, ok := channel.Principal(); ok {
		t.Fatal("the losing key's realm channel passes its per-request re-check")
	}
	if kept.closed(100 * time.Millisecond) {
		t.Fatal("an account of an unchanged key was revoked")
	}
	calls, match := runtime.revocations()
	if calls != 1 || match == nil || !match(losing.claim) || match(kept.claim) {
		t.Fatalf("session revocation calls = %d; must select exactly the losing key", calls)
	}
	if _, ok := plane.forwardPolicy(losing.claim); ok {
		t.Fatal("flows of the losing key may still egress")
	}
	winning := holdCarrier(t, plane, runtime, mustHandle(t, member), testSource)
	if winning.claim.KeyFingerprint != "winningkeyprintb" {
		t.Fatalf("claim fingerprint after replacement = %q", winning.claim.KeyFingerprint)
	}
	if _, ok := plane.forwardPolicy(winning.claim); !ok {
		t.Fatal("the winning key's carrier may not egress")
	}
}

func TestAddingPrincipalNeitherRevokesNorRotates(t *testing.T) {
	member1 := memberPrincipal(1)
	plane, runtime, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1),
		2: principalTable(t, xrayconfig.NodeVLESSTag, member1, grantPrincipal(1, 1)),
	})
	carrier := holdCarrier(t, plane, runtime, mustHandle(t, member1), testSource)
	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if calls, _ := runtime.revocations(); calls != 0 || plane.currentRendr() != runtime {
		t.Fatalf("adding a principal revoked (%d) or rotated", calls)
	}
	if carrier.closed(100 * time.Millisecond) {
		t.Fatal("adding a principal closed an existing carrier")
	}
}

// If the revoked sessions do not end within the budget the plane fail-stops,
// and the same revision recovers on a fresh runtime.
func TestPrincipalRevocationTimeoutFailStopsAndSameRevisionRecovers(t *testing.T) {
	member1, grant := memberPrincipal(1), grantPrincipal(1, 1)
	plane, runtime, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1, grant),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), grant),
	})
	runtime.mu.Lock()
	runtime.revokeRelease = make(chan struct{})
	runtime.mu.Unlock()
	kicked := holdCarrier(t, plane, runtime, mustHandle(t, member1), testSource)
	kept := holdCarrier(t, plane, runtime, mustHandle(t, grant), testSource)

	err := applyRevision(plane, cfg, 2)
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) {
		t.Fatalf("Apply = %v, want an authorization fail-stop", err)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != "runtime.authorization_update_fail_stopped" ||
		status.EgressAuthorizationRevision != -1 || status.EgressAuthorizationSources != 0 {
		t.Fatalf("fail-stopped status = %+v", status)
	}
	if !kicked.closed(time.Second) || !kept.closed(time.Second) {
		t.Fatal("fail-stop left a carrier admitted")
	}
	if _, ok := plane.forwardPolicy(kept.claim); ok {
		t.Fatal("a fail-stopped plane still allows egress")
	}

	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	status = plane.Status()
	if status.State != "running" || status.FailStopped || status.EgressAuthorizationRevision != 2 {
		t.Fatalf("recovered status = %+v", status)
	}
	recovered, ok := plane.currentRendr().(*fakeRendrRuntime)
	if !ok || recovered == runtime {
		t.Fatal("recovery reused the revoked runtime")
	}
	holdCarrier(t, plane, recovered, mustHandle(t, grant), testSource)
}

func TestCarrierAdmissionLimitsAreFailClosed(t *testing.T) {
	if maxActiveCarriersPerPrincipal < rendradapter.CertifiedConcurrentStreams ||
		maxActiveCarriersPerPrincipal*2 > rendradapter.MaxAcceptedSessions ||
		maxActiveCarriersPerSource*2 > rendradapter.MaxAcceptedSessions ||
		rendradapter.MaxAcceptedSessions > rendradapter.MaxActiveSessions-rendradapter.MaxClientSessions {
		t.Fatalf("carrier limits principal=%d source=%d do not fit the global limit %d",
			maxActiveCarriersPerPrincipal, maxActiveCarriersPerSource, rendradapter.MaxAcceptedSessions)
	}
	member := memberPrincipal(1)
	source := sourcePrefix(testSource)
	for _, test := range []struct {
		name      string
		active    int
		principal int
		sourceUse int
	}{
		{name: "global", active: rendradapter.MaxAcceptedSessions},
		{name: "per principal", active: maxActiveCarriersPerPrincipal, principal: maxActiveCarriersPerPrincipal},
		{name: "per source", active: maxActiveCarriersPerSource, sourceUse: maxActiveCarriersPerSource},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := newCarrierFakeRuntime()
			p := &Plane{rendr: runtime}
			p.routes.Store(nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member)))
			for index := 0; index < test.active; index++ {
				admission := principalAdmission{handle: fmt.Sprintf("other-%d", index), source: netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", index%250))}
				if index < test.principal {
					admission.handle = mustHandle(t, member)
				}
				if index < test.sourceUse {
					admission.source = source
				}
				if !p.carriers.admit(&closeObservedConn{}, admission, 1<<20, 1<<20, 1<<20) {
					t.Fatal("prefill refused")
				}
			}
			err := refusedCarrier(p, mustHandle(t, member), testSource)
			if !errors.Is(err, ErrCarrierAdmissionLimit) || !errors.Is(err, xraybridge.ErrAdmissionLimit) {
				t.Fatalf("Handoff error = %v, want admission limit", err)
			}
			select {
			case <-runtime.injected:
				t.Fatal("a carrier over the limit reached the rendr runtime")
			default:
			}
		})
	}
}

func TestCarrierAdmissionEnforcesPerPrincipalPerSourceAndGlobalCaps(t *testing.T) {
	runtime := newCarrierFakeRuntime()
	runtime.injected = make(chan net.Conn, rendradapter.MaxAcceptedSessions)
	runtime.claims = nil
	a, b, c := memberPrincipal(1), grantPrincipal(1, 1), grantPrincipal(1, 2)
	plane := &Plane{rendr: runtime}
	plane.routes.Store(nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, a, b, c)))
	sourceA, sourceB, sourceC := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")

	var admitted []heldCarrier
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			plane.revokeAllCarriers()
			for _, carrier := range admitted {
				if carrier.peer != nil {
					_ = carrier.peer.Close()
				}
			}
			for _, carrier := range admitted {
				if carrier.done != nil && !carrier.closed(5*time.Second) {
					t.Errorf("admitted carrier did not release")
				}
			}
		})
	}
	defer cleanup()
	admit := func(principal realm.Principal, source netip.Addr) {
		t.Helper()
		left, right := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, principal), Source: source,
			}, left)
		}()
		select {
		case owned := <-runtime.injected:
			admitted = append(admitted, heldCarrier{peer: right, owned: owned, done: done})
		case err := <-done:
			_ = right.Close()
			t.Fatalf("carrier was refused before admission: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("carrier admission timed out")
		}
	}
	reject := func(principal realm.Principal, source netip.Addr) {
		t.Helper()
		if err := refusedCarrier(plane, mustHandle(t, principal), source); !errors.Is(err, ErrCarrierAdmissionLimit) {
			t.Fatalf("rejection error=%v want=%v", err, ErrCarrierAdmissionLimit)
		}
	}

	for range maxActiveCarriersPerPrincipal {
		admit(b, sourceB)
	}
	reject(b, sourceC)
	// The source of a full principal is full too: another principal from
	// the same address is refused.
	reject(c, sourceB)
	for range maxActiveCarriersPerPrincipal {
		admit(a, sourceA)
	}
	reject(c, sourceC)

	plane.carrierMu.Lock()
	active := len(plane.carriers.active)
	aCount, bCount := plane.carriers.principals[mustHandle(t, a)], plane.carriers.principals[mustHandle(t, b)]
	plane.carrierMu.Unlock()
	if active != rendradapter.MaxAcceptedSessions || aCount != maxActiveCarriersPerPrincipal || bCount != maxActiveCarriersPerPrincipal {
		t.Fatalf("carrier accounting active=%d A=%d B=%d", active, aCount, bCount)
	}

	released := admitted[maxActiveCarriersPerPrincipal]
	if err := released.owned.Close(); err != nil {
		t.Fatalf("release carrier: %v", err)
	}
	_ = released.peer.Close()
	if !released.closed(5 * time.Second) {
		t.Fatal("released carrier did not return from Handoff")
	}
	admitted[maxActiveCarriersPerPrincipal] = heldCarrier{}
	deadline := time.Now().Add(5 * time.Second)
	for {
		plane.carrierMu.Lock()
		active, aCount = len(plane.carriers.active), plane.carriers.principals[mustHandle(t, a)]
		plane.carrierMu.Unlock()
		if active == rendradapter.MaxAcceptedSessions-1 && aCount == maxActiveCarriersPerPrincipal-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("released carrier accounting active=%d A=%d", active, aCount)
		}
		time.Sleep(time.Millisecond)
	}
	admit(a, sourceA)
	reject(c, sourceC)

	cleanup()
	plane.carrierMu.Lock()
	active, principals, sources := len(plane.carriers.active), len(plane.carriers.principals), len(plane.carriers.sources)
	plane.carrierMu.Unlock()
	if active != 0 || principals != 0 || sources != 0 {
		t.Fatalf("carrier accounting after revocation active=%d principals=%d sources=%d", active, principals, sources)
	}
}

func TestFailStopDoesNotWaitForBlockedCarrierClose(t *testing.T) {
	member := memberPrincipal(1)
	plane, runtime, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member),
	})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	left, right := net.Pipe()
	t.Cleanup(func() { _ = right.Close() })
	entered := make(chan struct{})
	blocking := &blockingTestCloseConn{Conn: left, release: release, entered: entered}
	handoffDone := make(chan error, 1)
	go func() {
		handoffDone <- plane.Handoff(context.Background(), xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, member),
		}, blocking)
	}()
	select {
	case <-runtime.injected:
	case <-time.After(time.Second):
		t.Fatal("carrier was not injected into the active rendr runtime")
	}

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 500*time.Millisecond)
	started := time.Now()
	err := plane.FailStop(stopCtx, "config.read_failed_fail_closed")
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

func TestHandoffCancellationClosesTransferredCarrier(t *testing.T) {
	member := memberPrincipal(1)
	plane, runtime, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member),
	})
	left, right := net.Pipe()
	defer right.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- plane.Handoff(ctx, xraybridge.CarrierRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, member),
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
	active, principals := len(plane.carriers.active), len(plane.carriers.principals)
	plane.carrierMu.Unlock()
	if active != 0 || principals != 0 {
		t.Fatalf("carrier accounting after cancellation: active=%d principals=%d", active, principals)
	}
}

func TestRendrSelfHealRevokesOldRuntimeCarriersAndReleasesAccounting(t *testing.T) {
	member := memberPrincipal(1)
	plane, failed, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member),
	})
	carrier := holdCarrier(t, plane, failed, mustHandle(t, member), testSource)
	failed.mu.Lock()
	failed.state = "failed"
	failed.mu.Unlock()
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("self-heal: %v", err)
	}
	if !carrier.closed(time.Second) {
		t.Fatal("self-heal left the old runtime carrier active")
	}
	plane.carrierMu.Lock()
	active, principals := len(plane.carriers.active), len(plane.carriers.principals)
	plane.carrierMu.Unlock()
	if active != 0 || principals != 0 {
		t.Fatalf("carrier accounting after self-heal: active=%d principals=%d", active, principals)
	}
	select {
	case <-failed.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("old rendr runtime retirement did not start")
	}
}

// demotingTables is one member account at revision 1, demoted to stale at
// revision 2: applying revision 2 takes authority from it.
func demotingTables(t *testing.T) map[int64]map[string]realm.Principal {
	member := memberPrincipal(1)
	return map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member)),
	}
}

func assertFailStoppedRoutes(t *testing.T, plane *Plane, code string) {
	t.Helper()
	routes := plane.routes.Load()
	if routes == nil || len(routes.users) != 0 || len(routes.nodePrincipals) != 0 {
		t.Fatalf("routes after fail-stop = %+v, want empty", routes)
	}
	status := plane.Status()
	if !status.FailStopped || status.LastErrorCode != code {
		t.Fatalf("status after fail-stop = %+v, want %s", status, code)
	}
	if tags := plane.xray.ManagedInboundTags(); len(tags) != 0 {
		t.Fatalf("managed inbounds after fail-stop = %v, want none", tags)
	}
}

func TestRendrRecoveryRevocationTimeoutFailStopsAuthorizationUpdate(t *testing.T) {
	plane, _, cfg := startPrincipalPlane(t, demotingTables(t))
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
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

	applyCtx, cancelApply := context.WithTimeout(context.Background(), 100*time.Millisecond)
	cfg.Revision = 2
	err := plane.Apply(applyCtx, cfg)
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
	assertFailStoppedRoutes(t, plane, "runtime.fail_stop_incomplete")
}

func TestRendrRecoveryFactoryFailureFailStopsAuthorizationUpdate(t *testing.T) {
	plane, _, cfg := startPrincipalPlane(t, demotingTables(t))
	failed := newFakeRendrRuntime("failed")
	plane.lifecycleMu.Lock()
	plane.rendr = failed
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		return nil, errors.New("injected recovery factory failure")
	}
	plane.lifecycleMu.Unlock()

	err := applyRevision(plane, cfg, 2)
	if !errors.Is(err, ErrRendrAuthorizationUpdateFailStopped) || !strings.Contains(err.Error(), "recovery factory failure") {
		t.Fatalf("Apply error=%v, want fail-stopped recovery factory failure", err)
	}
	select {
	case <-failed.closeStarted:
	default:
		t.Fatal("failed runtime was not revoked after recovery factory failure")
	}
	assertFailStoppedRoutes(t, plane, "runtime.authorization_update_fail_stopped")
}

func TestFailStopRevokesCarriersAndSameRevisionRecovers(t *testing.T) {
	member := memberPrincipal(1)
	plane, runtime, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member),
	})
	carrier := holdCarrier(t, plane, runtime, mustHandle(t, member), testSource)
	if err := plane.FailStop(context.Background(), "config.read_failed_fail_closed"); err != nil {
		t.Fatal(err)
	}
	if code := plane.Status().LastErrorCode; code != "config.read_failed_fail_closed" {
		t.Fatalf("fail-stop error code=%q", code)
	}
	if !carrier.closed(time.Second) {
		t.Fatal("fail-stop did not revoke the active carrier")
	}
	plane.carrierMu.Lock()
	active, principals := len(plane.carriers.active), len(plane.carriers.principals)
	plane.carrierMu.Unlock()
	if active != 0 || principals != 0 {
		t.Fatalf("carrier accounting after fail-stop: active=%d principals=%d", active, principals)
	}
	if err := refusedCarrier(plane, mustHandle(t, member), testSource); !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
		t.Fatalf("new carrier after fail-stop error=%v", err)
	}
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("same-revision recovery: %v", err)
	}
	status := plane.Status()
	if status.State != "running" || status.LastError != "" || status.FailStopped {
		t.Fatalf("recovered status=%+v", status)
	}
	recovered, ok := plane.currentRendr().(*fakeRendrRuntime)
	if !ok || recovered == runtime {
		t.Fatal("same-revision recovery reused the revoked runtime")
	}
	holdCarrier(t, plane, recovered, mustHandle(t, member), testSource)
}

// The recovery factory is the only remaining source of new runtimes; a
// factory that ignores cancellation is still tracked by Close, and its late
// runtime is retired.
func TestPlaneCloseTracksRecoveryFactoryThatIgnoresCancellation(t *testing.T) {
	plane, current, cfg := startPrincipalPlane(t, demotingTables(t))
	factoryRelease := make(chan struct{})
	var releaseOnce sync.Once
	unblockFactory := func() { releaseOnce.Do(func() { close(factoryRelease) }) }
	t.Cleanup(unblockFactory)
	late := newFakeRendrRuntime("running")
	factoryEntered := make(chan struct{})
	var enterOnce sync.Once
	current.mu.Lock()
	current.state = "failed"
	current.mu.Unlock()
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		enterOnce.Do(func() { close(factoryEntered) })
		<-factoryRelease
		return late, nil
	}
	plane.lifecycleMu.Unlock()
	applyDone := make(chan error, 1)
	go func() { applyDone <- applyRevision(plane, cfg, 2) }()
	select {
	case <-factoryEntered:
	case <-time.After(time.Second):
		t.Fatal("recovery did not enter the blocked factory")
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := plane.CloseContext(closeCtx)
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
	case <-time.After(3 * time.Second):
		t.Fatal("Apply did not return after plane cancellation")
	}
	finalCtx, cancelFinal := context.WithTimeout(context.Background(), 5*time.Second)
	err = plane.CloseContext(finalCtx)
	cancelFinal()
	if err != nil {
		t.Fatalf("CloseContext after factory release: %v", err)
	}
}

func TestPlaneForceCloseCanRetryLateRecoveryFactoryRetirement(t *testing.T) {
	plane, current, cfg := startUnclosedPrincipalPlane(t, demotingTables(t))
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
	current.mu.Lock()
	current.state = "failed"
	current.mu.Unlock()
	plane.lifecycleMu.Lock()
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) {
		enterOnce.Do(func() { close(factoryEntered) })
		<-factoryRelease
		return late, nil
	}
	plane.lifecycleMu.Unlock()
	applyDone := make(chan error, 1)
	go func() { applyDone <- applyRevision(plane, cfg, 2) }()
	select {
	case <-factoryEntered:
	case <-time.After(time.Second):
		t.Fatal("recovery did not enter the blocked factory")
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
	case <-time.After(3 * time.Second):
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
	err := plane.CloseContext(finalCtx)
	cancelFinal()
	if errors.Is(err, xrayrt.ErrShutdownIncomplete) {
		t.Fatalf("final CloseContext remained incomplete after release: %v", err)
	}
}

// Usage is reported per principal: realm, class and tier with the handle,
// never a node or a credential.
func TestNodePrincipalsReportUsageByPrincipal(t *testing.T) {
	member, grant := memberPrincipal(1), grantPrincipal(1, 1)
	plane, runtime, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant),
	})
	holdCarrier(t, plane, runtime, mustHandle(t, member), testSource)
	holdCarrier(t, plane, runtime, mustHandle(t, member), netip.MustParseAddr("198.51.100.7"))
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	plane.SetRealmHandler(func(context.Context, *RealmConn) error {
		started <- struct{}{}
		<-release
		return nil
	})
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	go func() {
		_ = plane.ServeRealm(context.Background(), xraybridge.RealmRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, grant), Service: xraybridge.ServiceSync,
		}, left)
	}()
	<-started
	got := plane.NodePrincipals()
	want := []PrincipalStatus{
		{InboundTag: xrayconfig.NodeVLESSTag, Handle: mustHandle(t, grant), Principal: grant, RealmConns: 1},
		{InboundTag: xrayconfig.NodeVLESSTag, Handle: mustHandle(t, member), Principal: member, Carriers: 2},
	}
	if len(got) != len(want) {
		t.Fatalf("NodePrincipals = %+v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("NodePrincipals[%d] = %+v, want %+v", index, got[index], want[index])
		}
	}
}
