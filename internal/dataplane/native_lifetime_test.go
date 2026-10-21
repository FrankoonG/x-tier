package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

func nativeLifetimePlane(t *testing.T) (*Plane, configstore.Config, string) {
	t.Helper()
	address := reserveAddress(t)
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("native-lifetime", "socks", address, map[string]any{"auth": "noauth"})}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	return plane, cfg, address
}

func assertNativeConnectionRevoked(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b [1]byte
	n, err := conn.Read(b[:])
	if n != 0 || err == nil {
		t.Fatal("revoked native request still exposes an open response direction", n, err)
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("Apply returned without closing the revoked native request")
	}
}

func TestNativeDirectApplyRevokesChangedInboundAndJoinsRequest(t *testing.T) {
	for _, change := range []string{"disable", "remove", "auth", "listen"} {
		t.Run(change, func(t *testing.T) {
			plane, cfg, address := nativeLifetimePlane(t)
			conn := dialNativeSOCKSTCP(t, address, startEchoOrigin(t))
			defer conn.Close()
			assertConnEcho(t, conn, []byte("before-native-change"))
			cfg.Revision++
			switch change {
			case "disable":
				cfg.NodeInbound[0].Enabled = false
			case "remove":
				cfg.NodeInbound = nil
			case "auth":
				cfg.NodeInbound[0].Native.Settings, _ = json.Marshal(map[string]any{"auth": "password", "accounts": []map[string]string{{"user": "new-user", "pass": "synthetic-test-password"}}})
			case "listen":
				cfg.NodeInbound[0].Listen = reserveAddress(t)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := plane.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			assertNativeConnectionRevoked(t, conn)
			plane.applyMu.RLock()
			retired := len(plane.nativeRetirements)
			plane.applyMu.RUnlock()
			if retired != 0 {
				t.Fatal("successful Apply left native request cleanup unjoined")
			}
		})
	}
}

func TestNativeDirectRouteModeChangeRevokesExistingRequest(t *testing.T) {
	plane, cfg, address := nativeLifetimePlane(t)
	conn := dialNativeSOCKSTCP(t, address, startEchoOrigin(t))
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before-route-mode"))
	tag := configstore.InboundRuntimeTag(cfg.NodeInbound[0])
	previous := plane.routes.Load()
	next := &routeTable{kinds: map[string]xrayconfig.RouteKind{tag: xrayconfig.RouteNativePeer}, nativeInbounds: previous.nativeInbounds}
	plane.applyMu.Lock()
	plane.storeRoutesLocked(next)
	plane.applyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := plane.waitNativeRetirements(ctx); err != nil {
		t.Fatal(err)
	}
	assertNativeConnectionRevoked(t, conn)
}

func nativeTestRouteTable(tag string, kind xrayconfig.RouteKind) *routeTable {
	return &routeTable{kinds: map[string]xrayconfig.RouteKind{tag: kind}, nativeInbounds: map[string]*core.InboundHandlerConfig{tag: {Tag: tag}}}
}

func TestNativeAdmittedReceiptCannotReviveAcrossRouteABA(t *testing.T) {
	plane := new(Plane)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "native"})
	plane.storeRoutesLocked(nativeTestRouteTable("native", xrayconfig.RouteNativeDirect))
	old, finish, err := plane.admitNativeDirect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if err := plane.authorizeNativeDirect(old); err != nil {
		t.Fatal(err)
	}
	plane.applyMu.Lock()
	plane.storeRoutesLocked(nativeTestRouteTable("native", xrayconfig.RouteCarrier))
	plane.storeRoutesLocked(nativeTestRouteTable("native", xrayconfig.RouteNativeDirect))
	plane.applyMu.Unlock()
	if err := plane.authorizeNativeDirect(old); err == nil {
		t.Fatal("same tag and same configuration revived a revoked in-flight receipt")
	}
	fresh, finishFresh, err := plane.admitNativeDirect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finishFresh()
	if err := plane.authorizeNativeDirect(fresh); err != nil {
		t.Fatal("new route could not admit a fresh request", err)
	}
	finish()
	if err := plane.waitNativeRetirements(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNativeApplyWaitsForRequestCleanupOutsideApplyLock(t *testing.T) {
	plane, cfg, _ := nativeLifetimePlane(t)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: configstore.InboundRuntimeTag(cfg.NodeInbound[0])})
	admitted, finish, err := plane.admitNativeDirect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	cfg.Revision++
	cfg.NodeInbound[0].Enabled = false
	applied := make(chan error, 1)
	go func() { applied <- plane.Apply(context.Background(), cfg) }()
	select {
	case <-admitted.Done():
	case <-time.After(time.Second):
		t.Fatal("Apply did not revoke the previous native lifetime")
	}
	select {
	case err := <-applied:
		t.Fatal("Apply returned before the admitted request finished", err)
	default:
	}
	readLock := make(chan struct{})
	go func() { plane.applyMu.RLock(); plane.applyMu.RUnlock(); close(readLock) }()
	select {
	case <-readLock:
	case <-time.After(time.Second):
		t.Fatal("Apply joined native cleanup while holding applyMu")
	}
	finish()
	select {
	case err := <-applied:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Apply did not complete after native cleanup joined")
	}
}

func TestNativeIncompleteApplyFailsClosedAndRetainsJoin(t *testing.T) {
	plane, cfg, _ := nativeLifetimePlane(t)
	tag := configstore.InboundRuntimeTag(cfg.NodeInbound[0])
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
	admitted, finish, err := plane.admitNativeDirect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	cfg.Revision++
	cfg.NodeInbound[0].Enabled = false
	wait, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err = plane.Apply(wait, cfg)
	if !errors.Is(err, ErrNativeRevocationIncomplete) {
		t.Fatal("incomplete native cleanup was reported as an applied configuration", err)
	}
	if admitted.Err() == nil {
		t.Fatal("old lifetime was not canceled")
	}
	if _, done, err := plane.admitNativeDirect(ctx); err == nil {
		done()
		t.Fatal("failed join restored Direct authority")
	}
	if !plane.Status().FailStopped {
		t.Fatal("failed native revocation did not fail-stop admission")
	}
	finish()
	if err := plane.waitNativeRetirements(context.Background()); err != nil {
		t.Fatal("retired native join could not be retried", err)
	}
}

func TestNativeIncompleteJoinStillPrunesCompletedRetirements(t *testing.T) {
	plane := new(Plane)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "native"})
	plane.storeRoutesLocked(nativeTestRouteTable("native", xrayconfig.RouteNativeDirect))
	_, finish, err := plane.admitNativeDirect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	plane.applyMu.Lock()
	plane.storeRoutesLocked(newEmptyRouteTable())
	plane.storeRoutesLocked(nativeTestRouteTable("native", xrayconfig.RouteNativeDirect))
	plane.storeRoutesLocked(newEmptyRouteTable())
	completed := plane.nativeRetirements[1].done
	plane.applyMu.Unlock()
	select {
	case <-completed:
	case <-time.After(time.Second):
		t.Fatal("unused route retirement did not finish")
	}
	wait, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := plane.waitNativeRetirements(wait); !errors.Is(err, ErrNativeRevocationIncomplete) {
		t.Fatal("stalled lifetime did not retain incomplete status", err)
	}
	plane.applyMu.RLock()
	retained := len(plane.nativeRetirements)
	plane.applyMu.RUnlock()
	if retained != 1 {
		t.Fatal("completed lifetimes accumulated behind a stalled retirement", retained)
	}
	finish()
	if err := plane.waitNativeRetirements(context.Background()); err != nil {
		t.Fatal(err)
	}
}
