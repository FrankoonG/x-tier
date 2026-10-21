package dataplane

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

func TestStoredRoutePreDispatchListenerABA(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	old, err := net.DialTimeout("tcp", cfg.NodeInbound[0].Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_ = old.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := old.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(old, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal("greeting failed", err)
	}
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound[0].Enabled = true
	cfg.NodeInbound[0].DisabledCause = ""
	cfg.Revision++
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(origin.Addr().String())
	number, _ := strconv.Atoi(port)
	wire := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	wire = binary.BigEndian.AppendUint16(wire, uint16(number))
	_, _ = old.Write(append(wire, []byte("old-authority")...))
	_ = origin.SetDeadline(time.Now().Add(time.Second))
	if actual, err := origin.AcceptTCP(); err == nil {
		actual.Close()
		t.Fatal("old pre-dispatch SOCKS connection reached origin through the new route lifetime after disable/re-enable")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}

type captureIntentRuntime struct {
	rendrRuntime
	pinned   pinnedStreamRuntime
	contexts chan context.Context
}

func (r *captureIntentRuntime) DialWithCarrier(ctx context.Context, tag string, target rendradapter.Destination, binding *rendradapter.CarrierBinding) (net.Conn, error) {
	r.contexts <- ctx
	return r.pinned.DialWithCarrier(ctx, tag, target, binding)
}

func TestStoredRouteActualDetachedInstanceAndRelease(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	entry.lifecycleMu.Lock()
	capture := &captureIntentRuntime{rendrRuntime: entry.rendr, pinned: entry.rendr.(pinnedStreamRuntime), contexts: make(chan context.Context, 4)}
	entry.rendr = capture
	entry.lifecycleMu.Unlock()
	targetAddr := startEchoOrigin(t)
	original := dialNativeSOCKSTCP(t, cfg.NodeInbound[0].Listen, targetAddr)
	defer original.Close()
	assertConnEcho(t, original, []byte("capture actual managed handler"))
	var current context.Context
	select {
	case current = <-capture.contexts:
	case <-time.After(time.Second):
		t.Fatal("real managed context not captured")
	}
	actual, ok := entry.xray.InboundInstanceTag(current)
	if !ok || actual == configstore.InboundRuntimeTag(cfg.NodeInbound[0]) {
		t.Fatal("real instance identity missing")
	}
	detached := session.ContextWithInbound(core.ToBackgroundDetachedContext(current), &session.Inbound{Tag: actual, Name: "wireguard"})
	target, err := xnet.ParseDestination("tcp:" + targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(detached, 2*time.Second)
	defer cancel()
	conn, err := entry.Dial(ctx, xraybridge.UserRequest{InboundTag: actual, Target: target})
	if err != nil {
		t.Fatal("current real detached actual tag was rejected", err)
	}
	assertConnEcho(t, conn, []byte("valid detached actual tag"))
	if err := conn.Close(); err != nil {
		t.Fatal("release failed", err)
	}
	select {
	case <-capture.contexts:
	default:
	}
	deadline := time.Now().Add(time.Second)
	for entry.DirectRouteStatus("saved-route").ActiveSessions != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := entry.DirectRouteStatus("saved-route").ActiveSessions; got != 1 {
		t.Fatal("explicit Close did not release exactly one listener/session", got)
	}
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	stop, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopCancel()
	if err = entry.Apply(stop, cfg); err != nil {
		t.Fatal("disable did not join live managed session", err)
	}
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound[0].Enabled = true
	cfg.NodeInbound[0].DisabledCause = ""
	cfg.Revision++
	if err = entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if c, err := entry.Dial(ctx, xraybridge.UserRequest{InboundTag: actual, Target: target}); err == nil {
		c.Close()
		t.Fatal("retired detached actual tag acquired replacement route")
	}
	fresh := dialNativeSOCKSTCP(t, cfg.NodeInbound[0].Listen, targetAddr)
	defer fresh.Close()
	assertConnEcho(t, fresh, []byte("replacement handler remains usable"))
	select {
	case next := <-capture.contexts:
		nextActual, ok := entry.xray.InboundInstanceTag(next)
		if !ok || nextActual == actual {
			t.Fatal("replacement reused old actual identity")
		}
	case <-time.After(time.Second):
		t.Fatal("new listener did not reach runtime")
	}
}

// WireGuard/TUN detach their handler's cancellation and reconstruct inbound
// metadata using the remembered tag. This models that dispatch boundary; the
// remainder is the real production Xray/Rendr route and a real TCP origin.
func TestStoredRouteDetachedLogicalTagCannotAcquireNewLifetime(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	tag := configstore.InboundRuntimeTag(cfg.NodeInbound[0])
	oldDetached := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag, Name: "wireguard"})
	var err error
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	if err = entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg, err = configstore.SetRouteIntentEnabled(cfg, "saved-route", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeInbound[0].Enabled = true
	cfg.NodeInbound[0].DisabledCause = ""
	cfg.Revision++
	if err = entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	target, err := xnet.ParseDestination("tcp:" + startEchoOrigin(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(oldDetached, time.Second)
	defer cancel()
	conn, err := entry.Dial(ctx, xraybridge.UserRequest{InboundTag: tag, Target: target})
	if err == nil {
		defer conn.Close()
		assertConnEcho(t, conn, []byte("late detached dispatch"))
		t.Fatal("detached logical-tag dispatch acquired new route lifetime after disable/re-enable and reached real origin")
	}
}
