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
	old, err := net.DialTimeout("tcp", cfg.Inbounds[0].Listen, time.Second)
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
	cfg.Inbounds[0].Enabled = true
	cfg.Inbounds[0].DisabledCause = ""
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

// WireGuard/TUN detach their handler's cancellation and reconstruct inbound
// metadata using the remembered tag. This models that dispatch boundary; the
// remainder is the real production Xray/Rendr route and a real TCP origin.
func TestStoredRouteDetachedLogicalTagCannotAcquireNewLifetime(t *testing.T) {
	entry, _, cfg := storedRoutePlanes(t)
	cfg = bindTestIntent(t, cfg, []string{"tcp"})
	if err := entry.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	tag := configstore.InboundRuntimeTag(cfg.Inbounds[0])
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
	cfg.Inbounds[0].Enabled = true
	cfg.Inbounds[0].DisabledCause = ""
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
