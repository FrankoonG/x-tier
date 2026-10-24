package xrayrt

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// nestedFreedom is a freedom outbound tag whose connections are dialled
// through the outbound outer (sockopt.dialerProxy, 13 §6.1).
func nestedFreedom(tag, outer string) *core.OutboundHandlerConfig {
	out := freedomOutbound(tag, "")
	out.SenderSettings = serial.ToTypedMessage(&proxyman.SenderConfig{
		StreamSettings: &internet.StreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: outer}},
	})
	return out
}

// A nested chain finds its outer outbound in its own runtime even after
// another runtime started in the process, whose core replaced Xray's
// process-wide dialer manager (the data plane's nested lanes and the transit
// planner's trial instance, 13 §6.1).
func TestNestedChainResolvesInItsOwnRuntimeAfterAnotherStarts(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		accepted <- struct{}{}
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, err := StartRuntime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	generation, err := NewGenerationConfig([]*core.OutboundHandlerConfig{freedomOutbound("outer", ""), nestedFreedom("inner", "outer")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Apply(ctx, generation); err != nil {
		t.Fatal(err)
	}
	second, err := StartRuntime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := first.PinStream("inner")
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	conn, err := pin.Dial(ctx, listener.Addr().String())
	if err != nil {
		t.Fatalf("nested dial after a second runtime started: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo %q %v", reply, err)
	}
	select {
	case <-accepted:
	case <-ctx.Done():
		t.Fatal("the listener saw no connection")
	}
	// A closed runtime leaves the shared manager.
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	dialerProxies.mu.Lock()
	defer dialerProxies.mu.Unlock()
	for _, manager := range dialerProxies.managers {
		if manager == second.instance.GetFeature(featureoutbound.ManagerType()) {
			t.Fatal("a closed runtime is still resolved")
		}
	}
}

// A tag two live instances both have resolves to neither.
func TestSharedDialerManagerRefusesAnAmbiguousTag(t *testing.T) {
	a, b := newRunningTestInstance(t), newRunningTestInstance(t)
	shared := &sharedOutboundManager{}
	defer shared.register(a)()
	defer shared.register(b)()
	if handler := shared.GetHandler("blocked-default"); handler != nil {
		t.Fatalf("an ambiguous tag resolved to %v", handler)
	}
	if err := outboundManager(a).RemoveHandler(context.Background(), "blocked-default"); err != nil {
		t.Fatal(err)
	}
	if handler := shared.GetHandler("blocked-default"); handler == nil || handler != outboundManager(b).GetHandler("blocked-default") {
		t.Fatalf("the one remaining handler did not resolve: %v", handler)
	}
}
