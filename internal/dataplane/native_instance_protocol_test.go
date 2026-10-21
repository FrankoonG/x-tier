package dataplane

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestNativeDirectWireGuardRetainsListenerAuthority(t *testing.T) {
	origin := startEchoOrigin(t)
	fixture := meshProtocolConfig(t, "wireguard", "review-native-direct", reserveAddress(t), origin, nil)
	fixture.inbound.ExitPeer = ""
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{fixture.inbound}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	if err := meshProtocolExchange(t, fixture, "tcp", origin, false, 2*time.Second, []byte("real native Direct WireGuard")); err != nil {
		t.Fatal("valid native Direct WireGuard request lost its handler context", err)
	}
}

func TestNativePreDispatchCannotCrossRouteModeABA(t *testing.T) {
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	address := reserveAddress(t)
	cfg := entryConfig(address, reserveAddress(t))
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("mode-aba", "socks", address, map[string]any{"auth": "noauth"})}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	old, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_ = old.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := old.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(old, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal("old greeting failed", err)
	}
	cfg.Revision++
	cfg.NodeInbound[0].ExitPeer = "B"
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	cfg.NodeInbound[0].ExitPeer = ""
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	endpoint := origin.Addr().(*net.TCPAddr)
	wire := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(wire[8:], uint16(endpoint.Port))
	_, _ = old.Write(wire)
	_ = origin.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if unexpected, err := origin.AcceptTCP(); err == nil {
		unexpected.Close()
		t.Fatal("old pre-dispatch connection acquired new Direct authority after Direct/Peer/Direct route-mode ABA")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}
