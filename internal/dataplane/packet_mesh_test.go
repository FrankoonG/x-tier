package dataplane

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	xnet "github.com/xtls/xray-core/common/net"
)

func meshPacketOrigin(t *testing.T) (net.PacketConn, *atomic.Int64) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", net.JoinHostPort(testOriginIPv4(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	count := new(atomic.Int64)
	go func() {
		packet := make([]byte, 65535)
		for {
			n, remote, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			count.Add(1)
			_, _ = socket.WriteTo(packet[:n], remote)
		}
	}()
	return socket, count
}
func addTestUDPGrant(t *testing.T, cfg *configstore.Config) {
	t.Helper()
	node := cfg.Peers[0].NodeID
	grant := cfg.NodeEgressGrants[node]
	grant.Network = "udp"
	if err := configstore.PutNodeEgressGrant(cfg.NodeEgressGrants, grant); err != nil {
		t.Fatal(err)
	}
}
func packetMeshPlanes(t *testing.T, allowUDP bool) (*Plane, *Plane, configstore.Config, configstore.Config) {
	t.Helper()
	carrier := reserveAddress(t)
	terminalCfg := terminalConfig(carrier)
	if allowUDP {
		addTestUDPGrant(t, &terminalCfg)
	}
	terminal, err := Start(context.Background(), terminalCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, terminal) })
	entryCfg := entryConfig(reserveAddress(t), carrier)
	inbound := nativeTestInbound("packet", "socks", entryCfg.NodeInbound[0].Listen, map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"})
	inbound.ExitPeer = "B"
	entryCfg.NodeInbound = []configstore.InboundConfig{inbound}
	entry, err := Start(context.Background(), entryCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, entry) })
	return entry, terminal, entryCfg, terminalCfg
}
func meshPacketRequest(cfg configstore.Config, host string, port int) xraybridge.UserRequest {
	return xraybridge.UserRequest{InboundTag: configstore.InboundRuntimeTag(cfg.NodeInbound[0]), Target: xnet.UDPDestination(xnet.ParseAddress(host), xnet.Port(port))}
}

func TestUDPMeshFixedTargetBoundariesAndTerminalDNS(t *testing.T) {
	origin, count := meshPacketOrigin(t)
	remote := origin.LocalAddr().(*net.UDPAddr)
	entry, terminal, cfg, _ := packetMeshPlanes(t, true)
	var lookups atomic.Int64
	terminal.egressLookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		if network != "ip" || host != "only-b.example.test" {
			return nil, errors.New("unexpected terminal lookup")
		}
		ip, _ := netip.AddrFromSlice(remote.IP)
		return []netip.Addr{ip.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	packet, err := entry.DialPacket(ctx, meshPacketRequest(cfg, "only-b.example.test", remote.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(5 * time.Second))
	for _, size := range []int{0, 1, 8192, 12000, rendradapter.MaxPacketPayload} {
		payload := bytes.Repeat([]byte{byte(size + 17)}, size)
		if n, err := packet.WriteTo(payload, nil); err != nil || n != size {
			t.Fatalf("size=%d write n=%d err=%v", size, n, err)
		}
		response := make([]byte, rendradapter.MaxPacketPayload)
		n, peer, err := packet.ReadFrom(response)
		if err != nil || n != size || peer.String() != remote.String() || !bytes.Equal(response[:n], payload) {
			t.Fatalf("size=%d read n=%d peer=%v err=%v", size, n, peer, err)
		}
	}
	if lookups.Load() != 1 || count.Load() != 5 || entry.Status().Rendr.TotalClient != 1 || terminal.Status().Rendr.TotalAccepted != 1 {
		t.Fatal("UDP did not remain one target-bound Rendr session with terminal-owned DNS")
	}
	if n, err := packet.WriteTo(make([]byte, rendradapter.MaxPacketPayload+1), nil); n != 0 || !errors.Is(err, rendradapter.ErrPacketTooLarge) {
		t.Fatal("oversize mesh payload was not rejected atomically")
	}
}

func TestUDPMeshRequiresItsOwnGrantAndRevokesActiveSession(t *testing.T) {
	origin, count := meshPacketOrigin(t)
	remote := origin.LocalAddr().(*net.UDPAddr)
	entry, terminal, entryCfg, terminalCfg := packetMeshPlanes(t, false)
	request := meshPacketRequest(entryCfg, remote.IP.String(), remote.Port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if packet, err := entry.DialPacket(ctx, request); err == nil {
		_ = packet.Close()
		t.Fatal("TCP grant silently authorized UDP")
	}
	if count.Load() != 0 {
		t.Fatal("unauthorized UDP reached origin")
	}
	terminalCfg.Revision++
	addTestUDPGrant(t, &terminalCfg)
	if err := terminal.Apply(ctx, terminalCfg); err != nil {
		t.Fatal(err)
	}
	packet, err := entry.DialPacket(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := packet.WriteTo([]byte("allowed"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	terminalCfg.Revision++
	if _, err := configstore.RevokeNodeEgressGrants(terminalCfg.NodeEgressGrants, terminalCfg.Peers[0].NodeID, "udp"); err != nil {
		t.Fatal(err)
	}
	if err := terminal.Apply(ctx, terminalCfg); err != nil {
		t.Fatal(err)
	}
	before := count.Load()
	_ = packet.SetDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = packet.WriteTo([]byte("revoked"), nil)
	if _, _, err := packet.ReadFrom(make([]byte, 64)); err == nil {
		t.Fatal("revoked UDP session returned application data")
	}
	if count.Load() != before {
		t.Fatal("UDP crossed the completed revocation barrier")
	}
}
