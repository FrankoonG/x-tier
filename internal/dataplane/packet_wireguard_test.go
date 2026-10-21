package dataplane

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/xtls/xray-core/proxy/wireguard/gvisortun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

func TestStandardWireGuardLargeDatagramsThroughRendr(t *testing.T) {
	origin, packets := meshPacketOrigin(t)
	carrier := reserveAddress(t)
	terminalCfg := terminalConfig(carrier)
	addTestUDPGrant(t, &terminalCfg)
	terminal, err := Start(context.Background(), terminalCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, terminal) })
	fixture := meshProtocolConfig(t, "wireguard", "packet", reserveAddress(t), origin.LocalAddr().String(), nil)
	cfg := entryConfig(reserveAddress(t), carrier)
	cfg.NodeInbound = []configstore.InboundConfig{fixture.inbound}
	entry, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, entry) })
	tun, network, _, err := gvisortun.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.99.0.2")}, 1420, false)
	if err != nil {
		t.Fatal("standard WireGuard userspace TUN failed")
	}
	wg := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}})
	defer wg.Close()
	private, err := base64.StdEncoding.DecodeString(fixture.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(fixture.serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	ipc := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\n", private, public, fixture.inbound.Listen)
	if err := wg.IpcSet(ipc); err != nil {
		t.Fatal("standard WireGuard configuration failed")
	}
	if err := wg.Up(); err != nil {
		t.Fatal("standard WireGuard start failed")
	}
	remote := origin.LocalAddr().(*net.UDPAddr)
	ip, ok := netip.AddrFromSlice(remote.IP)
	if !ok {
		t.Fatal("invalid origin address")
	}
	packet, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(ip.Unmap(), uint16(remote.Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if err := packet.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 8192, 12000, rendradapter.MaxPacketPayload} {
		payload := bytes.Repeat([]byte{byte(size + 17)}, size)
		if n, err := packet.WriteTo(payload, remote); err != nil || n != size {
			t.Fatalf("size=%d write n=%d err=%v", size, n, err)
		}
		buffer := make([]byte, 65535)
		n, source, err := packet.ReadFrom(buffer)
		if err != nil || n != size || source.String() != remote.String() || !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("size=%d reply n=%d source=%v err=%v", size, n, source, err)
		}
	}
	if entry.Status().Rendr.TotalClient != 1 || terminal.Status().Rendr.TotalAccepted != 1 || packets.Load() != 5 {
		t.Fatal("large datagrams lost packet/session accounting")
	}
}
