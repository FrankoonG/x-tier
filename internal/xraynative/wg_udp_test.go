package xraynative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/xrayudp"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/wireguard/gvisortun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

func startNativeUDPServer(t *testing.T, config *core.Config) *core.Instance {
	t.Helper()
	config.Outbound = nil
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := xrayudp.New("native-direct-udp")
	if err != nil {
		_ = instance.Close()
		t.Fatal(err)
	}
	manager := instance.GetFeature(featureoutbound.ManagerType()).(featureoutbound.Manager)
	if err := manager.AddHandler(context.Background(), handler); err != nil {
		_ = instance.Close()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	})
	return instance
}

func managedWGOriginIP(t *testing.T) net.IP {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var host net.IP
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				host = ip.To4()
				break
			}
		}
		if host != nil {
			break
		}
	}
	if host == nil {
		t.Fatal("local non-loopback IPv4 required for WireGuard UDP fixture")
	}
	return host
}

func TestManagedWireGuardDirectUDPDatagramsAndClose(t *testing.T) {
	// Bind only this machine's own non-loopback address; WireGuard's userspace
	// IP stack intentionally refuses martian loopback destinations.
	host := managedWGOriginIP(t)
	origin, err := net.ListenPacket("udp4", net.JoinHostPort(host.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	observed := make(chan []byte, 8)
	go func() {
		packet := make([]byte, 65535)
		for {
			count, peer, err := origin.ReadFrom(packet)
			if err != nil {
				return
			}
			payload := bytes.Clone(packet[:count])
			observed <- payload
			if count > 8192 {
				digest := sha256.Sum256(payload)
				_, _ = origin.WriteTo(digest[:], peer)
			} else {
				_, _ = origin.WriteTo(payload, peer)
			}
		}
	}()
	serverPrivate, serverPublic := wireguardKey(t)
	clientPrivate, clientPublic := wireguardKey(t)
	server := Config{Protocol: "wireguard", Listen: unusedAddress(t), Tag: "managed-wireguard-udp"}
	server.Settings, _ = json.Marshal(map[string]any{"secretKey": serverPrivate, "address": []string{"10.99.0.1/32"}, "mtu": 1420, "noKernelTun": true, "workers": 1, "peers": []map[string]any{{"publicKey": clientPublic, "allowedIPs": []string{"10.99.0.2/32"}}}})
	inbound, err := Build(server)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := nativeCoreConfig()
	serverConfig.Inbound = []*core.InboundHandlerConfig{inbound}
	serverCore := startNativeUDPServer(t, serverConfig)
	clientSettings, _ := json.Marshal(map[string]any{"secretKey": clientPrivate, "address": []string{"10.99.0.2/32"}, "mtu": 1420, "noKernelTun": true, "workers": 1, "peers": []map[string]any{{"publicKey": serverPublic, "allowedIPs": []string{"0.0.0.0/0"}, "endpoint": server.Listen}}})
	raw := json.RawMessage(clientSettings)
	outbound, err := (&conf.OutboundDetourConfig{Protocol: "wireguard", Tag: "wg-udp-client", Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	clientConfig := nativeCoreConfig()
	clientConfig.Outbound = []*core.OutboundHandlerConfig{outbound}
	client := startNativeCore(t, clientConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	destination, err := xnet.ParseDestination("udp:" + origin.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	connection, err := core.Dial(ctx, client, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	writer, ok := connection.(buf.Writer)
	if !ok {
		t.Fatal("client does not preserve UDP buffer framing")
	}
	for _, size := range []int{1, 127, 1800, 8500, 12000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i*37 + size)
		}
		expected := payload
		// Pinned upstream WireGuard *client* reads replies into 8192 bytes.
		// Large ingress packets receive a short checksum acknowledgement; the
		// origin copy proves the whole packet reached our server unchanged.
		if size > 8192 {
			digest := sha256.Sum256(payload)
			expected = digest[:]
		}
		completed := make(chan error, 1)
		go func() {
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(payload)}); err != nil {
				completed <- err
				return
			}
			response := make([]byte, len(expected))
			_, err := io.ReadFull(connection, response)
			if err == nil && !bytes.Equal(response, expected) {
				err = fmt.Errorf("UDP response mismatch")
			}
			completed <- err
		}()
		select {
		case err := <-completed:
			if err != nil {
				t.Fatalf("UDP size %d: %v", size, err)
			}
		case <-ctx.Done():
			t.Fatalf("UDP size %d timed out", size)
		}
		select {
		case received := <-observed:
			if !bytes.Equal(received, payload) {
				t.Fatalf("UDP size %d was fragmented or truncated at origin", size)
			}
		case <-ctx.Done():
			t.Fatal("origin did not observe UDP packet")
		}
	}
	// Keep the UDP flow active: server teardown must cancel it and drain its
	// stack/device without waiting for the protocol's idle timeout.
	closed := make(chan error, 1)
	go func() { closed <- serverCore.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("managed WireGuard did not close its active UDP flow")
	}
}

// This independent standard WireGuard client bypasses only the pinned Xray
// outbound client's 8-KiB receive-buffer limit, not the wire or our server.
// Both directions carry the complete large datagram; no checksum-only reply.
func TestManagedWireGuardStandardClientLargeUDPEcho(t *testing.T) {
	host := managedWGOriginIP(t)
	origin, err := net.ListenPacket("udp4", net.JoinHostPort(host.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		packet := make([]byte, 65535)
		for {
			n, peer, err := origin.ReadFrom(packet)
			if err != nil {
				return
			}
			_, _ = origin.WriteTo(packet[:n], peer)
		}
	}()
	serverPrivate, serverPublic := wireguardKey(t)
	clientPrivate, clientPublic := wireguardKey(t)
	server := Config{Protocol: "wireguard", Listen: unusedAddress(t), Tag: "managed-wireguard-standard"}
	server.Settings, _ = json.Marshal(map[string]any{"secretKey": serverPrivate, "address": []string{"10.99.0.1/32"}, "mtu": 1420, "workers": 1, "noKernelTun": true, "peers": []map[string]any{{"publicKey": clientPublic, "allowedIPs": []string{"10.99.0.2/32"}}}})
	inbound, err := Build(server)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := nativeCoreConfig()
	serverConfig.Inbound = []*core.InboundHandlerConfig{inbound}
	serverCore := startNativeUDPServer(t, serverConfig)
	tun, network, _, err := gvisortun.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.99.0.2")}, 1420, false)
	if err != nil {
		t.Fatal("standard WireGuard client TUN initialization failed")
	}
	wg := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}})
	defer wg.Close()
	privateBytes, err := base64.StdEncoding.DecodeString(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	publicBytes, err := base64.StdEncoding.DecodeString(serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	ipc := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\n", privateBytes, publicBytes, server.Listen)
	if wg.IpcSet(ipc) != nil {
		t.Fatal("standard WireGuard client configuration failed")
	}
	if wg.Up() != nil {
		t.Fatal("standard WireGuard client could not start")
	}
	target := origin.LocalAddr().(*net.UDPAddr)
	peerIP, ok := netip.AddrFromSlice(target.IP)
	if !ok {
		t.Fatal("invalid local UDP fixture address")
	}
	udp, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(peerIP.Unmap(), uint16(target.Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := udp.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 1800, 8500, 12000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(size + i*17)
		}
		if _, err := udp.WriteTo(payload, target); err != nil {
			t.Fatalf("send UDP size %d: %v", size, err)
		}
		response := make([]byte, 65535)
		n, _, err := udp.ReadFrom(response)
		if err != nil {
			t.Fatalf("receive UDP size %d: %v", size, err)
		}
		if n != size || sha256.Sum256(response[:n]) != sha256.Sum256(payload) {
			t.Fatalf("large UDP echo lost framing or bytes: got=%d want=%d", n, size)
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- serverCore.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("owned server did not close standard-client UDP flow")
	}
}
