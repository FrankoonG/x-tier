package dataplane

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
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
func meshPacketRequest(cfg configstore.Config, host string, port int) xraybridge.UserRequest {
	return xraybridge.UserRequest{InboundTag: configstore.InboundRuntimeTag(cfg.Inbounds[0]), Target: xnet.UDPDestination(xnet.ParseAddress(host), xnet.Port(port))}
}

