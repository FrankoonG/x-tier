package xrayegress

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// DialPacket is the terminal Direct UDP egress boundary. The caller resolves
// and authorizes a frozen literal first; this API never resolves DNS or accepts
// an inbound-provided arbitrary outbound tag. Future terminal egress selection
// belongs above this boundary, rather than bypassing it in the packet pump.
func DialPacket(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	if ctx == nil || !target.IsValid() || target.Port() == 0 || target.Addr().IsUnspecified() {
		return nil, ErrInvalidTarget
	}
	network := "udp4"
	if target.Addr().Is6() {
		network = "udp6"
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, network, target.String())
	if err != nil {
		return nil, errors.New("xrayegress: terminal UDP connect failed")
	}
	remote, ok := connection.RemoteAddr().(*net.UDPAddr)
	if !ok || remote.AddrPort().Addr().Unmap() != target.Addr().Unmap() || remote.Port != int(target.Port()) {
		_ = connection.Close()
		return nil, ErrPeerMismatch
	}
	if err := ctx.Err(); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return connection, nil
}
