//go:build linux

package vpn

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// packetDevice captures packets before the owned nftables prerouting drop.
// Kernel forwarding is never a second, unmetered egress path. SOCK_DGRAM strips
// link headers, and the interface is already tied to authenticated PPP/XFRM.
type packetDevice struct {
	file       *os.File
	name       string
	index, mtu int
	address    netip.Addr
	readMu     sync.Mutex
	pending    []byte
}

func openPacketDevice(iface net.Interface, address netip.Addr, mtu int) (*packetDevice, error) {
	if !address.Is4() || iface.Index <= 0 || mtu < 576 {
		return nil, ErrConfiguration
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, ErrUnsupported
	}
	f := os.NewFile(uintptr(fd), "vpn-packet")
	failed := true
	defer func() {
		if failed {
			_ = f.Close()
		}
	}()
	if unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1) != nil || unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: iface.Index}) != nil {
		return nil, ErrLifecycle
	}
	failed = false
	return &packetDevice{file: f, name: iface.Name, index: iface.Index, address: address, mtu: mtu}, nil
}
func htons(v uint16) uint16          { return binary.NativeEndian.Uint16([]byte{byte(v >> 8), byte(v)}) }
func (d *packetDevice) Name() string { return d.name }
func (d *packetDevice) MTU() int     { return d.mtu }
func (d *packetDevice) Close() error { return d.file.Close() }

func ipv4Packet(p []byte) (src, dst netip.Addr, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 || int(p[0]&15)*4 < 20 || int(p[0]&15)*4 > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
		return src, dst, false
	}
	// Only protocols that the managed per-flow bridge meters are admitted.
	if p[9] != 6 && p[9] != 17 {
		return src, dst, false
	}
	src = netip.AddrFrom4([4]byte(p[12:16]))
	dst = netip.AddrFrom4([4]byte(p[16:20]))
	return src, dst, true
}
func (d *packetDevice) Read(p []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	if len(d.pending) > 0 {
		if len(p) < len(d.pending) {
			return 0, io.ErrShortBuffer
		}
		n := copy(p, d.pending)
		d.pending = nil
		return n, nil
	}
	raw, err := d.file.SyscallConn()
	if err != nil {
		return 0, err
	}
	for {
		packet := make([]byte, 65536)
		var n, flags int
		var from unix.Sockaddr
		var readErr error
		err = raw.Read(func(fd uintptr) bool {
			n, _, flags, from, readErr = unix.Recvmsg(int(fd), packet, nil, unix.MSG_TRUNC)
			return readErr != unix.EAGAIN && readErr != unix.EWOULDBLOCK
		})
		if err != nil || readErr != nil {
			return 0, errors.Join(err, readErr)
		}
		link, ok := from.(*unix.SockaddrLinklayer)
		if !ok || link.Ifindex != d.index || link.Pkttype == unix.PACKET_OUTGOING || flags&unix.MSG_TRUNC != 0 || n > len(packet) || n > d.mtu {
			continue
		}
		packet = packet[:n]
		source, _, ok := ipv4Packet(packet)
		if !ok || source != d.address {
			continue
		}
		if len(p) < n {
			d.pending = packet
			return 0, io.ErrShortBuffer
		}
		return copy(p, packet), nil
	}
}
func (d *packetDevice) Write(p []byte) (int, error) {
	_, destination, ok := ipv4Packet(p)
	if !ok || destination != d.address || len(p) > d.mtu {
		return 0, ErrDenied
	}
	raw, err := d.file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var writeErr error
	err = raw.Write(func(fd uintptr) bool {
		writeErr = unix.Sendto(int(fd), p, 0, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: d.index})
		return writeErr != unix.EAGAIN && writeErr != unix.EWOULDBLOCK
	})
	if err != nil || writeErr != nil {
		return 0, errors.Join(err, writeErr)
	}
	return len(p), nil
}
