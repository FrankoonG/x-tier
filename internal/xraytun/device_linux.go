//go:build linux

package xraytun

import (
	"errors"
	"net"
	"os"
	"sync"

	"github.com/vishvananda/netlink"
	upstream "github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/sys/unix"
)

type linuxDevice struct {
	file       *os.File
	name       string
	index, mtu int
	once       sync.Once
	err        error
}

func (d *linuxDevice) Name() string { return d.name }
func (d *linuxDevice) MTU() int     { return d.mtu }
func (d *linuxDevice) Read(p []byte) (int, error) {
	if len(p) < d.mtu {
		return 0, errors.New("managed TUN: receive buffer too small")
	}
	return d.file.Read(p)
}
func (d *linuxDevice) Write(p []byte) (int, error) {
	if len(p) > d.mtu {
		return 0, errors.New("managed TUN: packet exceeds MTU")
	}
	return d.file.Write(p)
}
func (d *linuxDevice) Close() error { d.once.Do(func() { d.err = d.file.Close() }); return d.err }

func openDevice(c *upstream.Config) (PacketDevice, int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, ErrUnsupported
	}
	file := os.NewFile(uintptr(fd), "managed-tun")
	fail := true
	defer func() {
		if fail {
			_ = file.Close()
		}
	}()
	request, err := unix.NewIfreq(c.Name)
	if err != nil {
		return nil, 0, ErrConfiguration
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if unix.IoctlIfreq(fd, unix.TUNSETIFF, request) != nil {
		return nil, 0, ErrUnsupported
	}
	link, err := netlink.LinkByName(c.Name)
	if err != nil {
		return nil, 0, ErrUnsupported
	}
	if netlink.LinkSetMTU(link, int(c.MTU)) != nil {
		return nil, 0, ErrUnsupported
	}
	for _, raw := range c.Gateway {
		address, err := netlink.ParseAddr(raw)
		if err != nil || netlink.AddrAdd(link, address) != nil {
			return nil, 0, ErrUnsupported
		}
	}
	d := &linuxDevice{file: file, name: c.Name, index: link.Attrs().Index, mtu: int(c.MTU)}
	fail = false
	return d, d.index, nil
}
func startDevice(device PacketDevice, index int) error {
	d, ok := device.(*linuxDevice)
	if !ok || index != d.index {
		return ErrConfiguration
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil || iface.Name != d.name {
		return ErrConfiguration
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil || netlink.LinkSetUp(link) != nil {
		return ErrUnsupported
	}
	return nil
}
