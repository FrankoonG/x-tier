// SPDX-License-Identifier: MIT
// Copyright (C) 2017-2022 WireGuard LLC. All Rights Reserved.
// Adapted from Xray-core 1bdb488c9ec0 proxy/wireguard/gvisortun/tun.go.
// X-Tier changes: bounded packet ownership and shutdown-safe notifications.
package xraywg

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type ownedTUN struct {
	stack        *stack.Stack
	link         *channel.Endpoint
	notification *channel.NotificationHandle
	packets      chan []byte
	events       chan tun.Event
	closed       chan struct{}
	once         sync.Once
	mtu          int
}

func newTUN(addresses []netip.Addr, mtu int) (*ownedTUN, error) {
	t := &ownedTUN{
		stack: stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6}}),
		link:  channel.New(1024, uint32(mtu), ""), packets: make(chan []byte, 1024), events: make(chan tun.Event, 1), closed: make(chan struct{}), mtu: mtu,
	}
	t.notification = t.link.AddNotify(t)
	failed := true
	defer func() {
		if failed {
			_ = t.Close()
		}
	}()
	sack := tcpip.TCPSACKEnabled(true)
	if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return nil, errors.New("managed WireGuard TCP initialization failed")
	}
	if err := t.stack.CreateNIC(1, t.link); err != nil {
		return nil, errors.New("managed WireGuard NIC initialization failed")
	}
	v4, v6 := false, false
	for _, ip := range addresses {
		proto := header.IPv6ProtocolNumber
		if ip.Is4() {
			proto = header.IPv4ProtocolNumber
			v4 = true
		} else {
			v6 = true
		}
		if err := t.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
			return nil, errors.New("managed WireGuard address initialization failed")
		}
	}
	if v4 {
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if v6 {
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	if err := t.stack.SetPromiscuousMode(1, true); err != nil {
		return nil, errors.New("managed WireGuard promiscuous mode failed")
	}
	if err := t.stack.SetSpoofing(1, true); err != nil {
		return nil, errors.New("managed WireGuard response routing failed")
	}
	t.events <- tun.EventUp
	failed = false
	return t, nil
}

func (*ownedTUN) Name() (string, error)      { return "xtier-wireguard-userspace", nil }
func (*ownedTUN) File() *os.File             { return nil }
func (t *ownedTUN) Events() <-chan tun.Event { return t.events }
func (t *ownedTUN) MTU() (int, error)        { return t.mtu, nil }
func (*ownedTUN) BatchSize() int             { return 1 }

func (t *ownedTUN) Read(packets [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case packet := <-t.packets:
		if len(packets) == 0 || len(sizes) == 0 || offset < 0 || len(packets[0])-offset < len(packet) {
			return 0, errors.New("managed WireGuard receive buffer is too small")
		}
		sizes[0] = copy(packets[0][offset:], packet)
		return 1, nil
	}
}

func (t *ownedTUN) Write(packets [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	for i, packet := range packets {
		if offset < 0 || offset >= len(packet) {
			return i, errors.New("managed WireGuard packet is invalid")
		}
		packet = packet[offset:]
		proto := header.IPv4ProtocolNumber
		switch packet[0] >> 4 {
		case 4:
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return i, errors.New("managed WireGuard IP version is invalid")
		}
		owned := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		t.link.InjectInbound(proto, owned)
		owned.DecRef()
	}
	return len(packets), nil
}

func (t *ownedTUN) WriteNotify() {
	for {
		packet := t.link.Read()
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		data := bytes.Clone(view.AsSlice())
		view.Release()
		select {
		case <-t.closed:
			return
		default:
		}
		// Overload drops a packet rather than retaining a stack goroutine that
		// would prevent Close from draining the device.
		select {
		case t.packets <- data:
		case <-t.closed:
			return
		default:
		}
	}
}

func (t *ownedTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		t.link.RemoveNotify(t.notification)
		t.stack.Close()
		t.link.Close()
		t.stack.Wait()
		close(t.events)
	})
	return nil
}
