// SPDX-License-Identifier: MPL-2.0
// TCP/UDP forwarder integration adapted from internal/xraywg/server.go, which
// derives from Xray-core 1bdb488c9ec0 proxy/wireguard/server.go and wireguard.go.
// X-Tier changes: authenticated session/device boundary, managed dial callbacks,
// bounded flow ownership, raw-IP policy and cancellation with joined teardown.
package vpnbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/vpn"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var ErrConfiguration = errors.New("vpn bridge: invalid session, device, or callbacks")

// Callbacks receive only a session already authenticated by its owning VPN
// service. They must apply current managed-user policy and return a metered
// outbound connection. Dial callbacks must respect cancellation; Close on a
// returned transport must interrupt pending IO. No bridge bypass dials exist.
type Options struct {
	DialStream func(context.Context, vpn.Session, netip.AddrPort) (net.Conn, error)
	DialPacket func(context.Context, vpn.Session, netip.AddrPort) (net.PacketConn, error)
	MaxFlows   int
	// SourcePrefixes is an optional exact allocation for a dedicated local TUN
	// user (including dual stack). Empty uses Session.Address. New owns a copy.
	SourcePrefixes []netip.Prefix
}

type Bridge struct {
	ctx     context.Context
	cancel  context.CancelFunc
	device  vpn.PacketDevice
	session vpn.Session
	options Options
	stack   *stack.Stack
	link    *channel.Endpoint
	mu      sync.Mutex
	closing bool
	flows   int
	jobs    sync.WaitGroup
	once    sync.Once
	done    chan struct{}
	err     error
}

// New takes ownership of device only on success. The caller must retain the
// authenticated session context; cancellation shuts down all packet/flow IO.
func New(ctx context.Context, session vpn.Session, device vpn.PacketDevice, options Options) (io.Closer, error) {
	if ctx == nil || ctx.Err() != nil || device == nil || options.DialStream == nil || options.DialPacket == nil || session.ID == "" || session.UserID == "" || session.ServiceID == "" || session.Interface != device.Name() || !session.Address.IsValid() || session.Address != session.Address.Masked() || session.Address.Addr().Is4In6() || session.Address.Addr().IsUnspecified() || session.Address.Addr().IsMulticast() || device.MTU() < 576 || device.MTU() > 65535 {
		return nil, ErrConfiguration
	}
	if options.MaxFlows == 0 {
		options.MaxFlows = 1024
	}
	if options.MaxFlows < 1 || options.MaxFlows > 4096 {
		return nil, ErrConfiguration
	}
	if len(options.SourcePrefixes) == 0 {
		options.SourcePrefixes = []netip.Prefix{session.Address}
	} else {
		options.SourcePrefixes = slices.Clone(options.SourcePrefixes)
	}
	if len(options.SourcePrefixes) > 32 {
		return nil, ErrConfiguration
	}
	for i, prefix := range options.SourcePrefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() || prefix.Addr().Is4In6() {
			return nil, ErrConfiguration
		}
		for _, previous := range options.SourcePrefixes[:i] {
			if previous.Overlaps(prefix) {
				return nil, ErrConfiguration
			}
		}
	}
	owned, cancel := context.WithCancel(ctx)
	b := &Bridge{ctx: owned, cancel: cancel, device: device, session: session, options: options, done: make(chan struct{})}
	b.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	b.link = channel.New(256, uint32(device.MTU()), "")
	failed := true
	defer func() {
		if failed {
			cancel()
			b.stack.Close()
			b.link.Close()
			b.stack.Wait()
		}
	}()
	if b.stack.CreateNIC(1, b.link) != nil || b.stack.SetPromiscuousMode(1, true) != nil || b.stack.SetSpoofing(1, true) != nil {
		return nil, ErrConfiguration
	}
	b.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	b.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	sack := tcpip.TCPSACKEnabled(true)
	if b.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack) != nil {
		return nil, ErrConfiguration
	}
	b.forwarders()
	b.jobs.Add(2)
	go b.readPackets()
	go b.writePackets()
	go func() { <-owned.Done(); _ = b.Close() }()
	failed = false
	return b, nil
}

func (b *Bridge) begin() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closing || b.ctx.Err() != nil || b.flows >= b.options.MaxFlows {
		return false
	}
	b.flows++
	b.jobs.Add(1)
	return true
}
func (b *Bridge) end() { b.mu.Lock(); b.flows--; b.mu.Unlock(); b.jobs.Done() }

func (b *Bridge) forwarders() {
	forwarder := tcp.NewForwarder(b.stack, 0, b.options.MaxFlows, func(request *tcp.ForwarderRequest) {
		if !b.begin() {
			request.Complete(true)
			return
		}
		go func() {
			defer b.end()
			id := request.ID()
			target, ok := b.target(id)
			if !ok {
				request.Complete(true)
				return
			}
			ctx, cancel := context.WithCancel(b.ctx)
			defer cancel()
			remote, err := b.options.DialStream(ctx, b.session, target)
			if err != nil || remote == nil {
				if remote != nil {
					_ = remote.Close()
				}
				request.Complete(true)
				return
			}
			defer remote.Close()
			var queue waiter.Queue
			endpoint, e := request.CreateEndpoint(&queue)
			if e != nil {
				request.Complete(true)
				return
			}
			request.Complete(false)
			local := gonet.NewTCPConn(&queue, endpoint)
			defer local.Close()
			stop := context.AfterFunc(ctx, func() { _ = local.Close(); _ = remote.Close() })
			defer stop()
			relayTCP(local, remote)
		}()
	})
	b.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	b.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		if !b.begin() {
			return false
		}
		target, ok := b.target(id)
		if !ok {
			b.end()
			return false
		}
		request := udp.NewForwarderRequest(b.stack, id, packet)
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			b.end()
			return false
		}
		local := gonet.NewUDPConn(&queue, endpoint)
		go func() {
			defer b.end()
			defer local.Close()
			ctx, cancel := context.WithCancel(b.ctx)
			defer cancel()
			remote, err := b.options.DialPacket(ctx, b.session, target)
			if err != nil || remote == nil {
				if remote != nil {
					_ = remote.Close()
				}
				return
			}
			defer remote.Close()
			stop := context.AfterFunc(ctx, func() { _ = local.Close(); _ = remote.Close() })
			defer stop()
			relayUDP(local, remote, target)
		}()
		return true
	})
}

func (b *Bridge) target(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	source, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok || !b.allowedSource(source) {
		return netip.AddrPort{}, false
	}
	destination, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || destination.IsUnspecified() || destination.IsMulticast() || id.LocalPort == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(destination, id.LocalPort), true
}

func (b *Bridge) allowedSource(source netip.Addr) bool {
	for _, prefix := range b.options.SourcePrefixes {
		if prefix.Contains(source) {
			return true
		}
	}
	return false
}
func (b *Bridge) packetFamily(packet []byte, reply bool) (tcpip.NetworkProtocolNumber, bool) {
	for _, prefix := range b.options.SourcePrefixes {
		if family, ok := packetFamily(packet, prefix, reply); ok {
			return family, true
		}
	}
	return 0, false
}

// packetFamily rejects packets outside the authenticated address allocation and
// unmetered protocols. IPv6 extension/fragment headers are deliberately refused
// until their attribution and reassembly contract is separately implemented.
func packetFamily(p []byte, allocation netip.Prefix, reply bool) (tcpip.NetworkProtocolNumber, bool) {
	if len(p) == 0 {
		return 0, false
	}
	var source, destination netip.Addr
	var family tcpip.NetworkProtocolNumber
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || int(p[0]&15)*4 < 20 || int(p[0]&15)*4 > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) || p[9] != 6 && p[9] != 17 {
			return 0, false
		}
		source = netip.AddrFrom4([4]byte(p[12:16]))
		destination = netip.AddrFrom4([4]byte(p[16:20]))
		family = header.IPv4ProtocolNumber
	case 6:
		if len(p) < 40 || int(binary.BigEndian.Uint16(p[4:6]))+40 != len(p) || p[6] != 6 && p[6] != 17 {
			return 0, false
		}
		source = netip.AddrFrom16([16]byte(p[8:24]))
		destination = netip.AddrFrom16([16]byte(p[24:40]))
		family = header.IPv6ProtocolNumber
	default:
		return 0, false
	}
	if source.IsUnspecified() || source.IsMulticast() || destination.IsUnspecified() || destination.IsMulticast() {
		return 0, false
	}
	if reply {
		return family, allocation.Contains(destination)
	}
	return family, allocation.Contains(source)
}
func (b *Bridge) readPackets() {
	defer b.jobs.Done()
	scratch := make([]byte, 65536)
	for {
		n, err := b.device.Read(scratch)
		if n < 0 || n > len(scratch) {
			b.cancel()
			return
		}
		if n > 0 && n <= b.device.MTU() {
			if family, ok := b.packetFamily(scratch[:n], false); ok {
				packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), scratch[:n]...))})
				b.link.InjectInbound(family, packet)
				packet.DecRef()
			}
		}
		if err != nil || b.ctx.Err() != nil {
			b.cancel()
			return
		}
	}
}
func (b *Bridge) writePackets() {
	defer b.jobs.Done()
	for {
		packet := b.link.ReadContext(b.ctx)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		data := view.AsSlice()
		if _, ok := b.packetFamily(data, true); ok {
			n, err := b.device.Write(data)
			view.Release()
			if err != nil || n != len(data) {
				b.cancel()
				return
			}
		} else {
			view.Release()
		}
	}
}
func (b *Bridge) Close() error {
	b.once.Do(func() {
		b.mu.Lock()
		b.closing = true
		b.mu.Unlock()
		b.cancel()
		b.err = b.device.Close()
		b.stack.Close()
		b.link.Close()
		b.stack.Wait()
		b.jobs.Wait()
		close(b.done)
	})
	<-b.done
	return b.err
}

func relayTCP(a, b net.Conn) {
	done := make(chan error, 2)
	copyDirection := func(dst, src net.Conn) {
		_, err := io.CopyBuffer(dst, src, make([]byte, 32<<10))
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = errors.New("half-close unavailable")
			}
		}
		done <- err
	}
	go copyDirection(a, b)
	go copyDirection(b, a)
	if err := <-done; err != nil {
		_ = a.Close()
		_ = b.Close()
	}
	<-done
}
func relayUDP(local *gonet.UDPConn, remote net.PacketConn, target netip.AddrPort) {
	done := make(chan struct{}, 2)
	address := net.UDPAddrFromAddrPort(target)
	go func() {
		defer func() { done <- struct{}{} }()
		scratch := make([]byte, 65535)
		for {
			_ = local.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, err := local.Read(scratch)
			if err != nil {
				return
			}
			_ = remote.SetWriteDeadline(time.Now().Add(30 * time.Second))
			written, err := remote.WriteTo(scratch[:n], address)
			if err != nil || written != n {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		scratch := make([]byte, 65535)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, from, err := remote.ReadFrom(scratch)
			if err != nil {
				return
			}
			if n < 0 || n > len(scratch) {
				return
			}
			peer, ok := from.(*net.UDPAddr)
			if !ok || peer.AddrPort().Addr().Unmap() != target.Addr().Unmap() || peer.Port != int(target.Port()) {
				continue
			}
			_ = local.SetWriteDeadline(time.Now().Add(30 * time.Second))
			written, err := local.Write(scratch[:n])
			if err != nil || written != n {
				return
			}
		}
	}()
	<-done
	_ = local.Close()
	_ = remote.Close()
	<-done
}
