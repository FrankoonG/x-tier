// SPDX-License-Identifier: MPL-2.0
// Adapted from Xray-core 1bdb488c9ec0 proxy/wireguard/server.go and wireguard.go.
// X-Tier changes: fixed per-inbound context, explicit device/flow ownership,
// shutdown admission barrier, and sanitized configuration failures.
package xraywg

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	upstream "github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.zx2c4.com/wireguard/device"
	"google.golang.org/protobuf/proto"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const maxFlows = 4096

// The pinned transport/internet/udp/hub.go reads outer datagrams into buf.Size
// (8192) bytes. Reserve WireGuard's encrypted transport header/tag and align
// down to its 16-byte padding block before accepting an interface MTU.
const MaxMTU = (buf.Size - device.MessageTransportSize) / 16 * 16

type Server struct {
	ctx          context.Context
	cancel       context.CancelFunc
	tag          string
	sniffing     session.SniffingRequest
	dispatcher   routing.Dispatcher
	bind         *serverBind
	tun          *ownedTUN
	device       *device.Device
	mu           sync.Mutex
	closing      bool
	flows        map[net.Conn]context.CancelFunc
	packets      map[net.Conn]struct{}
	forwardTasks int
	tasks        sync.WaitGroup
	closeOnce    sync.Once
	closed       chan struct{}
	authorize    FlowAuthorizer
	admission    io.Closer
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		config := new(upstream.DeviceConfig)
		if proto.Unmarshal(raw.(*Config).Device, config) != nil {
			return nil, errors.New("managed WireGuard configuration is invalid")
		}
		return New(ctx, config)
	}))
}

func Wrap(config *upstream.DeviceConfig) (*Config, error) {
	if config == nil || config.IsClient {
		return nil, errors.New("managed WireGuard requires a server configuration")
	}
	if _, _, err := deviceSettings(config); err != nil {
		return nil, err
	}
	// Deterministic: the wrapped bytes are compared to tell an unchanged
	// listener from a changed one, and a map (the accounts) encodes in no
	// fixed order otherwise (15 soak/mixed-2h: the user SOCKS listener
	// closed and bound again at every reload).
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(config)
	if err != nil {
		return nil, errors.New("managed WireGuard configuration encoding failed")
	}
	return &Config{Device: payload}, nil
}

func New(ctx context.Context, config *upstream.DeviceConfig) (*Server, error) {
	addresses, ipc, err := deviceSettings(config)
	if err != nil {
		return nil, err
	}
	instance := core.FromContext(ctx)
	if instance == nil {
		return nil, errors.New("managed WireGuard requires an Xray instance")
	}
	dispatcher, ok := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if !ok {
		return nil, errors.New("managed WireGuard dispatcher is unavailable")
	}
	dnsClient, ok := instance.GetFeature(dns.ClientType()).(dns.Client)
	if !ok {
		return nil, errors.New("managed WireGuard DNS is unavailable")
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Tag == "" {
		return nil, errors.New("managed WireGuard inbound tag is required")
	}
	// Retain the owning runtime's exact inbound generation proof. The upstream
	// detached helper preserves only core.Instance and would drop that authority.
	ownedCtx, cancel := context.WithCancel(ctx)
	s := &Server{ctx: ownedCtx, cancel: cancel, tag: inbound.Tag, dispatcher: dispatcher, flows: make(map[net.Conn]context.CancelFunc), packets: make(map[net.Conn]struct{}), closed: make(chan struct{})}
	if content := session.ContentFromContext(ctx); content != nil {
		s.sniffing = content.SniffingRequest
	}
	dnsOptions := dns.IPOption{}
	for _, address := range addresses {
		if address.Is4() {
			dnsOptions.IPv4Enable = true
		} else {
			dnsOptions.IPv6Enable = true
		}
	}
	s.bind = &serverBind{workers: int(config.NumWorkers), dns: dnsClient, dnsOptions: dnsOptions}
	if observer, ok := ctx.Value(deviceObserverKey{}).(DeviceObserver); ok && observer != nil {
		peers, e := installedPeers(config)
		if e != nil {
			_ = s.Close()
			return nil, e
		}
		s.authorize, s.admission, e = observer(s.ctx, s.tag, peers)
		if e != nil || (s.authorize == nil) != (s.admission == nil) {
			_ = s.Close()
			return nil, errors.New("managed WireGuard device authorization unavailable")
		}
	}
	s.tun, err = newTUN(addresses, int(config.Mtu))
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.installForwarders()
	// Never pass credential-bearing UAPI messages or errors to a logger.
	s.device = device.NewDevice(s.tun, s.bind, &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}})
	if err := s.device.IpcSet(ipc); err != nil {
		_ = s.Close()
		return nil, errors.New("managed WireGuard device configuration failed")
	}
	if err := s.device.Up(); err != nil {
		_ = s.Close()
		return nil, errors.New("managed WireGuard device startup failed")
	}
	go func() { <-ownedCtx.Done(); _ = s.Close() }()
	return s, nil
}

func (*Server) Network() []xnet.Network { return []xnet.Network{xnet.Network_UDP} }
func (s *Server) Start() error {
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (s *Server) Process(ctx context.Context, _ xnet.Network, connection stat.Connection, _ routing.Dispatcher) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.packets[connection] = struct{}{}
	s.tasks.Add(1)
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.packets, connection); s.mu.Unlock(); s.tasks.Done() }()
	parsed, err := s.bind.ParseEndpoint(connection.RemoteAddr().String())
	if err != nil {
		return err
	}
	endpoint := parsed.(*endpoint)
	endpoint.attach(connection)
	defer endpoint.detach(connection)
	stop := context.AfterFunc(s.ctx, func() { _ = connection.Close() })
	defer stop()
	stopRequest := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopRequest()
	reader := buf.NewPacketReader(connection)
	for {
		packets, err := reader.ReadMultiBuffer()
		if err != nil {
			buf.ReleaseMulti(packets)
			return err
		}
		for _, packet := range packets {
			if err := s.bind.feed(packet.Bytes(), endpoint); err != nil {
				buf.ReleaseMulti(packets)
				return err
			}
		}
		buf.ReleaseMulti(packets)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return net.ErrClosed
		default:
		}
	}
}

func (s *Server) beginTask() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.forwardTasks >= maxFlows {
		return false
	}
	s.forwardTasks++
	s.tasks.Add(1)
	return true
}

func (s *Server) finishForwardTask() {
	s.mu.Lock()
	s.forwardTasks--
	s.mu.Unlock()
	s.tasks.Done()
}

func (s *Server) installForwarders() {
	tcpForwarder := tcp.NewForwarder(s.tun.stack, 0, 1024, func(request *tcp.ForwarderRequest) {
		if !s.beginTask() {
			request.Complete(true)
			return
		}
		go func() {
			defer s.finishForwardTask()
			var queue waiter.Queue
			id := request.ID()
			endpoint, err := request.CreateEndpoint(&queue)
			if err != nil {
				request.Complete(true)
				return
			}
			request.Complete(false)
			s.forward(xnet.TCPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), gonet.NewTCPConn(&queue, endpoint))
		}()
	})
	s.tun.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	s.tun.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		if !s.beginTask() {
			return false
		}
		// CreateEndpoint consumes the packet synchronously and its endpoint
		// clones any queued data. Borrow this callback's packet rather than
		// retaining the extra clone made by udp.Forwarder.HandlePacket.
		request := udp.NewForwarderRequest(s.tun.stack, id, packet)
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			s.finishForwardTask()
			return false
		}
		go func() {
			defer s.finishForwardTask()
			s.forward(xnet.UDPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort)), gonet.NewUDPConn(&queue, endpoint))
		}()
		return true
	})
}

func (s *Server) forward(destination xnet.Destination, connection net.Conn) {
	ctx, cancel := context.WithCancel(s.ctx)
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		cancel()
		_ = connection.Close()
		return
	}
	s.flows[connection] = cancel
	s.mu.Unlock()
	defer func() { cancel(); _ = connection.Close(); s.mu.Lock(); delete(s.flows, connection); s.mu.Unlock() }()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	inbound := &session.Inbound{Name: "wireguard", Tag: s.tag, CanSpliceCopy: 3, Source: xnet.DestinationFromAddr(connection.RemoteAddr())}
	if s.authorize != nil {
		address := inbound.Source.Address
		if address == nil || address.Family().IsDomain() {
			return
		}
		source, ok := netip.AddrFromSlice(address.IP())
		if !ok {
			return
		}
		principal, err := s.authorize(ctx, source.Unmap())
		if err != nil || principal == "" || len(principal) > 255 || strings.ContainsAny(principal, "\x00\r\n") || ctx.Err() != nil {
			return
		}
		inbound.User = &protocol.MemoryUser{Email: principal}
	}
	ctx = session.ContextWithInbound(ctx, inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: s.sniffing})
	ctx = session.SubContextFromMuxInbound(ctx)
	reader := buf.NewReader(connection)
	if destination.Network == xnet.Network_UDP {
		reader = &datagramReader{reader: connection}
	}
	_ = s.dispatcher.DispatchLink(ctx, destination, &transport.Link{Reader: reader, Writer: buf.NewWriter(connection)})
}

// A UDP packet can exceed Xray's ordinary 8-KiB stream buffer after IP
// reassembly. Read it once into a full-size buffer; never forward a truncation.
type datagramReader struct{ reader io.Reader }

func (r *datagramReader) Interrupt() {
	if closer, ok := r.reader.(io.Closer); ok {
		_ = closer.Close()
	}
}

func (r *datagramReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	packet := buf.NewWithSize(65535)
	if _, err := packet.ReadFrom(r.reader); err != nil {
		packet.Release()
		return nil, err
	}
	return buf.MultiBuffer{packet}, nil
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.cancel()
		connections := make([]net.Conn, 0, len(s.flows)+len(s.packets))
		for connection, cancel := range s.flows {
			cancel()
			connections = append(connections, connection)
		}
		for connection := range s.packets {
			connections = append(connections, connection)
		}
		s.mu.Unlock()
		for _, connection := range connections {
			_ = connection.Close()
		}
		if s.admission != nil {
			_ = s.admission.Close()
		}
		_ = s.bind.Close()
		if s.device != nil {
			s.device.Close()
		} else if s.tun != nil {
			_ = s.tun.Close()
		}
		s.tasks.Wait()
		close(s.closed)
	})
	<-s.closed
	return nil
}

func deviceSettings(config *upstream.DeviceConfig) ([]netip.Addr, string, error) {
	bad := errors.New("managed WireGuard device settings are invalid")
	if config == nil || config.IsClient || config.Mtu < 576 || config.Mtu > MaxMTU || config.NumWorkers > 1024 || len(config.Reserved) != 0 && len(config.Reserved) != 3 {
		return nil, "", bad
	}
	validKey := func(value string) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32
	}
	if !validKey(config.SecretKey) {
		return nil, "", bad
	}
	addresses := make([]netip.Addr, 0, len(config.Endpoint))
	for _, text := range config.Endpoint {
		address, err := netip.ParseAddr(text)
		if err != nil {
			prefix, e := netip.ParsePrefix(text)
			if e != nil || prefix.Bits() != prefix.Addr().BitLen() {
				return nil, "", bad
			}
			address = prefix.Addr()
		}
		addresses = append(addresses, address.Unmap())
	}
	if len(addresses) == 0 {
		return nil, "", bad
	}
	var ipc strings.Builder
	fmt.Fprintf(&ipc, "private_key=%s\nlisten_port=1337\n", config.SecretKey)
	for _, peer := range config.Peers {
		if peer == nil || !validKey(peer.PublicKey) {
			return nil, "", bad
		}
		fmt.Fprintf(&ipc, "public_key=%s\n", peer.PublicKey)
		if peer.PreSharedKey != "" {
			if !validKey(peer.PreSharedKey) {
				return nil, "", bad
			}
			fmt.Fprintf(&ipc, "preshared_key=%s\n", peer.PreSharedKey)
		}
		if peer.Endpoint != "" {
			if strings.ContainsAny(peer.Endpoint, "\r\n\x00") {
				return nil, "", bad
			}
			if _, _, err := net.SplitHostPort(peer.Endpoint); err != nil {
				return nil, "", bad
			}
			fmt.Fprintf(&ipc, "endpoint=%s\n", peer.Endpoint)
		}
		for _, allowed := range peer.AllowedIps {
			prefix, err := netip.ParsePrefix(allowed)
			if err != nil {
				return nil, "", bad
			}
			fmt.Fprintf(&ipc, "allowed_ip=%s\n", prefix)
		}
		if peer.KeepAlive != 0 {
			fmt.Fprintf(&ipc, "persistent_keepalive_interval=%d\n", peer.KeepAlive)
		}
	}
	return addresses, ipc.String(), nil
}
