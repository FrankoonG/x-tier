// SPDX-License-Identifier: MPL-2.0
// SOCKS framing and dispatch conventions derive from the pinned Xray-core SOCKS
// server. X-Tier owns authenticated association sockets, source tuple binding,
// lifetime and bounded datagram dispatch; upstream global registries stay intact.
package xraysocks

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	upstreamhttp "github.com/xtls/xray-core/proxy/http"
	upstream "github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

var ErrConfiguration = errors.New("managed SOCKS: password authentication and UDP support required")
var ErrDenied = errors.New("managed SOCKS: authenticated association required")
var ErrSourcePort = errors.New("managed SOCKS: UDP ASSOCIATE requires an explicit client UDP source port; wildcard ports and rebinding are unsupported")

const maxConnections = 4096
const maxAssociations = 1024
const maxTargets = 64
const maxTotalTargets = 4096
const maxQueuedPayload = 32 << 20

var addressParser = protocol.NewAddressParser(protocol.AddressFamilyByte(1, xnet.AddressFamilyIPv4), protocol.AddressFamilyByte(4, xnet.AddressFamilyIPv6), protocol.AddressFamilyByte(3, xnet.AddressFamilyDomain))

type Server struct {
	ctx          context.Context
	cancel       context.CancelFunc
	config       *upstream.ServerConfig
	http         *upstreamhttp.Server
	mu           sync.Mutex
	closing      bool
	connections  map[net.Conn]struct{}
	associations int
	targets      int
	queuedBytes  int
	jobs         sync.WaitGroup
	once         sync.Once
	done         chan struct{}
}

func Wrap(c *upstream.ServerConfig) (*Config, error) {
	if c == nil || c.AuthType != upstream.AuthType_PASSWORD || !c.UdpEnabled || len(c.Accounts) == 0 {
		return nil, ErrConfiguration
	}
	for name, password := range c.Accounts {
		if name == "" || len(name) > 255 || password == "" || len(password) > 255 {
			return nil, ErrConfiguration
		}
	}
	// Deterministic: the wrapped bytes are compared to tell an unchanged
	// listener from a changed one, and a map (the accounts) encodes in no
	// fixed order otherwise (15 soak/mixed-2h: the user SOCKS listener
	// closed and bound again at every reload).
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, ErrConfiguration
	}
	return &Config{Device: raw}, nil
}
func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		c := new(upstream.ServerConfig)
		if proto.Unmarshal(raw.(*Config).Device, c) != nil {
			return nil, ErrConfiguration
		}
		return New(ctx, c)
	}))
}
func New(ctx context.Context, c *upstream.ServerConfig) (*Server, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrConfiguration
	}
	if _, err := Wrap(c); err != nil {
		return nil, err
	}
	if core.FromContext(ctx) == nil {
		return nil, ErrConfiguration
	}
	owned, cancel := context.WithCancel(core.ToBackgroundDetachedContext(ctx))
	copyConfig := proto.Clone(c).(*upstream.ServerConfig)
	http, err := upstreamhttp.NewServer(ctx, &upstreamhttp.ServerConfig{Accounts: copyConfig.Accounts, UserLevel: copyConfig.UserLevel})
	if err != nil {
		cancel()
		return nil, ErrConfiguration
	}
	return &Server{ctx: owned, cancel: cancel, config: copyConfig, http: http, connections: map[net.Conn]struct{}{}, done: make(chan struct{})}, nil
}

// Each authenticated TCP ASSOCIATE owns a fresh relay socket. A shared listener
// with an IP-only allow list is deliberately absent.
func (*Server) Network() []xnet.Network { return []xnet.Network{xnet.Network_TCP} }
func (s *Server) Start() error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}
func (s *Server) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.cancel()
		connections := make([]net.Conn, 0, len(s.connections))
		for conn := range s.connections {
			connections = append(connections, conn)
		}
		s.mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		s.jobs.Wait()
		close(s.done)
	})
	<-s.done
	return nil
}
func (s *Server) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	if ctx == nil || ctx.Err() != nil || network != xnet.Network_TCP || conn == nil || dispatcher == nil {
		return ErrDenied
	}
	s.mu.Lock()
	if s.closing || s.ctx.Err() != nil || len(s.connections) >= maxConnections {
		s.mu.Unlock()
		return ErrDenied
	}
	s.connections[conn] = struct{}{}
	s.jobs.Add(1)
	s.mu.Unlock()
	defer func() { _ = conn.Close(); s.mu.Lock(); delete(s.connections, conn); s.mu.Unlock(); s.jobs.Done() }()
	bound, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	interrupt := context.AfterFunc(bound, func() { _ = conn.Close() })
	defer interrupt()
	inbound := session.InboundFromContext(bound)
	if inbound == nil {
		return ErrDenied
	}
	clone := *inbound
	clone.Name = "socks"
	clone.CanSpliceCopy = 3
	clone.User = nil
	bound = session.ContextWithInbound(bound, &clone)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return ErrDenied
	}
	if first[0] != 5 {
		if first[0] == 4 {
			return ErrDenied
		}
		return s.http.ProcessWithFirstbyte(bound, network, conn, dispatcher, first[:]...)
	}
	username, command, address, port, err := s.handshake(conn)
	if err != nil {
		return err
	}
	clone.User = &protocol.MemoryUser{Email: username, Level: s.config.UserLevel}
	_ = conn.SetReadDeadline(time.Time{})
	if command == 1 {
		if port == 0 {
			_ = writeReply(conn, 8, xnet.AnyIP, 0)
			return ErrDenied
		}
		if err = writeReply(conn, 0, xnet.AnyIP, 0); err != nil {
			return err
		}
		return dispatcher.DispatchLink(bound, xnet.TCPDestination(address, port), &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)}, Writer: buf.NewWriter(conn)})
	}
	if command != 3 {
		_ = writeReply(conn, 7, xnet.AnyIP, 0)
		return ErrDenied
	}
	return s.associate(bound, conn, dispatcher, address, port)
}

func (s *Server) handshake(conn net.Conn) (username string, command byte, address xnet.Address, port xnet.Port, err error) {
	err = ErrDenied
	var count [1]byte
	if _, e := io.ReadFull(conn, count[:]); e != nil || count[0] == 0 {
		return
	}
	methods := make([]byte, int(count[0]))
	if _, e := io.ReadFull(conn, methods); e != nil {
		return
	}
	found := false
	for _, m := range methods {
		if m == 2 {
			found = true
		}
	}
	if !found {
		_, _ = conn.Write([]byte{5, 255})
		return
	}
	if _, e := conn.Write([]byte{5, 2}); e != nil {
		return
	}
	name, password, e := upstream.ReadUsernamePassword(conn)
	if e != nil {
		return
	}
	stored, ok := s.config.Accounts[name]
	if !ok || subtle.ConstantTimeCompare([]byte(stored), []byte(password)) != 1 {
		_, _ = conn.Write([]byte{1, 1})
		return
	}
	if _, e = conn.Write([]byte{1, 0}); e != nil {
		return
	}
	var header [3]byte
	if _, e = io.ReadFull(conn, header[:]); e != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	address, port, e = addressParser.ReadAddressPort(nil, conn)
	if e != nil {
		return
	}
	return name, header[1], address, port, nil
}
func writeReply(w io.Writer, status byte, address xnet.Address, port xnet.Port) error {
	b := buf.New()
	defer b.Release()
	_, _ = b.Write([]byte{5, status, 0})
	if err := addressParser.WriteAddressPort(b, address, port); err != nil {
		return ErrDenied
	}
	n, err := w.Write(b.Bytes())
	if err != nil {
		return err
	}
	if n != int(b.Len()) {
		return io.ErrShortWrite
	}
	return nil
}

type association struct {
	ctx        context.Context
	cancel     context.CancelFunc
	server     *Server
	socket     *net.UDPConn
	source     netip.AddrPort
	dispatcher routing.Dispatcher
	targets    map[string]*packetFlow
	mu         sync.Mutex
	jobs       sync.WaitGroup
}

func declaredSource(remote net.Addr, address xnet.Address, port xnet.Port) (netip.AddrPort, error) {
	if port == 0 {
		return netip.AddrPort{}, ErrSourcePort
	}
	if address == nil || address.Family().IsDomain() {
		return netip.AddrPort{}, ErrDenied
	}
	peer, e := netip.ParseAddrPort(remote.String())
	if e != nil || !peer.Addr().IsValid() {
		return netip.AddrPort{}, ErrDenied
	}
	requested, ok := netip.AddrFromSlice(address.IP())
	if !ok {
		return netip.AddrPort{}, ErrDenied
	}
	requested = requested.Unmap()
	peerIP := peer.Addr().Unmap()
	if !requested.IsUnspecified() && requested != peerIP {
		return netip.AddrPort{}, ErrDenied
	}
	return netip.AddrPortFrom(peerIP, uint16(port)), nil
}
func (s *Server) associate(ctx context.Context, control net.Conn, dispatcher routing.Dispatcher, address xnet.Address, port xnet.Port) error {
	source, err := declaredSource(control.RemoteAddr(), address, port)
	if err != nil {
		_ = writeReply(control, 8, xnet.AnyIP, 0)
		return err
	}
	local, err := netip.ParseAddrPort(control.LocalAddr().String())
	if err != nil || local.Addr().IsUnspecified() {
		_ = writeReply(control, 1, xnet.AnyIP, 0)
		return ErrDenied
	}
	s.mu.Lock()
	if s.closing || s.associations >= maxAssociations {
		s.mu.Unlock()
		_ = writeReply(control, 1, xnet.AnyIP, 0)
		return ErrDenied
	}
	s.associations++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.associations--; s.mu.Unlock() }()
	network := "udp6"
	if local.Addr().Unmap().Is4() {
		network = "udp4"
	}
	socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.Addr(), 0)))
	if err != nil {
		_ = writeReply(control, 1, xnet.AnyIP, 0)
		return ErrDenied
	}
	bound, cancel := context.WithCancel(ctx)
	a := &association{ctx: bound, cancel: cancel, server: s, socket: socket, source: source, dispatcher: dispatcher, targets: map[string]*packetFlow{}}
	defer a.close()
	interrupt := context.AfterFunc(bound, func() { _ = socket.Close(); _ = control.Close() })
	defer interrupt()
	relay := socket.LocalAddr().(*net.UDPAddr)
	replyIP := xnet.IPAddress(relay.IP)
	if s.config.Address != nil {
		replyIP = s.config.Address.AsAddress()
	}
	if err = writeReply(control, 0, replyIP, xnet.Port(relay.Port)); err != nil {
		return err
	}
	a.jobs.Add(1)
	go a.readPackets()
	// Unexpected post-association bytes close the TCP lifetime. A quiet control
	// stream stays alive until disconnect, cancellation or the eight-hour bound.
	_ = control.SetReadDeadline(time.Now().Add(8 * time.Hour))
	var unexpected [1]byte
	_, err = control.Read(unexpected[:])
	cancel()
	return nil
}
func (a *association) close() {
	a.cancel()
	_ = a.socket.Close()
	a.mu.Lock()
	flows := make([]*packetFlow, 0, len(a.targets))
	for _, flow := range a.targets {
		flows = append(flows, flow)
	}
	a.mu.Unlock()
	for _, flow := range flows {
		flow.stop()
	}
	a.jobs.Wait()
}
func (a *association) readPackets() {
	defer a.jobs.Done()
	defer a.cancel()
	scratch := make([]byte, 65535)
	for {
		_ = a.socket.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, source, err := a.socket.ReadFromUDPAddrPort(scratch)
		if err != nil {
			return
		}
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		if source != a.source {
			continue
		}
		destination, payload, err := decodePacket(scratch[:n])
		if err != nil {
			continue
		}
		a.dispatch(destination, payload)
	}
}
