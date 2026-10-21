// SPDX-License-Identifier: MPL-2.0
// Adapted from Xray-core 1bdb488c9ec0 proxy/wireguard/bind.go.
// X-Tier changes: synchronized endpoint ownership and closeable receive epochs.
package xraywg

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"

	"github.com/xtls/xray-core/features/dns"
	"golang.zx2c4.com/wireguard/conn"
)

type datagram struct {
	data     []byte
	endpoint *endpoint
}
type bindEpoch struct {
	packets chan datagram
	done    chan struct{}
}
type serverBind struct {
	mu         sync.RWMutex
	epoch      *bindEpoch
	workers    int
	dns        dns.Client
	dnsOptions dns.IPOption
}

func (b *serverBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.epoch != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	epoch := &bindEpoch{packets: make(chan datagram, 1024), done: make(chan struct{})}
	b.epoch = epoch
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		select {
		case <-epoch.done:
			return 0, net.ErrClosed
		default:
		}
		select {
		case <-epoch.done:
			return 0, net.ErrClosed
		case packet := <-epoch.packets:
			if len(packets) == 0 || len(sizes) == 0 || len(endpoints) == 0 || len(packets[0]) < len(packet.data) {
				return 0, errors.New("managed WireGuard datagram buffer is too small")
			}
			sizes[0] = copy(packets[0], packet.data)
			endpoints[0] = packet.endpoint
			return 1, nil
		}
	}
	workers := b.workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers < 1 {
		workers = 1
	}
	functions := make([]conn.ReceiveFunc, workers)
	for i := range functions {
		functions[i] = receive
	}
	return functions, port, nil
}

func (b *serverBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.epoch != nil {
		close(b.epoch.done)
		b.epoch = nil
	}
	return nil
}
func (*serverBind) SetMark(uint32) error { return nil }
func (*serverBind) BatchSize() int       { return 1 }

func (b *serverBind) feed(packet []byte, endpoint *endpoint) error {
	b.mu.RLock()
	epoch := b.epoch
	b.mu.RUnlock()
	if epoch == nil {
		return net.ErrClosed
	}
	owned := append([]byte(nil), packet...)
	if len(owned) > 3 {
		clear(owned[1:4])
	}
	select {
	case epoch.packets <- datagram{owned, endpoint}:
		return nil
	case <-epoch.done:
		return net.ErrClosed
	}
}

func (b *serverBind) ParseEndpoint(address string) (conn.Endpoint, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("managed WireGuard endpoint is invalid")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("managed WireGuard endpoint port is invalid")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if b.dns == nil {
			return nil, errors.New("managed WireGuard endpoint resolver is unavailable")
		}
		ips, _, err := b.dns.LookupIP(host, b.dnsOptions)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("managed WireGuard endpoint resolution failed")
		}
		var ok bool
		ip, ok = netip.AddrFromSlice(ips[0])
		if !ok {
			return nil, errors.New("managed WireGuard resolved address is invalid")
		}
	}
	return &endpoint{destination: netip.AddrPortFrom(ip.Unmap(), uint16(port))}, nil
}

func (b *serverBind) Send(packets [][]byte, target conn.Endpoint) error {
	e, ok := target.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	connection := e.connection()
	if connection == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if _, err := connection.Write(packet); err != nil {
			return err
		}
	}
	return nil
}

type endpoint struct {
	destination netip.AddrPort
	mu          sync.RWMutex
	remote      net.Conn
}

func (e *endpoint) connection() net.Conn       { e.mu.RLock(); defer e.mu.RUnlock(); return e.remote }
func (e *endpoint) attach(connection net.Conn) { e.mu.Lock(); e.remote = connection; e.mu.Unlock() }
func (e *endpoint) detach(connection net.Conn) {
	e.mu.Lock()
	if e.remote == connection {
		e.remote = nil
	}
	e.mu.Unlock()
}
func (*endpoint) ClearSrc()             {}
func (e *endpoint) DstIP() netip.Addr   { return e.destination.Addr() }
func (*endpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e *endpoint) DstToString() string { return e.destination.String() }
func (*endpoint) SrcToString() string   { return "" }
func (e *endpoint) DstToBytes() []byte {
	data := append([]byte(nil), e.destination.Addr().AsSlice()...)
	port := e.destination.Port()
	return append(data, byte(port), byte(port>>8))
}
