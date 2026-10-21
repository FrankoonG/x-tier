package vpnbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/vpn"
)

type memoryDevice struct {
	input, output chan []byte
	closed        chan struct{}
	once          sync.Once
}

func newMemoryDevice() *memoryDevice {
	return &memoryDevice{input: make(chan []byte, 4), output: make(chan []byte, 4), closed: make(chan struct{})}
}
func (d *memoryDevice) Name() string { return "owned-vpn" }
func (d *memoryDevice) MTU() int     { return 65535 }
func (d *memoryDevice) Read(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	case packet := <-d.input:
		if len(p) < len(packet) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, packet), nil
	}
}
func (d *memoryDevice) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	case d.output <- bytes.Clone(p):
		return len(p), nil
	}
}
func (d *memoryDevice) Close() error { d.once.Do(func() { close(d.closed) }); return nil }
func testSession() vpn.Session {
	return vpn.Session{ID: "owned-session", UserID: "alice", ServiceID: "vpn", Interface: "owned-vpn", Address: netip.MustParsePrefix("10.99.1.10/32")}
}

type memoryPacket struct {
	packets chan []byte
	closed  chan struct{}
	once    sync.Once
	target  netip.AddrPort
}

func (p *memoryPacket) ReadFrom(out []byte) (int, net.Addr, error) {
	select {
	case <-p.closed:
		return 0, nil, net.ErrClosed
	case b := <-p.packets:
		if len(out) < len(b) {
			return 0, nil, io.ErrShortBuffer
		}
		return copy(out, b), net.UDPAddrFromAddrPort(p.target), nil
	}
}
func (p *memoryPacket) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*net.UDPAddr)
	if !ok || a.AddrPort() != p.target {
		return 0, errors.New("wrong target")
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	case p.packets <- bytes.Clone(b):
		return len(b), nil
	}
}
func (p *memoryPacket) Close() error                   { p.once.Do(func() { close(p.closed) }); return nil }
func (p *memoryPacket) LocalAddr() net.Addr            { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (*memoryPacket) SetDeadline(time.Time) error      { return nil }
func (*memoryPacket) SetReadDeadline(time.Time) error  { return nil }
func (*memoryPacket) SetWriteDeadline(time.Time) error { return nil }

func udpIPv4(source, destination netip.AddrPort, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	p[8] = 64
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	s := source.Addr().As4()
	d := destination.Addr().As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[20:22], source.Port())
	binary.BigEndian.PutUint16(p[22:24], destination.Port())
	binary.BigEndian.PutUint16(p[24:26], uint16(len(payload)+8))
	copy(p[28:], payload)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return p
}
func TestBridgeUDPCompleteDatagramCarriesAuthenticatedSession(t *testing.T) {
	device := newMemoryDevice()
	session := testSession()
	target := netip.MustParseAddrPort("10.99.0.20:5353")
	source := netip.MustParseAddrPort("10.99.1.10:54000")
	payload := bytes.Repeat([]byte("packet-boundary"), 1000)
	var dials atomic.Int32
	bridge, err := New(context.Background(), session, device, Options{MaxFlows: 2, DialStream: func(context.Context, vpn.Session, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("unexpected TCP")
	}, DialPacket: func(_ context.Context, got vpn.Session, to netip.AddrPort) (net.PacketConn, error) {
		if got != session || to != target {
			return nil, errors.New("lost authenticated session")
		}
		dials.Add(1)
		return &memoryPacket{packets: make(chan []byte, 1), closed: make(chan struct{}), target: to}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	device.input <- udpIPv4(source, target, payload)
	select {
	case p := <-device.output:
		if len(p) < 28 || !bytes.Equal(p[28:], payload) || binary.BigEndian.Uint16(p[20:22]) != target.Port() || binary.BigEndian.Uint16(p[22:24]) != source.Port() {
			t.Fatal("datagram truncated or addressing changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no UDP reply")
	}
	if dials.Load() != 1 {
		t.Fatal("wrong flow count")
	}
	done := make(chan struct{})
	go func() { _ = bridge.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("bridge shutdown failed to join packet/flow workers")
	}
}
func TestBridgePacketAdmissionRejectsSpoofingAndUnmeteredTraffic(t *testing.T) {
	allocation := testSession().Address
	source := netip.MustParseAddrPort("10.99.1.10:12345")
	target := netip.MustParseAddrPort("10.99.0.20:53")
	for _, variant := range []string{"valid", "other-user", "icmp", "truncated", "trailing", "bad-header"} {
		t.Run(variant, func(t *testing.T) {
			p := udpIPv4(source, target, []byte("one"))
			switch variant {
			case "other-user":
				p[15] = 11
			case "icmp":
				p[9] = 1
			case "truncated":
				p = p[:len(p)-1]
			case "trailing":
				p = append(p, 0)
			case "bad-header":
				p[0] = 0x41
			}
			_, ok := packetFamily(p, allocation, false)
			if ok != (variant == "valid") {
				t.Fatal("wrong packet admission")
			}
		})
	}
}
func TestBridgeRejectsMismatchedDeviceWithoutTakingOwnership(t *testing.T) {
	d := newMemoryDevice()
	session := testSession()
	session.Interface = "foreign"
	_, err := New(context.Background(), session, d, Options{})
	if err == nil {
		t.Fatal("mismatched device accepted")
	}
	select {
	case <-d.closed:
		t.Fatal("failed constructor took device ownership")
	default:
	}
	_ = d.Close()
}

func TestBridgeSourcePrefixesAreExplicitAndImmutable(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.99.1.10/32"), netip.MustParsePrefix("fd99::10/128")}
	device := newMemoryDevice()
	closer, err := New(context.Background(), testSession(), device, Options{SourcePrefixes: prefixes, DialStream: func(context.Context, vpn.Session, netip.AddrPort) (net.Conn, error) { return nil, net.ErrClosed }, DialPacket: func(context.Context, vpn.Session, netip.AddrPort) (net.PacketConn, error) { return nil, net.ErrClosed }})
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	bridge := closer.(*Bridge)
	prefixes[1] = netip.MustParsePrefix("fd99::11/128")
	if !bridge.allowedSource(netip.MustParseAddr("fd99::10")) || bridge.allowedSource(netip.MustParseAddr("fd99::11")) {
		t.Fatal("caller mutation changed source authority")
	}
	device2 := newMemoryDevice()
	_, err = New(context.Background(), testSession(), device2, Options{SourcePrefixes: []netip.Prefix{netip.MustParsePrefix("10.99.1.0/24"), netip.MustParsePrefix("10.99.1.10/32")}, DialStream: bridge.options.DialStream, DialPacket: bridge.options.DialPacket})
	if err == nil {
		t.Fatal("overlapping source assignments accepted")
	}
	_ = device2.Close()
}
func TestTCPRelayPreservesReplyAfterUploadHalfClose(t *testing.T) {
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	pair := func() (net.Conn, net.Conn) {
		client, e := net.Dial("tcp4", listen.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		server, e := listen.Accept()
		if e != nil {
			t.Fatal(e)
		}
		return client, server
	}
	client, left := pair()
	right, server := pair()
	defer client.Close()
	defer left.Close()
	defer right.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() { relayTCP(left, right); close(done) }()
	if _, err = client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err = client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(server)
	if err != nil || string(request) != "request" {
		t.Fatal(string(request), err)
	}
	if _, err = server.Write([]byte("response after EOF")); err != nil {
		t.Fatal(err)
	}
	_ = server.(*net.TCPConn).CloseWrite()
	reply, err := io.ReadAll(client)
	if err != nil || string(reply) != "response after EOF" {
		t.Fatal(string(reply), err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay failed to finish both directions")
	}
}
