package xraysocks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	upstream "github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
)

func TestAssociationSourceRequiresDeclaredAuthenticatedTuple(t *testing.T) {
	remote := &net.TCPAddr{IP: net.IPv4(10, 99, 0, 10), Port: 1234}
	for _, test := range []struct {
		name, ip string
		port     uint16
		want     bool
	}{{"explicit", "10.99.0.10", 5555, true}, {"any-address", "0.0.0.0", 5555, true}, {"other-host", "10.99.0.11", 5555, false}, {"wildcard-port", "10.99.0.10", 0, false}} {
		t.Run(test.name, func(t *testing.T) {
			got, err := declaredSource(remote, xnet.ParseAddress(test.ip), xnet.Port(test.port))
			if (err == nil) != test.want {
				t.Fatal("wrong source authorization", err)
			}
			if err == nil && got != netip.MustParseAddrPort("10.99.0.10:5555") {
				t.Fatal(got)
			}
		})
	}
	if _, err := declaredSource(remote, xnet.DomainAddress("localhost"), 5555); err == nil {
		t.Fatal("domain accepted as association source")
	}
}
func TestSOCKSUDPCodecPreservesCompleteDatagramsAndRejectsFragments(t *testing.T) {
	target := xnet.UDPDestination(xnet.ParseAddress("10.99.0.20"), 5353)
	payload := bytes.Repeat([]byte("complete-datagram"), 1000)
	encoded, err := encodePacket(target, payload)
	if err != nil {
		t.Fatal(err)
	}
	got, data, err := decodePacket(encoded)
	if err != nil || got != target || !bytes.Equal(data, payload) {
		t.Fatal("datagram boundary changed", err)
	}
	for _, at := range []int{0, 1, 2} {
		copyPacket := bytes.Clone(encoded)
		copyPacket[at] = 1
		if _, _, err = decodePacket(copyPacket); err == nil {
			t.Fatal("invalid reserved/fragment byte accepted")
		}
	}
	if _, err = encodePacket(target, make([]byte, 65507)); err == nil {
		t.Fatal("UDP envelope overflow accepted")
	}
	if _, _, err = decodePacket([]byte{0, 0, 0, 1, 10}); err == nil {
		t.Fatal("truncated address accepted")
	}
}

type echoDispatcher struct {
	seen chan *session.Inbound
	done chan struct{}
}

func (*echoDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*echoDispatcher) Start() error      { return nil }
func (*echoDispatcher) Close() error      { return nil }
func (*echoDispatcher) Dispatch(context.Context, xnet.Destination) (*transport.Link, error) {
	return nil, errors.New("unexpected Dispatch")
}
func (d *echoDispatcher) DispatchLink(ctx context.Context, _ xnet.Destination, link *transport.Link) error {
	defer close(d.done)
	in := session.InboundFromContext(ctx)
	d.seen <- in
	for {
		packets, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return err
		}
		if err = link.Writer.WriteMultiBuffer(packets); err != nil {
			return err
		}
	}
}

func TestAuthenticatedAssociationDatagramsAndTCPDisconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{ctx: ctx, cancel: cancel, config: &upstream.ServerConfig{AuthType: upstream.AuthType_PASSWORD, UdpEnabled: true, Accounts: map[string]string{"alice": "synthetic-secret"}}, connections: map[net.Conn]struct{}{}, done: make(chan struct{})}
	defer server.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	dispatcher := &echoDispatcher{seen: make(chan *session.Inbound, 1), done: make(chan struct{})}
	processDone := make(chan error, 1)
	bound := session.ContextWithInbound(ctx, &session.Inbound{Tag: "managed-socks", Source: xnet.DestinationFromAddr(accepted.RemoteAddr())})
	go func() { processDone <- server.Process(bound, xnet.Network_TCP, accepted, dispatcher) }()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = client.Write([]byte{5, 1, 2})
	method := make([]byte, 2)
	if _, err = io.ReadFull(client, method); err != nil || !bytes.Equal(method, []byte{5, 2}) {
		t.Fatal(method, err)
	}
	password := []byte("synthetic-secret")
	auth := append([]byte{1, 5}, []byte("alice")...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, password...)
	_, _ = client.Write(auth)
	if _, err = io.ReadFull(client, method); err != nil || !bytes.Equal(method, []byte{1, 0}) {
		t.Fatal(method, err)
	}
	header := buf.New()
	_, _ = header.Write([]byte{5, 3, 0})
	_ = addressParser.WriteAddressPort(header, xnet.ParseAddress("127.0.0.1"), xnet.Port(udp.LocalAddr().(*net.UDPAddr).Port))
	_, _ = client.Write(header.Bytes())
	header.Release()
	var reply [3]byte
	if _, err = io.ReadFull(client, reply[:]); err != nil || reply != [3]byte{5, 0, 0} {
		t.Fatal(reply, err)
	}
	relay, port, err := addressParser.ReadAddressPort(nil, client)
	if err != nil {
		t.Fatal(err)
	}
	target := xnet.UDPDestination(xnet.ParseAddress("10.99.0.20"), 5353)
	payload := bytes.Repeat([]byte("authenticated-association"), 600)
	packet, err := encodePacket(target, payload)
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	intruder, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer intruder.Close()
	forged, _ := encodePacket(target, []byte("wrong-source-port"))
	_, _ = intruder.WriteToUDP(forged, &net.UDPAddr{IP: relay.IP(), Port: int(port)})
	if _, err = udp.WriteToUDP(packet, &net.UDPAddr{IP: relay.IP(), Port: int(port)}); err != nil {
		t.Fatal(err)
	}
	scratch := make([]byte, 65535)
	n, _, err := udp.ReadFromUDP(scratch)
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := decodePacket(scratch[:n])
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatal("large datagram was truncated", err)
	}
	select {
	case in := <-dispatcher.seen:
		if in.User == nil || in.User.Email != "alice" || in.Source.Port != xnet.Port(udp.LocalAddr().(*net.UDPAddr).Port) {
			t.Fatal("lost authenticated tuple/user")
		}
	case <-time.After(time.Second):
		t.Fatal("no authenticated dispatch")
	}
	_ = client.Close()
	select {
	case <-processDone:
	case <-time.After(3 * time.Second):
		t.Fatal("TCP disconnect did not end UDP lifetime")
	}
	select {
	case <-dispatcher.done:
	case <-time.After(time.Second):
		t.Fatal("flow did not join")
	}
}
