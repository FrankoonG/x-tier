package xraywg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	upstream "github.com/xtls/xray-core/proxy/wireguard"
	"golang.zx2c4.com/wireguard/conn"
)

func testDeviceConfig(t *testing.T) *upstream.DeviceConfig {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &upstream.DeviceConfig{SecretKey: hex.EncodeToString(key.Bytes()), Endpoint: []string{"10.99.0.1/32"}, Mtu: 1420, NumWorkers: 1}
}

func testServer(t *testing.T, tag string) *Server {
	t.Helper()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
	instance, err := core.NewWithContext(ctx, &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	config, err := Wrap(testDeviceConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	object, err := core.CreateObject(instance, config)
	if err != nil {
		t.Fatal(err)
	}
	server, ok := object.(*Server)
	if !ok {
		t.Fatal("managed protobuf did not create owned server")
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func TestManagedConfigDoesNotReplaceUpstreamRegistry(t *testing.T) {
	config := testDeviceConfig(t)
	envelope, err := Wrap(config)
	if err != nil {
		t.Fatal(err)
	}
	if serial.GetMessageType(envelope) == serial.GetMessageType(config) {
		t.Fatal("managed envelope shadows upstream configuration")
	}
	config.IsClient = true
	if _, err := Wrap(config); err == nil {
		t.Fatal("outbound client was captured by managed server")
	}
	config.IsClient = false
	config.Mtu = MaxMTU
	if _, err := Wrap(config); err != nil {
		t.Fatal("maximum safe MTU rejected")
	}
	config.Mtu = MaxMTU + 1
	if _, err := Wrap(config); err == nil {
		t.Fatal("MTU exceeding pinned receiver capacity accepted")
	}
}

type signaledPacketConn struct {
	net.Conn
	readStarted chan struct{}
	once        sync.Once
}

func (c *signaledPacketConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.readStarted) })
	return c.Conn.Read(p)
}
func (*signaledPacketConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func TestCanceledPacketContextReleasesTaskWithoutClosingServer(t *testing.T) {
	s := testServer(t, "cancel-test")
	left, right := net.Pipe()
	defer right.Close()
	connection := &signaledPacketConn{Conn: left, readStarted: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- s.Process(ctx, xnet.Network_UDP, connection, nil) }()
	select {
	case <-connection.readStarted:
	case <-time.After(time.Second):
		t.Fatal("packet read did not start")
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("canceled read returned success")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled UDP endpoint waited for server shutdown")
	}
	s.mu.Lock()
	remaining, closing := len(s.packets), s.closing
	s.mu.Unlock()
	if remaining != 0 || closing {
		t.Fatal("request cancellation leaked a task or closed the server")
	}
}

func TestServerCloseDrainsDeviceAndOwnedStack(t *testing.T) {
	s := testServer(t, "close-test")
	left, right := net.Pipe()
	defer right.Close()
	connection := &signaledPacketConn{Conn: left, readStarted: make(chan struct{})}
	finished := make(chan error, 1)
	go func() { finished <- s.Process(context.Background(), xnet.Network_UDP, connection, nil) }()
	<-connection.readStarted
	closed := make(chan error, 2)
	go func() { closed <- s.Close() }()
	go func() { closed <- s.Close() }()
	for range 2 {
		select {
		case err := <-closed:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("managed server close did not complete")
		}
	}
	select {
	case <-finished:
	default:
		t.Fatal("packet task outlived completed server close")
	}
	select {
	case <-s.device.Wait():
	default:
		t.Fatal("device outlived server close")
	}
	select {
	case <-s.tun.closed:
	default:
		t.Fatal("userspace TUN outlived server close")
	}
	if s.beginTask() {
		s.finishForwardTask()
		t.Fatal("closed server admitted new forwarding task")
	}
}

func TestPendingForwardersCountTowardsCapacity(t *testing.T) {
	s := &Server{}
	for range maxFlows {
		if !s.beginTask() {
			t.Fatal("admission ended below capacity")
		}
	}
	if s.beginTask() {
		s.finishForwardTask()
		t.Fatal("pending endpoint creation bypassed capacity")
	}
	for range maxFlows {
		s.finishForwardTask()
	}
	if !s.beginTask() {
		t.Fatal("completed forwarder did not release admission")
	}
	s.finishForwardTask()
}

func TestBindConcurrentEndpointAccessAndEpochShutdown(t *testing.T) {
	b := &serverBind{workers: 1}
	functions, _, err := b.Open(1337)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(1337); err == nil {
		t.Fatal("second bind open accepted")
	}
	parsed, err := b.ParseEndpoint("127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	e := parsed.(*endpoint)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	readDone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, right); close(readDone) }()
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		for range 1000 {
			e.attach(left)
			e.detach(left)
		}
	}()
	go func() {
		defer group.Done()
		for range 1000 {
			_ = b.Send([][]byte{{1, 2, 3}}, e)
		}
	}()
	group.Wait()
	_ = left.Close()
	<-readDone
	received := make(chan error, 1)
	go func() {
		_, err := functions[0]([][]byte{make([]byte, 65535)}, make([]int, 1), make([]conn.Endpoint, 1))
		received <- err
	}()
	_ = b.Close()
	_ = b.Close()
	select {
	case err := <-received:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal("closed bind reader did not stop")
		}
	case <-time.After(time.Second):
		t.Fatal("bind receive epoch leaked")
	}
	if err := b.feed([]byte{1}, e); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed bind accepted a packet")
	}
}

func TestUDPReaderPreservesLargeReassembledPacket(t *testing.T) {
	payload := bytes.Repeat([]byte{0x39}, 12000)
	reader := &datagramReader{reader: bytes.NewReader(payload)}
	packets, err := reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(packets)
	if len(packets) != 1 || !bytes.Equal(packets[0].Bytes(), payload) {
		t.Fatal("reassembled UDP packet was truncated or split")
	}
}
