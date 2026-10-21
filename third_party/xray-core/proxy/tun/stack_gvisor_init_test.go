package tun

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type initializationEndpoint struct {
	*channel.Endpoint
	onAttach func()
	attached chan struct{}
	once     sync.Once
	closed   atomic.Bool
}

func (endpoint *initializationEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher != nil && endpoint.onAttach != nil {
		endpoint.onAttach()
	}
	endpoint.Endpoint.Attach(dispatcher)
	if dispatcher != nil {
		endpoint.once.Do(func() { close(endpoint.attached) })
	}
}

func (endpoint *initializationEndpoint) Close() {
	endpoint.closed.Store(true)
	endpoint.Endpoint.Close()
}

type initializationTun struct {
	endpoint    stack.LinkEndpoint
	endpointErr error
	closed      atomic.Int32
}

func (*initializationTun) Start() error          { return nil }
func (device *initializationTun) Close() error   { device.closed.Add(1); return nil }
func (*initializationTun) Name() (string, error) { return "initialization-test", nil }
func (*initializationTun) Index() (int, error)   { return 1, nil }
func (device *initializationTun) newEndpoint() (stack.LinkEndpoint, error) {
	return device.endpoint, device.endpointErr
}

// The injector is already running before Start and begins delivering packets
// at Attach, not after Start returns. The attachment assertion deterministically
// catches the previous order even when the race detector's scheduling differs.
func TestStackPublishesInitializationBeforeConcurrentPacketDelivery(t *testing.T) {
	endpoint := &initializationEndpoint{Endpoint: channel.New(64, 1500, ""), attached: make(chan struct{})}
	device := &initializationTun{endpoint: endpoint}
	s := &stackGVisor{ctx: context.Background(), tun: device, handler: &Handler{}}
	var unpublished atomic.Bool
	endpoint.onAttach = func() {
		if s.stack == nil || s.endpoint != endpoint {
			unpublished.Store(true)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	injected := make(chan struct{})
	go func() {
		defer close(injected)
		select {
		case <-endpoint.attached:
		case <-ctx.Done():
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			packet := initializationICMPEcho()
			endpoint.InjectInbound(header.IPv4ProtocolNumber, packet)
			packet.DecRef()
			runtime.Gosched()
		}
	}()
	if err := s.Start(); err != nil {
		cancel()
		<-injected
		t.Fatal(err)
	}
	defer func() { cancel(); <-injected; _ = s.Close(); s.stack.Wait(); endpoint.Close() }()
	if unpublished.Load() {
		t.Fatal("packet source attached before stack callback state was published")
	}
	if !s.stack.CheckNIC(defaultNIC) {
		t.Fatal("initialized NIC was not enabled")
	}
	packet := endpoint.ReadContext(ctx)
	if packet == nil {
		t.Fatal("concurrent ICMP ingress did not reach the initialized stack")
	}
	defer packet.DecRef()
	view := packet.ToView()
	defer view.Release()
	data := view.AsSlice()
	if len(data) < header.IPv4MinimumSize+header.ICMPv4MinimumSize || data[header.IPv4MinimumSize] != byte(header.ICMPv4EchoReply) {
		t.Fatal("initialized stack did not return the expected ICMP echo reply")
	}
}

func TestStackEndpointFailureLeavesNoPublishedStack(t *testing.T) {
	want := errors.New("endpoint initialization failed")
	device := &initializationTun{endpointErr: want}
	s := &stackGVisor{ctx: context.Background(), tun: device, handler: &Handler{}}
	if err := s.Start(); !errors.Is(err, want) {
		t.Fatalf("Start error=%v", err)
	}
	if s.stack != nil || s.endpoint != nil {
		t.Fatal("failed initialization retained a partial stack")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if device.closed.Load() != 0 {
		t.Fatal("stack closed the TUN that Handler.Init still owns")
	}
}

func initializationICMPEcho() *stack.PacketBuffer {
	message := make([]byte, header.ICMPv4MinimumSize+4)
	icmp := header.ICMPv4(message)
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetIdent(7)
	icmp.SetSequence(1)
	icmp.SetChecksum(^checksum.Checksum(message, 0))
	data := make([]byte, header.IPv4MinimumSize+len(message))
	copy(data[header.IPv4MinimumSize:], message)
	ip := header.IPv4(data)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(data)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber), SrcAddr: tcpip.AddrFrom4([4]byte{10, 99, 1, 1}), DstAddr: tcpip.AddrFrom4([4]byte{10, 99, 1, 2})})
	ip.SetChecksum(^ip.CalculateChecksum())
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
}
