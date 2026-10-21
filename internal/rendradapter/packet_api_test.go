package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/rendr"
)

func publicPacketPair(t *testing.T) (rendr.PacketConn, rendr.PacketConn) {
	t.Helper()
	serverRuntime, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := serverRuntime.Listen(rendr.ListenConfig{Streams: []rendr.StreamSource{{Name: "packet-api", Carrier: rendr.CarrierTCP, Listener: raw}}})
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	clientRuntime, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := clientRuntime.RegisterStreamFactory("packet-api", rendr.StreamFactory{Carrier: rendr.CarrierTCP, Dial: func(ctx context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := clientRuntime.DialPacket(ctx, rendr.SessionConfig{Root: rendr.Path("packet", rendr.PathSpec{Transport: "packet-api", Address: raw.Addr().String()})})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.AcceptPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

func TestPinnedRendrPacketAPICapacityConformance(t *testing.T) {
	client, server := publicPacketPair(t)
	for _, size := range []int{0, 1, 8192, 12000, 32768, 65508, 65536, 131072, 1 << 20} {
		payload := bytes.Repeat([]byte{0x39}, size)
		_ = client.SetWriteDeadline(time.Now().Add(time.Second))
		n, err := client.WriteTo(payload, nil)
		if errors.Is(err, rendr.ErrPacketTooLarge) {
			t.Logf("size=%d rejected before publication n=%d", size, n)
			if n != 0 {
				t.Fatal("oversize packet partially published")
			}
			continue
		}
		if err != nil || n != size {
			t.Fatalf("size=%d write n=%d err=%v", size, n, err)
		}
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, max(size, 1)+1)
		n, peer, err := server.ReadFrom(buffer)
		if err != nil || n != size || peer == nil || !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("size=%d read n=%d peer=%v err=%v", size, n, peer, err)
		}
		t.Logf("size=%d preserved atomically", size)
	}
	low, high := 32768, 65508
	for low+1 < high {
		size := (low + high) / 2
		payload := bytes.Repeat([]byte{0x71}, size)
		n, err := client.WriteTo(payload, nil)
		if errors.Is(err, rendr.ErrPacketTooLarge) {
			if n != 0 {
				t.Fatal("oversize publication was partial")
			}
			high = size
			continue
		}
		if err != nil || n != size {
			t.Fatalf("capacity probe write failed n=%d err=%v", n, err)
		}
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, size)
		n, _, err = server.ReadFrom(buffer)
		if err != nil || n != size || !bytes.Equal(buffer, payload) {
			t.Fatal("capacity probe changed a datagram")
		}
		low = size
	}
	t.Logf("maximum atomic application datagram on pinned generic stream factory = %d bytes; first refusal = %d", low, high)
	if low != MaxPacketPayload+1 || high != MaxPacketPayload+2 {
		t.Fatal("pinned packet capacity changed; requalify the mesh payload limit")
	}
}
