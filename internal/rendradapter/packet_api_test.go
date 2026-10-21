package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// publicPacketPair opens a packet session between two Rendr v2 runtimes that
// use the adapter's own configuration over an in-memory stream carrier, the
// carrier kind every X-Tier lane uses.
func publicPacketPair(t *testing.T) (*rendr.PacketConn, *rendr.PacketConn) {
	t.Helper()
	serverRuntime, err := rendr.NewRuntime(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverRuntime.Close() })
	listener, err := serverRuntime.Listen(rendr.ListenConfig{})
	if err != nil {
		t.Fatal(err)
	}
	clientRuntime, err := rendr.NewRuntime(runtimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientRuntime.Close() })
	peer, err := clientRuntime.NewPeer(rendr.PeerConfig{Carriers: []rendr.Carrier{rendr.StreamCarrier{Name: "packet-api", Dial: func(context.Context) (net.Conn, error) {
		left, right := net.Pipe()
		if err := listener.Handle(right); err != nil {
			_ = left.Close()
			return nil, err
		}
		return left, nil
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *rendr.PacketConn, 1)
	go func() {
		pending, err := listener.AcceptPacket(ctx)
		if err != nil {
			accepted <- nil
			return
		}
		conn, err := pending.Confirm()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()
	client, err := peer.DialPacket(ctx, rendr.DialOptions{Metadata: []byte(packetSessionMetadata)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server := <-accepted
	if server == nil {
		t.Fatal("packet session was not accepted")
	}
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

// The adapter advertises MaxPacketPayload application bytes plus a one-byte
// frame type. The configured Rendr limit must carry exactly that much on a
// stream carrier and refuse one byte more before publication.
func TestPinnedRendrPacketAPICapacityConformance(t *testing.T) {
	client, server := publicPacketPair(t)
	limit := MaxPacketPayload + packetHeader
	if client.MaxPayload() != limit || server.MaxPayload() != limit {
		t.Fatalf("session payload limit client=%d server=%d, want %d", client.MaxPayload(), server.MaxPayload(), limit)
	}
	for _, size := range []int{0, 1, 8192, 12000, limit, limit + 1, 65507, 65508, 1 << 20} {
		payload := bytes.Repeat([]byte{0x39}, size)
		n, err := client.WriteTo(payload, nil)
		if size > limit {
			if !errors.Is(err, rendr.ErrPacketTooLarge) || n != 0 {
				t.Fatalf("size=%d over the limit was accepted n=%d err=%v", size, n, err)
			}
			continue
		}
		if err != nil || n != size {
			t.Fatalf("size=%d write n=%d err=%v", size, n, err)
		}
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, max(size, 1)+1)
		n, peer, err := server.ReadFrom(buffer)
		if err != nil || n != size || peer == nil || !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("size=%d read n=%d peer=%v err=%v", size, n, peer, err)
		}
	}
}
