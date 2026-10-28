package rendradapter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// oversizeReply is the reply the origin of oversizePair sends above the
// mesh limit, before the reply that follows it.
const oversizeReply = 40000

// oversizePair wires a client and a terminal runtime to a UDP origin that
// echoes, except that it answers "big" with an oversizeReply-byte datagram
// and then "after".
func oversizePair(t *testing.T) (client, server *Runtime, packet net.PacketConn, origin net.Addr) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		payload := make([]byte, 65535)
		for {
			n, peer, err := socket.ReadFrom(payload)
			if err != nil {
				return
			}
			if string(payload[:n]) == "big" {
				_, _ = socket.WriteTo(bytes.Repeat([]byte{0x42}, oversizeReply), peer)
				_, _ = socket.WriteTo([]byte("after"), peer)
				continue
			}
			_, _ = socket.WriteTo(payload[:n], peer)
		}
	}()
	server, client = newTestRuntime(t), newTestRuntime(t)
	wireRuntimes(t, client, server, func(context.Context, EgressRequest) (net.Conn, error) { return nil, errors.New("no TCP") })
	if err := server.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", request.Destination.Address())
	}); err != nil {
		t.Fatal(err)
	}
	// The session lives as long as its dial context.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	packet, err = client.DialPacket(ctx, "peer", destinationFromAddr(t, socket.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	if err := packet.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client, server, packet, socket.LocalAddr()
}

func roundTrip(t *testing.T, packet net.PacketConn, payload string) {
	t.Helper()
	if _, err := packet.WriteTo([]byte(payload), nil); err != nil {
		t.Fatalf("write %q: %v", payload, err)
	}
	response := make([]byte, MaxPacketPayload+1)
	n, _, err := packet.ReadFrom(response)
	if err != nil || string(response[:n]) != payload {
		t.Fatalf("round trip of %q returned %d bytes %q, err %v", payload, n, response[:min(n, 16)], err)
	}
}

// onlyFlow returns the one flow runtime reports in direction.
func onlyFlow(t *testing.T, runtime *Runtime, direction string) ObservedFlow {
	t.Helper()
	var found []ObservedFlow
	for _, flow := range runtime.Flows() {
		if flow.Direction == direction {
			found = append(found, flow)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s flows, want 1: %+v", len(found), direction, found)
	}
	return found[0]
}

func flowDrops(flow ObservedFlow) (upload, download uint64, ok bool) {
	if flow.PacketsDroppedOversizeUpload == nil || flow.PacketsDroppedOversizeDownload == nil {
		return 0, 0, false
	}
	return *flow.PacketsDroppedOversizeUpload, *flow.PacketsDroppedOversizeDownload, true
}

// A destination's reply above MaxPacketPayload is dropped whole at the
// terminal and counted, never split (13 §9.6): the session carries on, the
// reply behind it still arrives, and the drop shows on the terminal's
// runtime and on its accepted flow, as a download.
func TestTerminalDropsAndCountsAnOversizedReply(t *testing.T) {
	client, server, packet, _ := oversizePair(t)
	roundTrip(t, packet, "before")
	if _, err := packet.WriteTo([]byte("big"), nil); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, MaxPacketPayload+1)
	n, _, err := packet.ReadFrom(response)
	if err != nil || string(response[:n]) != "after" {
		t.Fatalf("after the oversized reply the client read %d bytes, err %v; want only %q", n, err, "after")
	}
	roundTrip(t, packet, "still")
	status := waitRuntimeStatus(t, server, func(status RuntimeStatus) bool { return status.PacketsDroppedOversizeDownload == 1 })
	if status.PacketsDroppedOversizeUpload != 0 || status.ActiveAccepted != 1 || status.TotalAccepted != 1 {
		t.Fatalf("terminal status after the drop: %+v; want one download drop and the one session still accepted", status)
	}
	if up, down, ok := flowDrops(onlyFlow(t, server, "accepted")); !ok || up != 0 || down != 1 {
		t.Fatalf("the accepted flow reports drops %d/%d (present %v), want 0 upload, 1 download", up, down, ok)
	}
	if status := client.Status(); status.PacketsDroppedOversizeUpload != 0 || status.PacketsDroppedOversizeDownload != 0 ||
		status.TotalClient != 1 || status.ActiveClient != 1 {
		t.Fatalf("client status: %+v; want no drops and the one session still open", status)
	}
}

// A user's datagram the inbound bridge drops for exceeding the limit is
// counted on the session it was meant for and on the runtime, as an upload;
// one dropped before any session is counted on the runtime alone. The
// session carries on (13 §9.6).
func TestPacketSessionCountsAnOversizedUpload(t *testing.T) {
	client, server, packet, _ := oversizePair(t)
	dropper, ok := packet.(interface{ DropOversizedPacket() bool })
	if !ok {
		t.Fatalf("%T cannot count a dropped datagram", packet)
	}
	if !dropper.DropOversizedPacket() {
		t.Fatal("the session did not count the dropped datagram")
	}
	client.DropOversizedPacket()
	roundTrip(t, packet, "after")
	if status := client.Status(); status.PacketsDroppedOversizeUpload != 2 || status.PacketsDroppedOversizeDownload != 0 || status.TotalClient != 1 {
		t.Fatalf("client status: %+v; want 2 upload drops on one session", status)
	}
	if up, down, ok := flowDrops(onlyFlow(t, client, "client")); !ok || up != 1 || down != 0 {
		t.Fatalf("the client flow reports drops %d/%d (present %v), want 1 upload, 0 download", up, down, ok)
	}
	if status := server.Status(); status.PacketsDroppedOversizeUpload != 0 || status.PacketsDroppedOversizeDownload != 0 {
		t.Fatalf("terminal status: %+v; want no drops", status)
	}
}
