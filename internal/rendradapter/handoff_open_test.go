package rendradapter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/settings"
)

func testExitNode(t *testing.T, seed byte) identity.NodeID {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	id, err := identity.NewNodeID(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestExitHopLimitMatchesPathHops(t *testing.T) {
	if MaxExitHops != settings.HardMaxPathHops {
		t.Fatalf("MaxExitHops = %d, want settings.HardMaxPathHops %d", MaxExitHops, settings.HardMaxPathHops)
	}
}

// The business OPEN carries the hand-off sequence of 13 §8.2 after the host;
// an OPEN without one is byte for byte the format before it.
func TestOpenCarriesHandoffSequence(t *testing.T) {
	p1, p2 := testExitNode(t, 1), testExitNode(t, 2)
	for _, target := range []Destination{
		{Host: "origin.example", Port: 443},
		{Host: "198.51.100.7", Port: 80, Exit: []identity.NodeID{p1}},
		{Host: "origin.example", Port: 8443, Exit: []identity.NodeID{p2, p1}},
	} {
		var wire bytes.Buffer
		if err := writeOpen(&wire, target); err != nil {
			t.Fatal(err)
		}
		if !target.Handoff() && wire.Len() != 12+len(target.Host) {
			t.Fatalf("OPEN without a hand-off grew to %d bytes", wire.Len())
		}
		got, err := readOpen(bytes.NewReader(wire.Bytes()))
		if err != nil {
			t.Fatalf("readOpen(%v): %v", target, err)
		}
		if !reflect.DeepEqual(got, target) {
			t.Fatalf("readOpen = %#v, want %#v", got, target)
		}

		packet := encodePacketOpen(target)
		decoded, err := decodePacketOpen(packet)
		if err != nil {
			t.Fatalf("decodePacketOpen(%v): %v", target, err)
		}
		if !reflect.DeepEqual(decoded, target) {
			t.Fatalf("decodePacketOpen = %#v, want %#v", decoded, target)
		}
		if len(packet) > maxPacketOpen {
			t.Fatalf("packet OPEN of %d bytes exceeds maxPacketOpen %d", len(packet), maxPacketOpen)
		}
	}
}

func TestOpenRefusesMalformedHandoff(t *testing.T) {
	p1 := testExitNode(t, 1)
	valid := Destination{Host: "origin.example", Port: 443, Exit: []identity.NodeID{p1}}
	var wire bytes.Buffer
	if err := writeOpen(&wire, valid); err != nil {
		t.Fatal(err)
	}
	good := wire.Bytes()
	hostEnd := 12 + len(valid.Host)
	mutate := func(edit func([]byte) []byte) []byte {
		return edit(append([]byte(nil), good...))
	}
	cases := map[string][]byte{
		"unknown flag": mutate(func(b []byte) []byte { b[6] |= 2; return b }),
		"flag without sequence": mutate(func(b []byte) []byte {
			return b[:hostEnd]
		}),
		"empty sequence": mutate(func(b []byte) []byte { b[hostEnd] = 0; return b[:hostEnd+1] }),
		"too many nodes": mutate(func(b []byte) []byte { b[hostEnd] = MaxExitHops + 1; return b }),
		"truncated node": mutate(func(b []byte) []byte { return b[:len(b)-3] }),
		"node not canonical": mutate(func(b []byte) []byte {
			b[len(b)-1] ^= 0x20
			return b
		}),
	}
	for name, frame := range cases {
		if _, err := readOpen(bytes.NewReader(frame)); err == nil {
			t.Errorf("%s: readOpen accepted the OPEN", name)
		}
	}
	for name, target := range map[string]Destination{
		"repeated node": {Host: "origin.example", Port: 443, Exit: []identity.NodeID{p1, p1}},
		"not a NodeID":  {Host: "origin.example", Port: 443, Exit: []identity.NodeID{"node-1"}},
		"too long":      {Host: "origin.example", Port: 443, Exit: make([]identity.NodeID, MaxExitHops+1)},
	} {
		if err := writeOpen(&bytes.Buffer{}, target); err == nil {
			t.Errorf("%s: writeOpen accepted the destination", name)
		}
	}

	packet := encodePacketOpen(valid)
	for name, frame := range map[string][]byte{
		"trailing byte":   append(append([]byte(nil), packet...), 0),
		"truncated":       packet[:len(packet)-1],
		"empty sequence":  append(append([]byte(nil), packet[:9+len(valid.Host)]...), 0),
		"host past frame": binary.BigEndian.AppendUint16(append([]byte(nil), packet[:7]...), 0x0fff),
	} {
		if _, err := decodePacketOpen(frame); err == nil {
			t.Errorf("packet %s: decodePacketOpen accepted the OPEN", name)
		}
	}
}

// Through a real pair of runtimes the terminal's egress dialer gets the
// hand-off sequence the dialer named. A dialer error wrapping ErrRefused
// resets the session unanswered; any other error is answered, which
// TerminalAnswered tells apart.
func TestHandoffReachesTheTerminalAndARefusalIsUnanswered(t *testing.T) {
	p1 := testExitNode(t, 1)
	server := newTestRuntime(t)
	client := newTestRuntime(t)
	refuse := make(chan bool, 4)
	seen := make(chan []identity.NodeID, 4)
	wireRuntimes(t, client, server, func(_ context.Context, request EgressRequest) (net.Conn, error) {
		seen <- request.Destination.Exit
		if <-refuse {
			return nil, fmt.Errorf("hand-off rules: %w", ErrRefused)
		}
		return nil, errors.New("onward leg unavailable")
	})
	target := Destination{Host: "origin.example", Port: 443, Exit: []identity.NodeID{p1}}

	refuse <- false
	_, err := client.Dial(context.Background(), "peer-b", target)
	if got := <-seen; !reflect.DeepEqual(got, target.Exit) {
		t.Fatalf("terminal saw exit %v, want %v", got, target.Exit)
	}
	if err == nil || !TerminalAnswered(err) {
		t.Fatalf("an unavailable hand-off: err %v, want answered", err)
	}

	refuse <- true
	_, err = client.Dial(context.Background(), "peer-b", target)
	<-seen
	if err == nil || TerminalAnswered(err) {
		t.Fatalf("a refused hand-off: err %v, want unanswered", err)
	}
}
