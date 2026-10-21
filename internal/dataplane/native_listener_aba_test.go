package dataplane

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// This connection is accepted and completes the SOCKS greeting before any
// dispatchNative receipt exists. A later CONNECT must retain that listener's
// original lifetime, even when the same public runtime tag is installed again.
func TestNativePreDispatchConnectionCannotReviveAfterListenerABA(t *testing.T) {
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	plane, cfg, address := nativeLifetimePlane(t)
	old, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_ = old.SetDeadline(time.Now().Add(time.Second))
	if _, err := old.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(old, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal("old listener did not complete SOCKS greeting", err)
	}
	cfg.Revision++
	cfg.NodeInbound[0].Enabled = false
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	cfg.NodeInbound[0].Enabled = true
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	wire := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	wire = binary.BigEndian.AppendUint16(wire, uint16(number))
	_, _ = old.Write(wire)
	// SOCKS may send its protocol-level success response before the outbound
	// authorization runs. No stale listener request may actually dial origin.
	_ = old.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := io.ReadAll(old); err != nil {
		t.Fatal("old listener was not rejected after its late CONNECT", err)
	}
	_ = origin.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if unexpected, err := origin.AcceptTCP(); err == nil {
		unexpected.Close()
		t.Fatal("old listener's late CONNECT reached the origin after its tag was reused")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
	// A new connection through the replacement listener must remain usable.
	_ = origin.SetDeadline(time.Now().Add(time.Second))
	fresh := dialNativeSOCKSTCP(t, address, origin.Addr().String())
	defer fresh.Close()
	peer, err := origin.AcceptTCP()
	if err != nil {
		t.Fatal("replacement listener did not reach origin", err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(time.Second))
	if _, err := fresh.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	var payload [3]byte
	if _, err := io.ReadFull(peer, payload[:]); err != nil || string(payload[:]) != "new" {
		t.Fatal("fresh listener request did not forward", err)
	}
}
