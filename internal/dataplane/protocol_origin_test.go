package dataplane

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const meshOriginBindAttempts = 16

// TCP and UDP have independent port spaces. Keep the TCP listener while binding
// UDP at the same endpoint, then hand both live sockets to their echo loops.
// Only a real UDP address collision permits a bounded retry; no successful
// reservation is released and rebound by this fixture.
func listenMeshProtocolOrigins(host string, listenTCP func(string, string) (net.Listener, error), listenUDP func(string, string) (net.PacketConn, error)) (net.Listener, net.PacketConn, error) {
	var collision error
	for range meshOriginBindAttempts {
		tcp, err := listenTCP("tcp4", net.JoinHostPort(host, "0"))
		if err != nil {
			return nil, nil, err
		}
		udp, err := listenUDP("udp4", tcp.Addr().String())
		if err == nil {
			return tcp, udp, nil
		}
		if closeErr := tcp.Close(); closeErr != nil {
			return nil, nil, errors.Join(err, closeErr)
		}
		if !errors.Is(err, meshAddressInUse) {
			return nil, nil, err
		}
		collision = err
	}
	return nil, nil, fmt.Errorf("protocol origin: exhausted %d TCP/UDP endpoint reservations: %w", meshOriginBindAttempts, collision)
}

func startMeshProtocolOrigins(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	tcp, udp, err := listenMeshProtocolOrigins(testOriginIPv4(t), net.Listen, net.ListenPacket)
	if err != nil {
		t.Fatal(err)
	}
	var packets atomic.Int64
	var workers sync.WaitGroup
	var mu sync.Mutex
	closing := false
	active := make(map[net.Conn]struct{})
	workers.Add(2)
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
		mu.Lock()
		closing = true
		connections := make([]net.Conn, 0, len(active))
		for conn := range active {
			connections = append(connections, conn)
		}
		mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		workers.Wait()
	})
	go func() {
		defer workers.Done()
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closing {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			active[conn] = struct{}{}
			workers.Add(1)
			mu.Unlock()
			go func() {
				defer workers.Done()
				defer conn.Close()
				defer func() { mu.Lock(); delete(active, conn); mu.Unlock() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		defer workers.Done()
		buffer := make([]byte, 65535)
		for {
			n, address, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			packets.Add(1)
			_, _ = udp.WriteTo(buffer[:n], address)
		}
	}()
	return tcp.Addr().String(), &packets
}

func TestMeshProtocolOriginsRetainBothSocketsAfterRealUDPCollision(t *testing.T) {
	var first net.Listener
	var blocker net.PacketConn
	attempts := 0
	tcp, udp, err := listenMeshProtocolOrigins("127.0.0.1", func(network, address string) (net.Listener, error) {
		listener, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		attempts++
		if attempts == 1 {
			first = listener
			blocker, err = net.ListenPacket("udp4", listener.Addr().String())
			if err != nil {
				_ = listener.Close()
				return nil, err
			}
		}
		return listener, nil
	}, net.ListenPacket)
	if blocker != nil {
		defer blocker.Close()
	}
	if first != nil {
		defer first.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	defer udp.Close()
	if attempts < 2 || tcp.Addr().String() != udp.LocalAddr().String() || tcp.Addr().String() == blocker.LocalAddr().String() {
		t.Fatal("fixture did not abandon the TCP-only endpoint after its UDP collision")
	}
	_ = first.(*net.TCPListener).SetDeadline(time.Now())
	if _, err := first.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("colliding attempt retained its TCP listener", err)
	}
	if other, err := net.Listen("tcp4", tcp.Addr().String()); err == nil {
		other.Close()
		t.Fatal("successful TCP reservation was released before ownership transfer")
	}
	if other, err := net.ListenPacket("udp4", udp.LocalAddr().String()); err == nil {
		other.Close()
		t.Fatal("successful UDP reservation was released before ownership transfer")
	}
}

func TestMeshProtocolOriginRetriesAreBoundedAndSpecific(t *testing.T) {
	for _, collision := range []bool{false, true} {
		t.Run(fmt.Sprint(collision), func(t *testing.T) {
			var listeners []net.Listener
			failure := error(io.ErrClosedPipe)
			if collision {
				failure = &net.OpError{Op: "listen", Net: "udp4", Err: meshAddressInUse}
			}
			tcp, udp, err := listenMeshProtocolOrigins("127.0.0.1", func(network, address string) (net.Listener, error) {
				listener, err := net.Listen(network, address)
				if err == nil {
					listeners = append(listeners, listener)
				}
				return listener, err
			}, func(string, string) (net.PacketConn, error) { return nil, failure })
			for _, listener := range listeners {
				defer listener.Close()
			}
			want := 1
			if collision {
				want = meshOriginBindAttempts
			}
			if tcp != nil || udp != nil || !errors.Is(err, failure) || len(listeners) != want {
				t.Fatal("origin retry hid a non-collision error or exceeded its bound", len(listeners), err)
			}
			for _, listener := range listeners {
				_ = listener.(*net.TCPListener).SetDeadline(time.Now())
				if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
					t.Fatal("failed reservation leaked its TCP socket", err)
				}
			}
		})
	}
}

func TestMeshProtocolOriginsServeTCPAndUDPOnTheOwnedEndpoint(t *testing.T) {
	address, packets := startMeshProtocolOrigins(t)
	for _, network := range []string{"tcp4", "udp4"} {
		conn, err := net.DialTimeout(network, address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("owned")); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		var echo [5]byte
		_, err = io.ReadFull(conn, echo[:])
		conn.Close()
		if err != nil || string(echo[:]) != "owned" {
			t.Fatal("owned origin socket did not serve its echo", network, err)
		}
	}
	if packets.Load() != 1 {
		t.Fatal("UDP origin did not retain its direct-packet counter")
	}
}
