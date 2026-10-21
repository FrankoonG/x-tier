package dataplane

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

const (
	meshListenerPortFirst       = 20000
	meshListenerPortCount       = 10000
	meshListenerReserveAttempts = 128
	meshListenerInstallAttempts = 8
)

// Unlike a TCP :0 probe, these ports avoid the usual Linux ephemeral range.
// Both protocols are still bound and checked: host-specific ranges and other
// processes can overlap. Each successful choice remains allocated to this test
// until cleanup even after releasing its sockets for Xray's own bind.
var meshListenerAllocations = struct {
	sync.Mutex
	ports map[int]bool
}{ports: make(map[int]bool)}

type meshListenerReservation struct {
	address  string
	tcp      net.Listener
	udp      net.PacketConn
	once     sync.Once
	closeErr error
}

func (r *meshListenerReservation) releaseSockets() error {
	r.once.Do(func() { r.closeErr = errors.Join(r.tcp.Close(), r.udp.Close()) })
	return r.closeErr
}

func reserveMeshProtocolListener(t *testing.T) (*meshListenerReservation, error) {
	t.Helper()
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	start := int(binary.BigEndian.Uint32(random[:]) % meshListenerPortCount)
	var collision error
	for attempt := range meshListenerReserveAttempts {
		port := meshListenerPortFirst + (start+attempt)%meshListenerPortCount
		meshListenerAllocations.Lock()
		if meshListenerAllocations.ports[port] {
			meshListenerAllocations.Unlock()
			continue
		}
		meshListenerAllocations.ports[port] = true
		meshListenerAllocations.Unlock()
		releaseAllocation := func() {
			meshListenerAllocations.Lock()
			delete(meshListenerAllocations.ports, port)
			meshListenerAllocations.Unlock()
		}
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tcp, err := net.Listen("tcp4", address)
		if err != nil {
			releaseAllocation()
			if errors.Is(err, meshAddressInUse) {
				collision = err
				continue
			}
			return nil, err
		}
		udp, err := net.ListenPacket("udp4", address)
		if err != nil {
			closeErr := tcp.Close()
			releaseAllocation()
			if closeErr != nil {
				return nil, errors.Join(err, closeErr)
			}
			if errors.Is(err, meshAddressInUse) {
				collision = err
				continue
			}
			return nil, err
		}
		reservation := &meshListenerReservation{address: address, tcp: tcp, udp: udp}
		t.Cleanup(func() {
			if err := reservation.releaseSockets(); err != nil {
				t.Error(err)
			}
			releaseAllocation()
		})
		return reservation, nil
	}
	return nil, fmt.Errorf("protocol listener: exhausted %d paired reservations: %w", meshListenerReserveAttempts, errors.Join(meshAddressInUse, collision))
}

// A retry may only repair an address collision at one of the endpoints that
// this invocation attempted to install. Joined rollback/cleanup failures and
// collisions on an unchanged listener must propagate without retrying.
func meshListenerInstallCollision(err error, addresses []string) bool {
	var visit func(error, bool) bool
	visit = func(err error, owned bool) bool {
		if err == nil {
			return false
		}
		if operation, ok := err.(*net.OpError); ok {
			if operation.Op != "listen" || operation.Addr == nil || !slices.Contains(addresses, operation.Addr.String()) {
				return false
			}
			owned = true
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			children := joined.Unwrap()
			if len(children) == 0 {
				return false
			}
			for _, child := range children {
				if !visit(child, owned) {
					return false
				}
			}
			return true
		}
		if wrapped, ok := err.(interface{ Unwrap() error }); ok && wrapped.Unwrap() != nil {
			return visit(wrapped.Unwrap(), owned)
		}
		return owned && errors.Is(err, meshAddressInUse)
	}
	return visit(err, false)
}

func installMeshProtocolListeners(t *testing.T, count int, install func([]string) error) ([]string, error) {
	t.Helper()
	if count < 1 || count > 3 || install == nil {
		return nil, errors.New("protocol listener: invalid installation fixture")
	}
	var collisions []error
	for attempt := range meshListenerInstallAttempts {
		reservations := make([]*meshListenerReservation, 0, count)
		addresses := make([]string, 0, count)
		for range count {
			reservation, err := reserveMeshProtocolListener(t)
			if err != nil {
				for _, prior := range reservations {
					err = errors.Join(err, prior.releaseSockets())
				}
				return nil, errors.Join(append(collisions, err)...)
			}
			reservations = append(reservations, reservation)
			addresses = append(addresses, reservation.address)
		}
		var releaseErr error
		for _, reservation := range reservations {
			releaseErr = errors.Join(releaseErr, reservation.releaseSockets())
		}
		if releaseErr != nil {
			return nil, errors.Join(append(collisions, releaseErr)...)
		}
		err := install(addresses)
		if err == nil {
			return addresses, nil
		}
		if !meshListenerInstallCollision(err, addresses) {
			return nil, errors.Join(append(collisions, err)...)
		}
		collisions = append(collisions, err)
		t.Logf("native listener install collision on attempt %d/%d: %v", attempt+1, meshListenerInstallAttempts, err)
	}
	return nil, fmt.Errorf("protocol listener: exhausted %d installation attempts: %w", meshListenerInstallAttempts, errors.Join(collisions...))
}

func TestMeshListenerReservationOwnsBothProtocolsAndRetainsAllocation(t *testing.T) {
	first, err := reserveMeshProtocolListener(t)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := net.Listen("tcp4", first.address); err == nil {
		other.Close()
		t.Fatal("reserved TCP endpoint was available")
	}
	if other, err := net.ListenPacket("udp4", first.address); err == nil {
		other.Close()
		t.Fatal("reserved UDP endpoint was available")
	}
	if err := first.releaseSockets(); err != nil {
		t.Fatal(err)
	}
	_, portString, _ := net.SplitHostPort(first.address)
	port, _ := strconv.Atoi(portString)
	meshListenerAllocations.Lock()
	owned := meshListenerAllocations.ports[port]
	meshListenerAllocations.Unlock()
	if !owned {
		t.Fatal("installation handoff released the test's allocation identity")
	}
	second, err := reserveMeshProtocolListener(t)
	if err != nil {
		t.Fatal(err)
	}
	if second.address == first.address {
		t.Fatal("a live test allocation was reused")
	}
}

func TestMeshListenerInstallRetriesOnlyItsOwnBindCollisions(t *testing.T) {
	for _, scenario := range []string{"bounded-collision", "ordinary-error", "collision-plus-rollback", "unrelated-listener"} {
		t.Run(scenario, func(t *testing.T) {
			attempts := 0
			var observed error
			_, err := installMeshProtocolListeners(t, 1, func(addresses []string) error {
				attempts++
				address, _ := net.ResolveUDPAddr("udp4", addresses[0])
				collision := &net.OpError{Op: "listen", Net: "udp4", Addr: address, Err: meshAddressInUse}
				switch scenario {
				case "bounded-collision":
					observed = fmt.Errorf("install: %w", collision)
				case "ordinary-error":
					observed = io.ErrUnexpectedEOF
				case "collision-plus-rollback":
					observed = errors.Join(collision, io.ErrClosedPipe)
				case "unrelated-listener":
					collision.Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
					observed = collision
				}
				return observed
			})
			want := 1
			if scenario == "bounded-collision" {
				want = meshListenerInstallAttempts
			}
			if attempts != want || !errors.Is(err, observed) {
				t.Fatal("listener retry swallowed a real failure or exceeded its bound", attempts, err)
			}
		})
	}
}

func TestMeshListenerRealUDPCollisionRetriesStartAndApply(t *testing.T) {
	for _, stage := range []string{"start", "replace"} {
		t.Run(stage, func(t *testing.T) {
			origin := startEchoOrigin(t)
			cfg := configstore.DefaultConfig()
			first := meshProtocolConfig(t, "dokodemo-door", "first", "127.0.0.1:1", origin, nil)
			first.inbound.ExitPeer = ""
			second := meshProtocolConfig(t, "dokodemo-door", "stable", "127.0.0.1:1", origin, nil)
			second.inbound.ExitPeer = ""
			var plane *Plane
			t.Cleanup(func() {
				if plane != nil {
					closePlane(t, plane)
				}
			})
			if stage == "replace" {
				_, err := installMeshProtocolListeners(t, 2, func(addresses []string) error {
					first.inbound.Listen, second.inbound.Listen = addresses[0], addresses[1]
					cfg.NodeInbound = []configstore.InboundConfig{first.inbound, second.inbound}
					var err error
					plane, err = Start(context.Background(), cfg)
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				stable, err := net.DialTimeout("tcp", second.inbound.Listen, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				assertConnEcho(t, stable, []byte("before-install-collision"))
				_ = stable.Close()
				cfg.Revision++
			}
			var blocker net.PacketConn
			t.Cleanup(func() {
				if blocker != nil {
					blocker.Close()
				}
			})
			attempts := 0
			var failedAddress string
			addresses, err := installMeshProtocolListeners(t, 1, func(addresses []string) error {
				attempts++
				first.inbound.Listen = addresses[0]
				if attempts == 1 {
					failedAddress = addresses[0]
					var err error
					blocker, err = net.ListenPacket("udp4", addresses[0])
					if err != nil {
						return fmt.Errorf("fixture collision setup: %w", err)
					}
				}
				var err error
				if stage == "start" {
					cfg.NodeInbound = []configstore.InboundConfig{first.inbound}
					plane, err = Start(context.Background(), cfg)
				} else {
					cfg.NodeInbound[0] = first.inbound
					err = plane.Apply(context.Background(), cfg)
				}
				if attempts == 1 && !errors.Is(err, meshAddressInUse) {
					t.Errorf("actual native installation did not expose UDP bind collision: %v", err)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if attempts != 2 || addresses[0] == failedAddress {
				t.Fatal("native installation did not recover with one exact endpoint reselection", attempts)
			}
			if err := meshProtocolExchange(t, first, "tcp", origin, false, 2*time.Second, []byte("after-paired-reservation")); err != nil {
				t.Fatal(err)
			}
			if stage == "replace" {
				// The runtime's documented failed-install rollback may rebuild
				// all old handlers. Verify the unchanged address still serves new
				// requests; do not claim old streams survive that rollback.
				if err := meshProtocolExchange(t, second, "tcp", origin, false, 2*time.Second, []byte("after-install-collision")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
