package dataplane

import (
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
)

// Every socket protocol runs through the actual native Direct dispatcher and
// its concrete listener identity. A successful NativePeer/Rendr flow does not
// exercise that path, particularly for WireGuard's detached flow contexts.
// All origins and listeners belong to this process; this is not a two-host or
// privileged TUN qualification. Mixed uses its real SOCKS wire protocol here;
// the separate native HTTP/Mixed CONNECT test covers its HTTP entry point.
func TestNativeDirectSocketProtocolMatrix(t *testing.T) {
	var protocols []string
	for _, protocol := range xraynative.Protocols() {
		if protocol.ListenRequired {
			protocols = append(protocols, protocol.Name)
		}
	}
	if len(protocols) != 11 {
		t.Fatalf("native Direct socket coverage changed: got %d protocols, review the matrix", len(protocols))
	}
	record := newTLSRecord(t, "mesh-matrix")
	certificates := tlsTestSource{"mesh-matrix": record}
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			// The two origin sockets remain owned on the same endpoint, needed
			// by tunnel/dokodemo-door's fixed TCP/UDP destination configuration.
			origin, packets := startMeshProtocolOrigins(t)
			fixture := meshProtocolConfig(t, protocol, "direct", "127.0.0.1:1", origin, []byte(record.CertificatePEM))
			fixture.inbound.ExitPeer = ""
			cfg := configstore.DefaultConfig()
			var plane *Plane
			_, err := installMeshProtocolListeners(t, 1, func(addresses []string) error {
				fixture.inbound.Listen = addresses[0]
				cfg.NodeInbound = []configstore.InboundConfig{fixture.inbound}
				var err error
				plane, err = StartWithCertificates(context.Background(), cfg, certificates)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, plane) })
			assertBoundListener(t, plane.Status(), configstore.InboundRuntimeTag(fixture.inbound), fixture.inbound.Listen)
			baseline := plane.Status().Rendr
			assertDirect := func(t *testing.T) {
				t.Helper()
				current := plane.Status().Rendr
				if current.TotalClient != baseline.TotalClient || current.TotalAccepted != baseline.TotalAccepted {
					t.Fatalf("native Direct entered Rendr: client=%d->%d accepted=%d->%d", baseline.TotalClient, current.TotalClient, baseline.TotalAccepted, current.TotalAccepted)
				}
			}
			t.Run("tcp", func(t *testing.T) {
				payload := make([]byte, 128<<10)
				for index := range payload {
					payload[index] = byte(index*31 + index/251 + 17)
				}
				if err := meshProtocolExchange(t, fixture, "tcp", origin, false, 8*time.Second, payload); err != nil {
					t.Fatalf("real %s Direct TCP checksum exchange failed: %v", protocol, err)
				}
				if packets.Load() != 0 {
					t.Fatal("TCP exchange unexpectedly reached the UDP origin")
				}
				assertDirect(t)
				t.Log("128 KiB verified by SHA-256 through the native Direct TCP path")
			})
			t.Run("udp", func(t *testing.T) {
				before := packets.Load()
				if protocol == "http" {
					if err := meshProtocolExchange(t, fixture, "udp", origin, false, time.Second, []byte("HTTP-has-no-UDP-transport")); err == nil {
						t.Fatal("HTTP unexpectedly accepted a UDP request")
					}
					if packets.Load() != before {
						t.Fatal("unsupported HTTP UDP request reached the origin")
					}
					assertDirect(t)
					t.Log("HTTP UDP is unsupported; the real client request failed without origin delivery")
					return
				}
				if err := meshProtocolPacketSequence(t, fixture, origin, []int{1, 1200, 4096}); err != nil {
					t.Fatalf("real %s Direct UDP datagram checksum exchange failed: %v", protocol, err)
				}
				if packets.Load() != before+3 {
					t.Fatalf("Direct UDP origin deliveries=%d, want exactly 3", packets.Load()-before)
				}
				assertDirect(t)
				t.Log("1/1200/4096-byte datagrams verified byte-for-byte through the native Direct UDP path")
			})
		})
	}
}
