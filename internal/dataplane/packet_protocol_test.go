package dataplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/buf"
)

// Every UDP-capable socket inbound uses its real authenticated wire protocol,
// an explicit terminal UDP grant, and the same VLESS/Rendr packet carrier.
func TestUDPIngressProtocolsThroughRendr(t *testing.T) {
	for _, protocol := range []string{"socks", "mixed", "vless", "vmess", "trojan", "shadowsocks", "tunnel", "dokodemo-door", "hysteria", "wireguard"} {
		t.Run(protocol, func(t *testing.T) {
			origin, packets := meshPacketOrigin(t)
			carrier := reserveAddress(t)
			terminalCfg := terminalConfig(carrier)
			addTestUDPGrant(t, &terminalCfg)
			terminal, err := Start(context.Background(), terminalCfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, terminal) })
			record := newTLSRecord(t, "mesh-matrix")
			fixture := meshProtocolConfig(t, protocol, "packet", reserveAddress(t), origin.LocalAddr().String(), []byte(record.CertificatePEM))
			cfg := entryConfig(reserveAddress(t), carrier)
			cfg.NodeInbound = []configstore.InboundConfig{fixture.inbound}
			entry, err := StartWithCertificates(context.Background(), cfg, tlsTestSource{"mesh-matrix": record})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, entry) })
			beforeA, beforeB := entry.Status().Rendr.TotalClient, terminal.Status().Rendr.TotalAccepted
			beforePackets := packets.Load()
			if err := meshProtocolPacketSequence(t, fixture, origin.LocalAddr().String(), []int{1, 1200, 4096}); err != nil {
				t.Fatal(err)
			}
			if entry.Status().Rendr.TotalClient != beforeA+1 || terminal.Status().Rendr.TotalAccepted != beforeB+1 || packets.Load() != beforePackets+3 {
				t.Fatal("datagrams did not reuse one Rendr packet session with one origin delivery each")
			}
			if protocol == "wireguard" {
				// The pinned WireGuard device ignores a repeated initiation within
				// 20 ms and retries at 5 s plus jitter. A 5 s fixture deadline cannot
				// cover that normal retry. Recreate immediately, without a sleep.
				for attempt := 0; attempt < 2; attempt++ {
					started := time.Now()
					if err := meshProtocolExchange(t, fixture, "udp", origin.LocalAddr().String(), false, 12*time.Second, []byte("recreated-client")); err != nil {
						t.Fatalf("same-credential reconnect: %v", err)
					}
					t.Logf("WireGuard immediate same-credential reconnect %d completed in %s", attempt+1, time.Since(started))
				}
				if entry.Status().Rendr.TotalClient != beforeA+3 || terminal.Status().Rendr.TotalAccepted != beforeB+3 || packets.Load() != beforePackets+5 {
					t.Fatal("WireGuard reconnect did not create exactly two fresh packet sessions")
				}
			}
			if protocol != "tunnel" && protocol != "dokodemo-door" {
				beforeA, beforeB, beforePackets := entry.Status().Rendr.TotalClient, terminal.Status().Rendr.TotalAccepted, packets.Load()
				if err := meshProtocolExchange(t, fixture, "udp", origin.LocalAddr().String(), true, 700*time.Millisecond, []byte("unauthorized")); err == nil {
					t.Fatal("wrong credentials forwarded UDP")
				}
				if entry.Status().Rendr.TotalClient != beforeA || terminal.Status().Rendr.TotalAccepted != beforeB || packets.Load() != beforePackets {
					t.Fatal("wrong credentials crossed the ingress authorization boundary")
				}
			}
			t.Logf("%s: 1/1200/4096-byte datagrams crossed real Rendr atomically; wrong credentials denied", protocol)
		})
	}
}

func meshPacketExchange(connection net.Conn, payload []byte) error {
	if writer, ok := connection.(buf.Writer); ok {
		// Xray's net.Conn.Write splits at buf.Size; UDP needs one whole buffer.
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), payload...))}); err != nil {
			return err
		}
	} else {
		n, err := connection.Write(payload)
		if err != nil {
			return err
		}
		if n != len(payload) {
			return io.ErrShortWrite
		}
	}
	if reader, ok := connection.(buf.Reader); ok {
		packets, err := reader.ReadMultiBuffer()
		defer buf.ReleaseMulti(packets)
		if err != nil {
			return err
		}
		if len(packets) != 1 || !bytes.Equal(packets[0].Bytes(), payload) {
			return errors.New("UDP echo did not preserve a complete datagram")
		}
		return nil
	}
	response := make([]byte, len(payload)+1)
	n, err := connection.Read(response)
	if err != nil {
		return err
	}
	if !bytes.Equal(response[:n], payload) {
		return errors.New("UDP echo checksum mismatch")
	}
	return nil
}

func meshProtocolPacketSequence(t *testing.T, fixture meshProtocolFixture, target string, sizes []int) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	connection, closeClient, err := meshProtocolDial(t, fixture, "udp", target, false, ctx)
	defer closeClient()
	if err != nil {
		return err
	}
	defer connection.Close()
	done := make(chan error, 1)
	go func() {
		for _, size := range sizes {
			if err := meshPacketExchange(connection, bytes.Repeat([]byte{byte(size + 23)}, size)); err != nil {
				done <- fmt.Errorf("size=%d: %w", size, err)
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = connection.Close()
		return ctx.Err()
	}
}
