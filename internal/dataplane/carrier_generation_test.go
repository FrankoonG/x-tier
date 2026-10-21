package dataplane

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestLogicalSessionReconnectKeepsFrozenCarrierGeneration(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			entry, terminal, cfg, _ := packetMeshPlanes(t, true)
			var exchange func([]byte) error
			var closeSession func() error
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			request := meshPacketRequest(cfg, "127.0.0.1", 1)
			if network == "udp" {
				origin, _ := meshPacketOrigin(t)
				remote := origin.LocalAddr().(*net.UDPAddr)
				request = meshPacketRequest(cfg, remote.IP.String(), remote.Port)
				packet, err := entry.DialPacket(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				closeSession = packet.Close
				exchange = func(payload []byte) error {
					_ = packet.SetDeadline(time.Now().Add(4 * time.Second))
					if _, err := packet.WriteTo(payload, nil); err != nil {
						return err
					}
					response := make([]byte, len(payload)+1)
					n, _, err := packet.ReadFrom(response)
					if err == nil && !bytes.Equal(response[:n], payload) {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			} else {
				target, err := xnet.ParseDestination("tcp:" + startEchoOrigin(t))
				if err != nil {
					t.Fatal(err)
				}
				request.Target = target
				stream, err := entry.Dial(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				closeSession = stream.Close
				exchange = func(payload []byte) error {
					_ = stream.SetDeadline(time.Now().Add(4 * time.Second))
					if _, err := stream.Write(payload); err != nil {
						return err
					}
					response := make([]byte, len(payload))
					_, err := io.ReadFull(stream, response)
					if err == nil && !bytes.Equal(response, payload) {
						return io.ErrUnexpectedEOF
					}
					return err
				}
			}
			defer closeSession()
			if err := exchange([]byte("before-apply")); err != nil {
				t.Fatal(err)
			}
			cfg.Revision++
			cfg.Peers[0].GatewayAddr = reserveAddress(t) // New sessions cannot reach B.
			if err := entry.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			if len(entry.Status().Xray.Draining) == 0 {
				t.Fatal("logical session did not retain its retired generation")
			}
			terminal.carrierMu.Lock()
			previous := make(map[*closeObservedConn]struct{})
			for carrier := range terminal.activeCarriers {
				previous[carrier] = struct{}{}
			}
			terminal.carrierMu.Unlock()
			if len(previous) == 0 {
				t.Fatal("missing live physical carrier")
			}
			terminal.revokeRuntimeCarriers(terminal.currentRendr())
			deadline := time.Now().Add(5 * time.Second)
			for {
				terminal.carrierMu.Lock()
				recovered := false
				for carrier := range terminal.activeCarriers {
					if _, existed := previous[carrier]; !existed {
						recovered = true
					}
				}
				terminal.carrierMu.Unlock()
				if recovered {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("logical session did not redial its frozen physical carrier")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := exchange([]byte("after-carrier-recovery")); err != nil {
				t.Fatal(err)
			}
			if entry.Status().Rendr.TotalClient != 1 || terminal.Status().Rendr.TotalAccepted != 1 {
				t.Fatal("physical recovery replaced the application session")
			}
			freshCtx, freshCancel := context.WithTimeout(ctx, 300*time.Millisecond)
			defer freshCancel()
			if network == "udp" {
				conn, err := entry.DialPacket(freshCtx, request)
				if err == nil {
					_ = conn.Close()
					t.Fatal("new UDP session bypassed the new generation")
				}
			} else {
				conn, err := entry.Dial(freshCtx, request)
				if err == nil {
					_ = conn.Close()
					t.Fatal("new TCP session bypassed the new generation")
				}
			}
		})
	}
}
