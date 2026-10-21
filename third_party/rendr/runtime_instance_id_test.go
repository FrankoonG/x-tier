package rendr_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/rendr"
)

func TestRuntimeInstanceIDAvailableBeforeRegistration(t *testing.T) {
	var absent *rendr.Runtime
	if absent.InstanceID() != (rendr.InstanceID{}) || new(rendr.Runtime).InstanceID() != (rendr.InstanceID{}) {
		t.Fatal("nil or uninitialized Runtime has an instance identity")
	}
	first, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	second, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	id := first.InstanceID()
	if id == (rendr.InstanceID{}) || second.InstanceID() == (rendr.InstanceID{}) || id == second.InstanceID() {
		t.Fatal("independent initialized runtimes lack distinct nonzero identities")
	}
	for range 16 {
		if first.InstanceID() != id {
			t.Fatal("getter generated another identity")
		}
	}
	returned := first.InstanceID()
	returned[0] ^= 0xff
	if first.InstanceID() != id || first.InstanceID() == returned {
		t.Fatal("returned array aliases runtime-owned identity")
	}
	_ = first.Config()
	_ = first.LocalStatus()
	if first.InstanceID() != id {
		t.Fatal("observing runtime configuration or status changed its identity")
	}
}

func TestRuntimeInstanceIDMatchesBothSessionPeers(t *testing.T) {
	for _, kind := range []string{"stream", "packet"} {
		t.Run(kind, func(t *testing.T) {
			serverRuntime, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
			if err != nil {
				t.Fatal(err)
			}
			clientRuntime, err := rendr.NewRuntime(rendr.DefaultRuntimeConfig())
			if err != nil {
				t.Fatal(err)
			}
			// Capture both local IDs before any listener, factory or session.
			serverID, clientID := serverRuntime.InstanceID(), clientRuntime.InstanceID()
			if serverID == (rendr.InstanceID{}) || clientID == (rendr.InstanceID{}) || serverID == clientID {
				t.Fatal("pre-session identity unavailable")
			}
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			listener, err := serverRuntime.Listen(rendr.ListenConfig{Streams: []rendr.StreamSource{{Name: "instance-contract", Carrier: rendr.CarrierTCP, Listener: raw}}})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var calls atomic.Int64
			if err := clientRuntime.RegisterStreamFactory("instance-contract", rendr.StreamFactory{Carrier: rendr.CarrierTCP, Dial: func(ctx context.Context, address string) (net.Conn, error) {
				calls.Add(1)
				if clientRuntime.InstanceID() != clientID || serverRuntime.InstanceID() != serverID {
					t.Error("factory observed a different pre-session identity")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			}}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			config := rendr.SessionConfig{Root: rendr.Path("one", rendr.PathSpec{Transport: "instance-contract", Address: raw.Addr().String()})}
			payload := []byte("runtime-instance-identity")
			if kind == "stream" {
				client, err := clientRuntime.Dial(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				server, err := listener.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				if client.Status().Peer.InstanceID != serverID || server.Status().Peer.InstanceID != clientID {
					t.Fatal("HELLO/ACK peer identity differs from opposite Runtime getter")
				}
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				_ = server.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := client.Write(payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(server, got); err != nil || !bytes.Equal(got, payload) {
					t.Fatal("stream session payload failed", err)
				}
			} else {
				client, err := clientRuntime.DialPacket(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				server, err := listener.AcceptPacket(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				if client.Status().Peer.InstanceID != serverID || server.Status().Peer.InstanceID != clientID {
					t.Fatal("packet HELLO/ACK peer identity differs from opposite Runtime getter")
				}
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				_ = server.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := client.WriteTo(payload, nil); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(payload)+1)
				if n, _, err := server.ReadFrom(got); err != nil || !bytes.Equal(got[:n], payload) {
					t.Fatal("packet session payload failed", err)
				}
			}
			if calls.Load() == 0 || clientRuntime.InstanceID() != clientID || serverRuntime.InstanceID() != serverID {
				t.Fatal("real factory/session execution changed runtime identity")
			}
		})
	}
}
