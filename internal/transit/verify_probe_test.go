package transit

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

func testCredential(t *testing.T) realmkey.InboundCredential {
	t.Helper()
	id := newRealm(t)
	root, err := realmkey.DeriveRoot(newKey(t), id, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: testNode(t, 9), InboundID: "main", Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// pipeDialer serves each dial with serve on the far end of a pipe.
func pipeDialer(t *testing.T, serve func(net.Conn)) (ServiceDialer, *string) {
	t.Helper()
	var service string
	return func(_ context.Context, _ Probe, name string) (net.Conn, error) {
		service = name
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			serve(server)
		}()
		return client, nil
	}, &service
}

func TestChannelProberAcceptsTheSyncServiceAnswer(t *testing.T) {
	var request *http.Request
	dial, service := pipeDialer(t, func(conn net.Conn) {
		got, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		request = got
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: 23\r\n\r\n{\"error\":\"bad_request\"}")
	})
	ctx, cancel := context.WithTimeout(context.Background(), ProbeTimeout)
	defer cancel()
	if err := ChannelProber(dial).Probe(ctx, Probe{Credential: testCredential(t)}); err != nil {
		t.Fatal(err)
	}
	if *service != ProbeService || request == nil || request.URL.Path != probePath || !request.Close {
		t.Fatalf("service %q, request %+v", *service, request)
	}
}

func TestChannelProberRefusesAnythingButTheSyncServiceAnswer(t *testing.T) {
	credential := testCredential(t)
	for name, serve := range map[string]func(net.Conn){
		"closed":  func(net.Conn) {},
		"garbage": func(conn net.Conn) { _, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.6\r\n") },
		"http/2":  func(conn net.Conn) { _, _ = io.WriteString(conn, "HTTP/2 200\r\n\r\n") },
		// What an ordinary HTTPS server says to the bytes of a Trojan
		// request: an HTTP error, but not the realm service's.
		"bad request": func(conn net.Conn) {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request")
		},
		"other 405": func(conn net.Conn) {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		},
		"405 as text": func(conn net.Conn) {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: text/plain\r\nContent-Length: 23\r\n\r\n"+ProbeAnswerBody)
		},
		"200 json": func(conn net.Conn) {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 23\r\n\r\n"+ProbeAnswerBody)
		},
		"too long": func(conn net.Conn) {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nX: "+string(make([]byte, 64<<10)))
		},
		"silent": func(conn net.Conn) { time.Sleep(2 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			dial, _ := pipeDialer(t, func(conn net.Conn) {
				go func() { _, _ = io.Copy(io.Discard, conn) }()
				serve(conn)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			if err := ChannelProber(dial).Probe(ctx, Probe{Credential: credential}); !errors.Is(err, errProbe) {
				t.Fatalf("probe = %v, want a failed proof", err)
			}
		})
	}
	failing := ServiceDialer(func(context.Context, Probe, string) (net.Conn, error) { return nil, errors.New("dial: secret detail") })
	if err := ChannelProber(failing).Probe(context.Background(), Probe{Credential: credential}); !errors.Is(err, errProbe) || err.Error() != errProbe.Error() {
		t.Fatalf("dial failure = %v", err)
	}
	dial, _ := pipeDialer(t, func(net.Conn) { t.Error("a probe without a credential dialled") })
	if err := ChannelProber(dial).Probe(context.Background(), Probe{}); !errors.Is(err, errProbe) {
		t.Fatalf("zero credential = %v", err)
	}
	if err := ChannelProber(nil).Probe(context.Background(), Probe{Credential: credential}); !errors.Is(err, errProbe) {
		t.Fatalf("nil dialer = %v", err)
	}
}
