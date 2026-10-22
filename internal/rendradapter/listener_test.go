package rendradapter

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// RevokeOrigins ends exactly the accepted sessions of a principal that lost
// its authority: their egress is closed before it returns, while sessions of
// another principal on the same runtime keep carrying bytes.
func TestRevokeOriginsEndsOnlyMatchingAcceptedSessions(t *testing.T) {
	echo := startEcho(t)
	server := newTestRuntime(t)
	upstreams := make(chan net.Conn, 4)
	egress := func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
		if err == nil {
			upstreams <- conn
		}
		return conn, err
	}
	grantClaim := testOriginClaim
	grantClaim.Principal = realm.Principal{
		Class: realm.ClassGrant, Tree: realm.TreeOf(testRealm), Realm: testRealm, Epoch: 1,
		Grantee: testGrantee, GranteeEpoch: 1, Tier: realm.TierDirectForward,
	}
	grantClaim.PrincipalHandle = "r:aaaaaaaaaaaaaaaaaaaaaaaaaa:f:1:baaaaaaaaaaaaaaaaaaaaaaaaa:1"

	member := newTestRuntime(t)
	grantee := newTestRuntime(t)
	for _, pair := range []struct {
		client *Runtime
		claim  OriginClaim
	}{{member, testOriginClaim}, {grantee, grantClaim}} {
		if err := pair.client.SetDialers(streamDialerWithClaim(server, pair.claim), func(context.Context, EgressRequest) (net.Conn, error) {
			return nil, errors.New("client egress must not be used")
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := server.SetDialers(streamDialerToRuntime(server), egress); err != nil {
		t.Fatal(err)
	}

	revokedConn, err := member.Dial(context.Background(), "peer", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer revokedConn.Close()
	keptConn, err := grantee.Dial(context.Background(), "peer", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer keptConn.Close()
	assertRuntimeEcho(t, revokedConn, "before")
	assertRuntimeEcho(t, keptConn, "before")
	revokedUpstream := <-upstreams
	<-upstreams

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = server.RevokeOrigins(ctx, func(claim OriginClaim) bool {
		return claim.Principal == testOriginClaim.Principal
	})
	if err != nil {
		t.Fatalf("RevokeOrigins: %v", err)
	}
	// The barrier returned only after the revoked session stopped serving,
	// so its egress connection is already closed.
	_ = revokedUpstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := revokedUpstream.Write([]byte("x")); err == nil {
		if _, err := revokedUpstream.Read(make([]byte, 1)); err == nil {
			t.Fatal("revoked session's egress stayed open")
		}
	}
	_ = revokedConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := revokedConn.Write([]byte("after")); err == nil {
		if _, err := io.ReadFull(revokedConn, make([]byte, len("after"))); err == nil {
			t.Fatal("revoked session echoed after revocation")
		}
	}
	assertRuntimeEcho(t, keptConn, "after")
}

// The barrier fails closed instead of reporting success when a matched
// session does not stop serving in time.
func TestRevokeOriginsReportsIncompleteBarrier(t *testing.T) {
	runtime := newTestRuntime(t)
	left, right := net.Pipe()
	defer right.Close()
	session := runtime.trackAccepted(testOriginClaim, left)
	defer runtime.untrackAccepted(session)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := runtime.RevokeOrigins(ctx, func(OriginClaim) bool { return true })
	if !errors.Is(err, ErrRevocationIncomplete) {
		t.Fatalf("RevokeOrigins = %v, want ErrRevocationIncomplete", err)
	}
	if session.ctx.Err() == nil {
		t.Fatal("revoked session's flow context was not cancelled")
	}
	if err := runtime.RevokeOrigins(context.Background(), func(OriginClaim) bool { return false }); err != nil {
		t.Fatalf("RevokeOrigins without a match = %v", err)
	}
}

func streamDialerWithClaim(server *Runtime, claim OriginClaim) StreamDialer {
	return func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		left, right := net.Pipe()
		accepted := make(chan error, 1)
		go func() { accepted <- server.InjectCarrier(ctx, claim, right) }()
		select {
		case err := <-accepted:
			if err != nil {
				_ = left.Close()
				_ = right.Close()
				return nil, err
			}
			return left, nil
		case <-ctx.Done():
			_ = left.Close()
			_ = right.Close()
			return nil, ctx.Err()
		}
	}
}

func assertRuntimeEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write %q: %v", payload, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != payload {
		t.Fatalf("echo %q = %q, %v", payload, got, err)
	}
}
