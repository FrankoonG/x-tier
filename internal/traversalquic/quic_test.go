package traversalquic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/traversal"
)

type testReplay struct{}

func (testReplay) Claim(context.Context, string, string, time.Time) error { return nil }

// These are trusted component credentials. The daemon tests/bookstore signer
// own real governance verification; the nominated socket and QUIC mTLS are real.
func nominatedTestPair(t *testing.T, ctx context.Context) (*traversal.PacketLease, *traversal.PacketLease) {
	t.Helper()
	makePeer := func(seedByte byte) (traversal.Peer, *net.UDPConn) {
		seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{seedByte}, 32))
		root, err := identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		credentials, err := traversal.NewCredentials()
		if err != nil {
			t.Fatal(err)
		}
		generation, err := traversal.NewSocketGeneration()
		if err != nil {
			t.Fatal(err)
		}
		endpoint := socket.LocalAddr().(*net.UDPAddr).AddrPort()
		source := strings.Repeat("a", 64)
		return traversal.Peer{NodeID: root.NodeID(), SocketGeneration: generation, SourceGeneration: source, Credentials: credentials, Candidates: []traversal.Candidate{{ID: "host", Kind: traversal.Host, Endpoint: endpoint, Base: endpoint, SocketGeneration: generation, SourceGeneration: source, Priority: 1, EvidenceDigest: strings.Repeat("b", 64), ValidUntil: time.Now().Add(time.Minute)}}}, socket
	}
	a, as := makePeer(1)
	b, bs := makePeer(2)
	candidates, credentials := traversal.PeerDigests(a, b)
	ticket := traversal.Ticket{Version: 1, ID: "quic-test", BookID: strings.Repeat("c", 64), Initiator: a.NodeID, Target: b.NodeID, PathID: "quic-edge", OrderedHops: []identity.NodeID{a.NodeID, b.NodeID}, ManifestDigest: strings.Repeat("d", 64), CandidateDigest: candidates, CredentialDigest: credentials, InitiatorChannelBinding: strings.Repeat("e", 64), TargetAcceptDigest: strings.Repeat("f", 64), NotBefore: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(30 * time.Second), Budget: traversal.Budget{CheckDuration: 3 * time.Second, MaxControlPackets: 256, MaxControlBytes: 128 << 10, ControlRate: 40, DataByteRate: 8 << 20, DataPacketRate: 10000, MaxDataBytes: 64 << 20, MaxPayload: 1200}}
	create := func(local, remote traversal.Peer, socket *net.UDPConn, role traversal.Role, tie uint64) *traversal.Session {
		manager, err := traversal.New(ctx, traversal.Options{Replay: testReplay{}, ValidateSource: func(context.Context, connectivity.Selection) error { return nil }, Authorize: func(_ context.Context, r traversal.Request) (traversal.Evidence, error) {
			return traversal.Evidence{TicketDigest: traversal.TicketDigest(r.Ticket), Generation: "test", ValidUntil: ticket.ExpiresAt, Revocation: ctx}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = manager.Close(context.Background()) })
		// Use a generation context independent of the validator's short callback
		// deadline; callback cancellation must not revoke the session itself.
		managerOptions := traversal.Request{Ticket: ticket, Local: local, Remote: remote, Source: connectivity.Selection{InterfaceIndex: 1, Address: local.Candidates[0].Base.Addr(), Generation: local.SourceGeneration}, Role: role, TieBreaker: tie}
		session, err := manager.Start(ctx, managerOptions, socket)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	sa, sb := create(a, b, as, traversal.Controlling, 200), create(b, a, bs, traversal.Controlled, 100)
	var left, right *traversal.PacketLease
	var le, re error
	done := make(chan struct{})
	go func() { right, re = sb.Nominate(ctx); close(done) }()
	left, le = sa.Nominate(ctx)
	<-done
	if le != nil || re != nil {
		t.Fatal("real UDP nomination failed", le, re)
	}
	return left, right
}

func TestTLSConfigurationRequiresSignedPeerCertificateAndMutualTLS(t *testing.T) {
	until := time.Now().UTC().Add(30 * time.Second).Truncate(time.Second)
	local, err := NewIdentity(until)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := NewIdentity(until)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Identity: local, PeerCertificate: peer.Certificate(), TicketDigest: sha256.Sum256([]byte("ticket")), Deadline: until, Revocation: context.Background(), Authorize: func(context.Context) error { return nil }}
	tlsConfig, err := tlsConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.InsecureSkipVerify || tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || tlsConfig.MinVersion != tls.VersionTLS13 || !tlsConfig.SessionTicketsDisabled {
		t.Fatal("mutual certificate verification disabled")
	}
	parsed, err := x509.ParseCertificate(peer.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: tlsConfig.RootCAs, DNSName: CertificateName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatal("exact trusted peer certificate failed standard PKI verification", err)
	}
	if err := tlsConfig.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{parsed}}); err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentity(until)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, _ := x509.ParseCertificate(other.Certificate())
	if !errors.Is(tlsConfig.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{otherCert}}), ErrIdentity) {
		t.Fatal("same-name unpinned peer certificate accepted")
	}
}

func TestNominatedPacketBecomesOneSameSocketAuthenticatedQUICStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	left, right := nominatedTestPair(t, ctx)
	until := time.Now().UTC().Add(8 * time.Second).Truncate(time.Second)
	a, err := NewIdentity(until)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewIdentity(until)
	if err != nil {
		t.Fatal(err)
	}
	authority, revoke := context.WithCancel(context.Background())
	defer revoke()
	digest := sha256.Sum256([]byte("verified-ticket"))
	base := Config{Deadline: until, TicketDigest: digest, Revocation: authority, Authorize: func(context.Context) error { return authority.Err() }}
	clientConfig, serverConfig := base, base
	clientConfig.Identity, clientConfig.PeerCertificate = a, b.Certificate()
	serverConfig.Identity, serverConfig.PeerCertificate = b, a.Certificate()
	type result struct {
		carrier *Carrier
		err     error
	}
	accepted := make(chan result, 1)
	go func() { carrier, err := Accept(ctx, right, serverConfig); accepted <- result{carrier, err} }()
	client, err := Dial(ctx, left, clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serverResult := <-accepted
	if serverResult.err != nil {
		t.Fatal(serverResult.err)
	}
	server := serverResult.carrier
	defer server.Close()
	if client.LocalAddr().String() != left.LocalAddr().String() || server.LocalAddr().String() != right.LocalAddr().String() {
		t.Fatal("QUIC rebound nominated source socket")
	}
	payload := bytes.Repeat([]byte("reliable encrypted stream"), 1000)
	written := make(chan error, 1)
	go func() { _, err := client.Write(payload); written <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(server, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("QUIC stream payload mismatch or preface leak", err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := server.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("stream FIN did not preserve ordered EOF", n, err)
	}
	revoke()
	select {
	case <-client.Done():
	case <-ctx.Done():
		t.Fatal("revocation did not join QUIC transport")
	}
	if _, err := client.Write([]byte("revoked")); err == nil {
		t.Fatal("revoked reliable carrier still writes")
	}
}
