package traversal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/identity"
)

type memoryReplayJournal struct {
	mu   sync.Mutex
	raw  []byte
	fail bool
}

func (j *memoryReplayJournal) Load(context.Context) ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return bytes.Clone(j.raw), nil
}
func (j *memoryReplayJournal) Save(_ context.Context, raw []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.fail {
		return ErrClosed
	}
	j.raw = bytes.Clone(raw)
	return nil
}
func fixtureRequests(t *testing.T) (Request, Request, *net.UDPConn, *net.UDPConn) {
	t.Helper()
	makePeer := func(value byte) (Peer, *net.UDPConn) {
		seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{value}, 32))
		if err != nil {
			t.Fatal(err)
		}
		root, err := identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		credentials, err := NewCredentials()
		if err != nil {
			t.Fatal(err)
		}
		generation, err := NewSocketGeneration()
		if err != nil {
			t.Fatal(err)
		}
		ep := socket.LocalAddr().(*net.UDPAddr).AddrPort()
		source := strings.Repeat("a", 64)
		return Peer{NodeID: root.NodeID(), SocketGeneration: generation, SourceGeneration: source, Credentials: credentials, Candidates: []Candidate{{ID: "host-one", Kind: Host, Endpoint: ep, Base: ep, SocketGeneration: generation, SourceGeneration: source, Priority: 2130706431, EvidenceDigest: strings.Repeat("b", 64), ValidUntil: time.Now().Add(2 * time.Minute)}}}, socket
	}
	a, as := makePeer(0x13)
	b, bs := makePeer(0x24)
	candidateDigest, credentialDigest := PeerDigests(a, b)
	ticket := Ticket{ID: "signed-ticket-fixture", BookID: strings.Repeat("c", 64), Initiator: a.NodeID, Target: b.NodeID, PathID: "explicit-A-B", OrderedHops: []identity.NodeID{a.NodeID, b.NodeID}, ManifestDigest: strings.Repeat("d", 64), CandidateDigest: candidateDigest, CredentialDigest: credentialDigest, InitiatorChannelBinding: strings.Repeat("e", 64), TargetAcceptDigest: strings.Repeat("f", 64), NotBefore: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute), Budget: Budget{CheckDuration: 3 * time.Second, MaxControlPackets: 128, MaxControlBytes: 64 << 10, ControlRate: 40, DataByteRate: 1 << 20, DataPacketRate: 1000, MaxDataBytes: 1 << 20, MaxPayload: 1200}}
	ticket.Version = 1
	r1 := Request{Ticket: ticket, Local: a, Remote: b, Source: connectivity.Selection{InterfaceIndex: 1, Address: a.Candidates[0].Base.Addr(), Generation: a.SourceGeneration}, Role: Controlling, TieBreaker: 200}
	r2 := Request{Ticket: ticket, Local: b, Remote: a, Source: connectivity.Selection{InterfaceIndex: 1, Address: b.Candidates[0].Base.Addr(), Generation: b.SourceGeneration}, Role: Controlled, TieBreaker: 100}
	return r1, r2, as, bs
}
func fixtureManager(t *testing.T, revocation context.Context, store *memoryReplayJournal) *Manager {
	t.Helper()
	replay, err := NewReplayLedger(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	// This is a trusted component authorization fixture, not a demonstration
	// of real remote signatures or governance. UDP/STUN and transport ownership
	// below are the actual implementation, with no stubbed packet IO.
	m, err := New(context.Background(), Options{Replay: replay, Authorize: func(ctx context.Context, r Request) (Evidence, error) {
		if ctx.Err() != nil {
			return Evidence{}, ctx.Err()
		}
		return Evidence{TicketDigest: TicketDigest(r.Ticket), Generation: "verified-generation", ValidUntil: r.Ticket.ExpiresAt, Revocation: revocation}, nil
	}, ValidateSource: func(context.Context, connectivity.Selection) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = m.Close(ctx)
	})
	return m
}
func nominatePair(t *testing.T, a, b *Session) (*PacketLease, *PacketLease) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	type result struct {
		lease *PacketLease
		err   error
	}
	second := make(chan result, 1)
	go func() { lease, err := b.Nominate(ctx); second <- result{lease, err} }()
	first, err := a.Nominate(ctx)
	other := <-second
	if err != nil || other.err != nil {
		t.Fatal("bounded authenticated nomination failed", err, other.err)
	}
	return first, other.lease
}

func TestAuthenticatedNominationRetainsExactSocketAndDatagramSemantics(t *testing.T) {
	a, b, as, bs := fixtureRequests(t)
	authority, revoke := context.WithCancel(context.Background())
	defer revoke()
	ma, mb := fixtureManager(t, authority, &memoryReplayJournal{}), fixtureManager(t, authority, &memoryReplayJournal{})
	sa, err := ma.Start(context.Background(), a, as)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := mb.Start(context.Background(), b, bs)
	if err != nil {
		t.Fatal(err)
	}
	pa, pb := nominatePair(t, sa, sb)
	if pa.LocalAddr().String() != as.LocalAddr().String() || pb.LocalAddr().String() != bs.LocalAddr().String() || pa.Generation() != a.Local.SocketGeneration || pa.Semantics() != "unreliable_packet" {
		t.Fatal("nomination rebound or mislabeled socket")
	}
	if _, stream := any(pa).(net.Conn); stream {
		t.Fatal("UDP lease masquerades as reliable stream")
	}
	if sa.Status().NodeAuthenticated || TicketDigest(a.Ticket) != TicketDigest(sa.request.Ticket) {
		t.Fatal("nomination fabricated NodeID authentication or rewrote explicit route")
	}
	_ = pb.SetReadDeadline(time.Now().Add(time.Second))
	payload := []byte("complete-udp-datagram")
	if _, err := pa.WriteTo(payload, pb.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1200)
	n, source, err := pb.ReadFrom(buffer)
	if err != nil || !bytes.Equal(buffer[:n], payload) || source.String() != pa.LocalAddr().String() {
		t.Fatal("packet boundary changed", n, err)
	}
	if _, err := pa.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}); !errors.Is(err, ErrInvalid) {
		t.Fatal("nominated lease sent to an unapproved endpoint", err)
	}
	if _, err := sa.Nominate(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatal("packet socket taken twice", err)
	}
	revoke()
	select {
	case <-sa.Done():
	case <-time.After(time.Second):
		t.Fatal("authority cancellation did not join socket owner")
	}
	if _, err := pa.WriteTo(payload, pb.LocalAddr()); err == nil {
		t.Fatal("revoked lease continued data IO")
	}
	ma.mu.Lock()
	remaining := len(ma.sessions)
	ma.mu.Unlock()
	if remaining != 0 {
		t.Fatal("closed traversal retained manager budget")
	}
}

func TestBothControllingRolesRepairWithTieBreaker(t *testing.T) {
	a, b, as, bs := fixtureRequests(t)
	b.Role = Controlling
	ma, mb := fixtureManager(t, context.Background(), &memoryReplayJournal{}), fixtureManager(t, context.Background(), &memoryReplayJournal{})
	sa, err := ma.Start(context.Background(), a, as)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := mb.Start(context.Background(), b, bs)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nominatePair(t, sa, sb)
	if sa.Status().Role != Controlling || sb.Status().Role != Controlled {
		t.Fatal("tie-breaker did not produce one controlling peer")
	}
}

func TestBlockedUDPReturnsStructuredFailureWithoutWideningRoute(t *testing.T) {
	a, _, as, _ := fixtureRequests(t)
	a.Ticket.Budget.CheckDuration = time.Second
	m := fixtureManager(t, context.Background(), &memoryReplayJournal{})
	s, err := m.Start(context.Background(), a, as)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = s.Nominate(ctx)
	var failure *Failure
	if !errors.As(err, &failure) || !errors.Is(err, ErrNoPair) || failure.Code != "udp_checks_exhausted" {
		t.Fatal("silent UDP peer was misreported as online or unstructured", err)
	}
	if TicketDigest(s.request.Ticket) != TicketDigest(a.Ticket) {
		t.Fatal("failed checks rewrote explicit ordered hops")
	}
}

func TestReplayClaimPersistsBeforeAnyCheckAndSurvivesRestart(t *testing.T) {
	a, _, as, remote := fixtureRequests(t)
	journal := &memoryReplayJournal{}
	m := fixtureManager(t, context.Background(), journal)
	journal.fail = true
	if _, err := m.Start(context.Background(), a, as); err == nil {
		t.Fatal("failed replay journal allowed checks")
	}
	_ = remote.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var packet [1400]byte
	if _, _, err := remote.ReadFromUDP(packet[:]); err == nil {
		t.Fatal("UDP sent before durable ticket consumption")
	}
	journal = &memoryReplayJournal{}
	ledger, err := NewReplayLedger(context.Background(), journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Claim(context.Background(), a.Ticket.ID, TicketDigest(a.Ticket), a.Ticket.ExpiresAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewReplayLedger(context.Background(), journal)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(restarted.Claim(context.Background(), a.Ticket.ID, TicketDigest(a.Ticket), a.Ticket.ExpiresAt.Add(time.Minute)), ErrReplay) {
		t.Fatal("restart reset ticket budget")
	}
}

func TestCandidateGenerationAndShortReadFailClosed(t *testing.T) {
	a, b, as, bs := fixtureRequests(t)
	m := fixtureManager(t, context.Background(), &memoryReplayJournal{})
	bad := cloneRequest(a)
	bad.Source.Generation = strings.Repeat("1", 64)
	if _, err := m.Start(context.Background(), bad, as); err == nil {
		t.Fatal("stale source generation accepted")
	}
	ma, mb := fixtureManager(t, context.Background(), &memoryReplayJournal{}), fixtureManager(t, context.Background(), &memoryReplayJournal{})
	sa, err := ma.Start(context.Background(), a, as)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := mb.Start(context.Background(), b, bs)
	if err != nil {
		t.Fatal(err)
	}
	pa, pb := nominatePair(t, sa, sb)
	_, _ = pa.WriteTo([]byte("whole-datagram"), pb.LocalAddr())
	_ = pb.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := pb.ReadFrom(make([]byte, 2)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal("truncated datagram presented as valid payload", n, err)
	}
	if !errors.Is(pa.RequireReliableStream(context.Background()), ErrUnsupported) {
		t.Fatal("UDP nominated lease accepted stream consumer")
	}
}

func TestLocallyDroppedControlDatagramIsLossNotSessionFailure(t *testing.T) {
	a, b, as, bs := fixtureRequests(t)
	ma, mb := fixtureManager(t, context.Background(), &memoryReplayJournal{}), fixtureManager(t, context.Background(), &memoryReplayJournal{})
	sa, err := ma.Start(context.Background(), a, as)
	if err != nil {
		t.Fatal(err)
	}
	// The local stack refuses this datagram (an IPv6 destination on the IPv4
	// socket), standing in for Linux conntrack refusing one side of a
	// simultaneous first exchange with EPERM. It must count as loss, not end
	// the session.
	if err := sa.sendControl([]byte("locally-refused-datagram"), netip.MustParseAddrPort("[::1]:9")); !errors.Is(err, errControlDropped) {
		t.Fatal("local datagram refusal was not reported as a drop", err)
	}
	if status := sa.Status(); status.FailureCode != "" || status.Dropped == 0 {
		t.Fatalf("local datagram refusal failed the session: %+v", status)
	}
	sb, err := mb.Start(context.Background(), b, bs)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nominatePair(t, sa, sb)
}
