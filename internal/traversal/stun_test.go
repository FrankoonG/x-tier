package traversal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/pion/stun/v3"
)

// fixtureChecks returns the two ends of one agreed check on real loopback
// sockets. UDP/STUN and socket ownership are the actual implementation.
func fixtureChecks(t *testing.T) (Check, Check, *net.UDPConn, *net.UDPConn) {
	t.Helper()
	expires := time.Now().Add(time.Minute)
	makePeer := func() (Peer, *net.UDPConn) {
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
		return Peer{SocketGeneration: generation, SourceGeneration: source, Credentials: credentials, Candidates: []Candidate{{ID: "host-one", Kind: Host, Endpoint: ep, Base: ep, SocketGeneration: generation, SourceGeneration: source, Priority: 2130706431, EvidenceDigest: strings.Repeat("b", 64), ValidUntil: expires.Add(time.Minute)}}}, socket
	}
	a, as := makePeer()
	b, bs := makePeer()
	binding := [32]byte{0x5a, 1}
	budget := Budget{CheckDuration: 3 * time.Second, MaxControlPackets: 128, MaxControlBytes: 64 << 10, ControlRate: 40, DataByteRate: 1 << 20, DataPacketRate: 1000, MaxDataBytes: 1 << 20, MaxPayload: 1200}
	c1 := Check{ID: "agreed-check", Binding: binding, Local: a, Remote: b, Source: connectivity.Selection{InterfaceIndex: 1, Address: a.Candidates[0].Base.Addr(), Generation: a.SourceGeneration}, Role: Controlling, TieBreaker: 200, Budget: budget, ExpiresAt: expires}
	c2 := Check{ID: "agreed-check", Binding: binding, Local: b, Remote: a, Source: connectivity.Selection{InterfaceIndex: 1, Address: b.Candidates[0].Base.Addr(), Generation: b.SourceGeneration}, Role: Controlled, TieBreaker: 100, Budget: budget, ExpiresAt: expires}
	return c1, c2, as, bs
}

func anySource(context.Context, connectivity.Selection) error { return nil }

func startFixture(t *testing.T, ctx context.Context, c Check, socket *net.UDPConn) *Session {
	t.Helper()
	s, err := Start(ctx, c, socket, anySource)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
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

func TestSTUNCheckAuthenticatesRoleNominationAndBinding(t *testing.T) {
	a, b, _, _ := fixtureChecks(t)
	message, err := createCheck(a, Controlling, true, false)
	if err != nil {
		t.Fatal(err)
	}
	check, err := parseCheck(message.Raw, b)
	if err != nil || check.role != Controlling || !check.nominate || check.tie != a.TieBreaker {
		t.Fatal("valid authenticated request rejected", err)
	}
	for name, change := range map[string]func(Check) Check{
		"wrong-password": func(c Check) Check { c.Local.Credentials.Password = "a-different-private-password"; return c },
		"wrong-username": func(c Check) Check { c.Local.Credentials.UsernameFragment = "other-fragment"; return c },
		"other-binding":  func(c Check) Check { c.Binding[31] ^= 1; return c },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCheck(bytes.Clone(message.Raw), change(b)); err == nil {
				t.Fatal("check crossed credential/binding boundary")
			}
		})
	}
	tampered := bytes.Clone(message.Raw)
	tampered[len(tampered)-1] ^= 1
	if _, err := parseCheck(tampered, b); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
	if _, err := parseCheck(append(bytes.Clone(message.Raw), 0, 0, 0, 0), b); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestUnsignedNominationAfterIntegrityCannotInfluenceChecks(t *testing.T) {
	a, b, _, _ := fixtureChecks(t)
	message, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.NewUsername(b.Local.Credentials.UsernameFragment+":"+a.Local.Credentials.UsernameFragment), stun.RawAttribute{Type: bindingAttribute, Value: bytes.Clone(a.Binding[:])}, stun.NewShortTermIntegrity(b.Local.Credentials.Password), stun.RawAttribute{Type: stun.AttrUseCandidate}, stun.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCheck(message.Raw, b); !errors.Is(err, ErrIntegrity) {
		t.Fatal("uncovered USE-CANDIDATE after HMAC changed nomination", err)
	}
}

func TestRoleConflictResolutionMatchesRFC8445(t *testing.T) {
	for _, test := range []struct {
		local, remote Role
		left, right   uint64
		want          Role
		conflict      bool
	}{
		{Controlling, Controlling, 200, 100, Controlling, true},
		{Controlling, Controlling, 100, 200, Controlled, false},
		{Controlled, Controlled, 200, 100, Controlling, false},
		{Controlled, Controlled, 100, 200, Controlled, true},
		{Controlling, Controlled, 200, 100, Controlling, false},
	} {
		role, conflict := repairRole(test.local, test.remote, test.left, test.right)
		if role != test.want || conflict != test.conflict {
			t.Fatal("role conflict incorrectly widened simultaneous controllers", role, conflict)
		}
	}
}

func TestNominationRetainsExactSocketAndDatagramSemantics(t *testing.T) {
	a, b, as, bs := fixtureChecks(t)
	owner, stop := context.WithCancel(context.Background())
	defer stop()
	sa, sb := startFixture(t, owner, a, as), startFixture(t, context.Background(), b, bs)
	pa, pb := nominatePair(t, sa, sb)
	if pa.LocalAddr().String() != as.LocalAddr().String() || pb.LocalAddr().String() != bs.LocalAddr().String() || pa.Generation() != a.Local.SocketGeneration || pa.Semantics() != "unreliable_packet" {
		t.Fatal("nomination rebound or mislabeled socket")
	}
	if _, stream := any(pa).(net.Conn); stream {
		t.Fatal("UDP lease masquerades as reliable stream")
	}
	if status := sa.Status(); status.CheckID != a.ID || status.State != Nominated {
		t.Fatalf("nominated status = %+v", status)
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
	stop()
	select {
	case <-sa.Done():
	case <-time.After(time.Second):
		t.Fatal("owner cancellation did not join the socket owner")
	}
	if _, err := pa.WriteTo(payload, pb.LocalAddr()); err == nil {
		t.Fatal("closed lease continued data IO")
	}
}

func TestBothControllingRolesRepairWithTieBreaker(t *testing.T) {
	a, b, as, bs := fixtureChecks(t)
	b.Role = Controlling
	sa, sb := startFixture(t, context.Background(), a, as), startFixture(t, context.Background(), b, bs)
	_, _ = nominatePair(t, sa, sb)
	if sa.Status().Role != Controlling || sb.Status().Role != Controlled {
		t.Fatal("tie-breaker did not produce one controlling peer")
	}
}

func TestBlockedUDPReturnsStructuredFailure(t *testing.T) {
	a, _, as, _ := fixtureChecks(t)
	a.Budget.CheckDuration = time.Second
	s := startFixture(t, context.Background(), a, as)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := s.Nominate(ctx)
	var failure *Failure
	if !errors.As(err, &failure) || !errors.Is(err, ErrNoPair) || failure.Code != "udp_checks_exhausted" || failure.CheckID != a.ID {
		t.Fatal("silent UDP peer was misreported as online or unstructured", err)
	}
}

func TestInvalidChecksAndShortReadFailClosed(t *testing.T) {
	a, b, as, bs := fixtureChecks(t)
	for name, change := range map[string]func(Check) Check{
		"stale-source":   func(c Check) Check { c.Source.Generation = strings.Repeat("1", 64); return c },
		"zero-binding":   func(c Check) Check { c.Binding = [32]byte{}; return c },
		"expired":        func(c Check) Check { c.ExpiresAt = time.Now().Add(-time.Second); return c },
		"too-long":       func(c Check) Check { c.ExpiresAt = time.Now().Add(MaxCheckLifetime + time.Minute); return c },
		"shared-secrets": func(c Check) Check { c.Remote.Credentials = c.Local.Credentials; return c },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Start(context.Background(), change(cloneCheck(a)), as, anySource); err == nil {
				t.Fatal("invalid check started")
			}
		})
	}
	if _, err := Start(context.Background(), a, as, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("check started without source validation", err)
	}
	sa, sb := startFixture(t, context.Background(), a, as), startFixture(t, context.Background(), b, bs)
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
	a, b, as, bs := fixtureChecks(t)
	sa := startFixture(t, context.Background(), a, as)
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
	sb := startFixture(t, context.Background(), b, bs)
	_, _ = nominatePair(t, sa, sb)
}
