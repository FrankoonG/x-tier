package rendradapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/nodesession"
)

type secureAdapterFixture struct {
	client, server             *nodesession.Conn
	clientOwner, serverOwner   *nodesession.Owner
	clientConfig, serverConfig nodesession.Config
	cancelAuthority            context.CancelFunc
}

// This fixture uses real signed operational keysets and TLS NodeSession, with
// a trusted component authorizer. Its static snapshots are not membership or
// governance proof. The assembled Runtime/proof/HELLO/data boundaries are real.
func newSecureAdapterFixture(t *testing.T, ctx context.Context) *secureAdapterFixture {
	t.Helper()
	root := func(value byte) *identity.Identity {
		seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{value}, 32))
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.FromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	clientRoot, serverRoot := root(0xa1), root(0xb2)
	bookHash := sha256.Sum256([]byte("terminal ingress component fixture"))
	book := hex.EncodeToString(bookHash[:])
	now := time.Now().UTC().Truncate(time.Second)
	options := nodekeys.GenerationOptions{BookID: book, Epoch: 1, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour)}
	cm, cs, err := nodekeys.Generate(clientRoot, options)
	if err != nil {
		t.Fatal(err)
	}
	sm, ss, err := nodekeys.Generate(serverRoot, options)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(id *identity.Identity, set nodekeys.SignedKeySet) nodekeys.VerificationContext {
		return nodekeys.VerificationContext{TrustedRoot: id.Public(), ExpectedBookID: book, ExpectedNodeID: id.NodeID(), AcceptedEpoch: 1, AcceptedDigest: set.Digest(), Now: now}
	}
	ca := nodesession.AuthorizationSnapshot{Authority: clientRoot.NodeID(), Revision: 1, ScopeDigest: strings.Repeat("a", 64), CapabilityDigest: strings.Repeat("b", 64), ValidUntil: now.Add(10 * time.Minute)}
	sa := nodesession.AuthorizationSnapshot{Authority: serverRoot.NodeID(), Revision: 1, ScopeDigest: strings.Repeat("c", 64), CapabilityDigest: strings.Repeat("d", 64), ValidUntil: now.Add(10 * time.Minute)}
	binding, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{BookID: book, SourceNodeID: clientRoot.NodeID(), TargetNodeID: serverRoot.NodeID(), Mode: nodesession.Terminal, Service: nodesession.Rendr, ManifestDigest: strings.Repeat("e", 64)})
	if err != nil {
		t.Fatal(err)
	}
	authorize := func(view nodesession.VerificationView) nodesession.Authorizer {
		return func(ctx context.Context, requested nodesession.ExpectedBinding, _ nodesession.Phase) (nodesession.VerificationView, error) {
			if ctx.Err() != nil || requested != binding {
				return nodesession.VerificationView{}, nodesession.ErrAuthorization
			}
			return view, nil
		}
	}
	co, err := nodesession.NewOwner(nodesession.Rendr, 8)
	if err != nil {
		t.Fatal(err)
	}
	so, err := nodesession.NewOwner(nodesession.Rendr, 8)
	if err != nil {
		t.Fatal(err)
	}
	revocation, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	cc := nodesession.Config{RequireTerminalProof: true, Binding: binding, LocalKeySet: cs.Bytes(), PeerKeySet: ss.Bytes(), LocalMaterial: cm, Owner: co, Revocation: revocation, Authorize: authorize(nodesession.VerificationView{Local: verify(clientRoot, cs), Peer: verify(serverRoot, ss), LocalAuthorization: ca, PeerAuthorization: sa})}
	ingress := nodesession.IngressContext{Mode: nodesession.IngressDirect, ImmediateNodeID: binding.SourceNodeID, InboundID: "terminal-node-entry", AccountHandle: "terminal-fixture-account", PrincipalClass: "node", ManifestDigest: binding.ManifestDigest}
	sc := nodesession.Config{RequireTerminalProof: true, Binding: binding, LocalKeySet: ss.Bytes(), PeerKeySet: cs.Bytes(), LocalMaterial: sm, Owner: so, Revocation: revocation, Authorize: authorize(nodesession.VerificationView{Local: verify(serverRoot, ss), Peer: verify(clientRoot, cs), LocalAuthorization: sa, PeerAuthorization: ca}), ServerIngress: &ingress, ValidateIngress: func(ctx context.Context, requested nodesession.ExpectedBinding, observed nodesession.IngressContext, _ nodesession.Phase) error {
		if ctx.Err() != nil || requested != binding || observed != ingress {
			return nodesession.ErrIngress
		}
		return nil
	}}
	a, b := net.Pipe()
	type result struct {
		conn *nodesession.Conn
		err  error
	}
	server := make(chan result, 1)
	go func() { conn, err := nodesession.Server(ctx, b, sc); server <- result{conn, err} }()
	client, ce := nodesession.Client(ctx, a, cc)
	var sr result
	select {
	case sr = <-server:
	case <-ctx.Done():
		_ = a.Close()
		_ = b.Close()
		t.Fatal("fixture TLS handshake did not join")
	}
	if ce != nil || sr.err != nil {
		t.Fatal("real terminal NodeSession fixture failed", ce, sr.err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = sr.conn.Close() })
	return &secureAdapterFixture{client: client, server: sr.conn, clientOwner: co, serverOwner: so, clientConfig: cc, serverConfig: sc, cancelAuthority: cancel}
}

// Replacement paths use the same accepted keys, binding and permission
// generation, but complete a fresh TLS/proof exchange on a distinct transport.
func replacementSecureAdapterFixture(t *testing.T, ctx context.Context, first *secureAdapterFixture) *secureAdapterFixture {
	t.Helper()
	a, b := net.Pipe()
	type result struct {
		conn *nodesession.Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() { conn, err := nodesession.Server(ctx, b, first.serverConfig); accepted <- result{conn, err} }()
	client, err := nodesession.Client(ctx, a, first.clientConfig)
	var server result
	select {
	case server = <-accepted:
	case <-ctx.Done():
		_ = a.Close()
		_ = b.Close()
		t.Fatal("replacement TLS handshake did not join")
	}
	if err != nil || server.err != nil {
		t.Fatal("replacement TLS fixture", err, server.err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.conn.Close() })
	return &secureAdapterFixture{client: client, server: server.conn, clientOwner: first.clientOwner, serverOwner: first.serverOwner, clientConfig: first.clientConfig, serverConfig: first.serverConfig, cancelAuthority: first.cancelAuthority}
}

func terminalBinding(t *testing.T, ctx context.Context, target *Runtime, pair *secureAdapterFixture, proofRuntime, helloRuntime [16]byte) (*CarrierBinding, *TerminalIngress, <-chan error) {
	t.Helper()
	reservation, err := target.ReserveTerminal(pair.server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reservation.Close() })
	accepted := make(chan error, 1)
	go func() { accepted <- reservation.Accept(ctx) }()
	var used atomic.Bool
	binding := &CarrierBinding{ExpectedRuntime: helloRuntime, Dial: func(dialCtx context.Context) (net.Conn, error) {
		if !used.CompareAndSwap(false, true) {
			return nil, net.ErrClosed
		}
		return SecureCarrier(dialCtx, pair.client, proofRuntime)
	}, Release: func() error { return pair.client.Close() }}
	return binding, reservation, accepted
}

func awaitTerminalAccept(t *testing.T, accepted <-chan error, wantSuccess bool) {
	t.Helper()
	select {
	case err := <-accepted:
		if (err == nil) != wantSuccess {
			t.Fatal("terminal accept result", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reserved terminal Accept did not join")
	}
}
func terminalRuntimeID(t *testing.T, r *Runtime) [16]byte {
	t.Helper()
	id, err := r.LocalInstanceID()
	if err != nil {
		t.Fatal(err)
	}
	return [16]byte(id)
}

func TestReservedTerminalCarriesRealRendrStreamAndSecureOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target, origin := newTestRuntime(t), newTestRuntime(t)
	echo := startEcho(t)
	pair := newSecureAdapterFixture(t, ctx)
	expected := terminalRuntimeID(t, target)
	claims := make(chan EgressRequest, 1)
	if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unexpected target carrier dial")
	}, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		claims <- request
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	binding, reservation, accepted := terminalBinding(t, ctx, target, pair, expected, expected)
	stream, err := origin.DialWithCarrier(ctx, "secure-terminal", destinationFromAddr(t, echo.Addr().String()), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	awaitTerminalAccept(t, accepted, true)
	target.admissionMu.Lock()
	reserved, active := target.reservedAccepted, target.activeAccepted.Load()
	target.admissionMu.Unlock()
	if reserved != 0 || active != 1 {
		t.Fatal("pre-proof reservation was not atomically adopted once", reserved, active)
	}
	if err := reservation.validate(); err != nil {
		t.Fatal("actual runtime reservation lost live proof", err)
	}
	request := <-claims
	ingress, _ := pair.server.Ingress()
	if request.Validate() != nil || request.Claim.Origin.Assurance != OriginAssuranceNodeSession || request.Claim.Origin.ClaimedPeerNodeID != pair.client.Binding().SourceNodeID.String() || request.Claim.Origin.InboundTag != ingress.InboundID || request.Claim.Origin.PrincipalHandle != ingress.AccountHandle || request.Claim.PeerInstanceID != PeerInstanceID(terminalRuntimeID(t, origin)) {
		t.Fatal("Rendr egress lost exact authenticated origin or actual HELLO Runtime")
	}
	changed := request.Claim.Origin
	changed.ClaimedPeerNodeID = "substituted-origin"
	if changed.Validate() == nil {
		t.Fatal("copied proof allowed a different origin claim")
	}
	payload := []byte("first Rendr application bytes after terminal proof")
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("secure assembled stream framing failed", err)
	}
	if err := reservation.Accept(ctx); err == nil {
		t.Fatal("terminal reservation accepted twice")
	}
}

func TestReservedTerminalCarriesRealRendrPackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target, origin := newTestRuntime(t), newTestRuntime(t)
	echo := packetEcho(t)
	pair := newSecureAdapterFixture(t, ctx)
	expected := terminalRuntimeID(t, target)
	claims := make(chan EgressRequest, 1)
	if err := target.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) {
		claims <- request
		return (&net.Dialer{}).DialContext(ctx, "udp", echo.LocalAddr().String())
	}); err != nil {
		t.Fatal(err)
	}
	binding, _, accepted := terminalBinding(t, ctx, target, pair, expected, expected)
	packet, err := origin.DialPacketWithCarrier(ctx, "secure-terminal", destinationFromAddr(t, echo.LocalAddr().String()), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	awaitTerminalAccept(t, accepted, true)
	request := <-claims
	if request.Validate() != nil || request.Claim.Origin.Assurance != OriginAssuranceNodeSession {
		t.Fatal("packet egress lost secure origin")
	}
	if err := packet.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := []byte("authenticated-datagram")
	if _, err := packet.WriteTo(payload, echo.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 128)
	n, _, err := packet.ReadFrom(got)
	if err != nil || !bytes.Equal(got[:n], payload) {
		t.Fatal("secure assembled packet path failed", err)
	}
}

func TestReservedTerminalRejectsWrongProofAndHelloBeforeBusinessOpen(t *testing.T) {
	for _, stage := range []string{"terminal-proof", "stream-hello", "packet-hello"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			target, origin := newTestRuntime(t), newTestRuntime(t)
			pair := newSecureAdapterFixture(t, ctx)
			actual := terminalRuntimeID(t, target)
			wrong := actual
			wrong[0] ^= 1
			var egress atomic.Int32
			if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(context.Context, EgressRequest) (net.Conn, error) {
				egress.Add(1)
				return nil, errors.New("business OPEN must not occur")
			}); err != nil {
				t.Fatal(err)
			}
			if err := target.SetPacketEgressDialer(func(context.Context, EgressRequest) (PacketEndpoint, error) {
				egress.Add(1)
				return nil, errors.New("packet OPEN must not occur")
			}); err != nil {
				t.Fatal(err)
			}
			proof, hello := actual, wrong
			if stage == "terminal-proof" {
				proof, hello = wrong, actual
			}
			binding, _, accepted := terminalBinding(t, ctx, target, pair, proof, hello)
			var err error
			if stage == "packet-hello" {
				var packet net.PacketConn
				packet, err = origin.DialPacketWithCarrier(ctx, "wrong-terminal", Destination{Host: "forbidden.test", Port: 443}, binding)
				if packet != nil {
					_ = packet.Close()
					t.Fatal("wrong packet Runtime returned usable session")
				}
			} else {
				var stream net.Conn
				stream, err = origin.DialWithCarrier(ctx, "wrong-terminal", Destination{Host: "forbidden.test", Port: 443}, binding)
				if stream != nil {
					_ = stream.Close()
					t.Fatal("wrong Runtime returned usable session")
				}
			}
			if err == nil || egress.Load() != 0 {
				t.Fatal("Runtime mismatch reached business OPEN", err, egress.Load())
			}
			awaitTerminalAccept(t, accepted, stage != "terminal-proof")
		})
	}
}

func TestTerminalIngressRejectsForgedDirectInjectionAndKeepsLegacyBearer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	claim := testOriginClaim
	claim.Assurance = OriginAssuranceNodeSession
	if err := target.InjectCarrier(ctx, claim, right); err == nil {
		t.Fatal("public assurance string forged a reserved terminal origin")
	}
	pair := newSecureAdapterFixture(t, ctx)
	if reservation, err := target.ReserveTerminal(pair.client); err == nil || reservation != nil {
		t.Fatal("client-side secure connection reserved as server ingress")
	}
	legacyOrigin, legacyTarget := newTestRuntime(t), newTestRuntime(t)
	echo := startEcho(t)
	wireRuntimes(t, legacyOrigin, legacyTarget, func(ctx context.Context, request EgressRequest) (net.Conn, error) {
		if request.Claim.Origin.Assurance != OriginAssuranceXrayBearer {
			return nil, errors.New("legacy bearer gained stronger assurance")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	})
	stream, err := legacyOrigin.Dial(ctx, "legacy", destinationFromAddr(t, echo.Addr().String()))
	if err != nil {
		t.Fatal("legacy raw carrier compatibility failed", err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("legacy")); err != nil {
		t.Fatal(err)
	}
	var data [6]byte
	if _, err := io.ReadFull(stream, data[:]); err != nil || string(data[:]) != "legacy" {
		t.Fatal(err)
	}
}

func TestTerminalIngressCloseBeforeProofReleasesOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	pair := newSecureAdapterFixture(t, ctx)
	actual := terminalRuntimeID(t, target)
	reservation, err := target.ReserveTerminal(pair.server)
	if err != nil {
		t.Fatal(err)
	}
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	if conn, err := SecureCarrier(ctx, pair.client, actual); err == nil || conn != nil {
		t.Fatal("closed pre-proof reservation returned usable carrier")
	}
	if err := reservation.Accept(ctx); err == nil {
		t.Fatal("closed reservation accepted")
	}
	target.secureMu.Lock()
	remaining := len(target.secureIngress)
	target.secureMu.Unlock()
	if remaining != 0 || pair.serverOwner.InUse() != 0 {
		t.Fatal("pre-proof close leaked secure reservation", remaining)
	}
}

func TestTerminalIngressCapacityFailsBeforeProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	pair := newSecureAdapterFixture(t, ctx)
	// Saturate only the reservation registry on a detached owner facade, not
	// 512 real sessions and not the actual Runtime's shutdown WaitGroup.
	full := &Runtime{rt: target.rt, ctx: target.ctx, secureIngress: map[*TerminalIngress]struct{}{}}
	for range MaxAcceptedSessions {
		full.secureIngress[&TerminalIngress{}] = struct{}{}
	}
	if reservation, err := full.ReserveTerminal(pair.server); !errors.Is(err, ErrSessionCapacity) || reservation != nil {
		t.Fatal("full reservation owner returned proof-capable ingress", err)
	}
	if _, err := pair.server.Proof(); err != nil {
		t.Fatal("failed reservation consumed connection ownership", err)
	}
	reservation, err := target.ReserveTerminal(pair.server)
	if err != nil {
		t.Fatal(err)
	}
	// Model a full carrier-claim registry with the admission counter only.
	target.ingressMu.Lock()
	target.pendingIngress += MaxAcceptedSessions
	target.ingressMu.Unlock()
	defer func() {
		target.ingressMu.Lock()
		target.pendingIngress -= MaxAcceptedSessions
		target.ingressMu.Unlock()
	}()
	if err := reservation.Accept(ctx); err == nil {
		t.Fatal("full claim registry transmitted successful Runtime proof")
	}
	if pair.serverOwner.InUse() != 0 {
		t.Fatal("failed pre-proof claim allocation leaked NodeSession owner")
	}
	target.admissionMu.Lock()
	reserved := target.reservedAccepted
	target.admissionMu.Unlock()
	if reserved != 0 {
		t.Fatal("failed pre-proof claim allocation retained accepted capacity", reserved)
	}
}

func TestTerminalIngressSameConnectionCannotReserveTwiceAcrossRuntimes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	first, other := newTestRuntime(t), newTestRuntime(t)
	pair := newSecureAdapterFixture(t, ctx)
	reservation, err := first.ReserveTerminal(pair.server)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Close()
	for _, owner := range []*Runtime{first, other} {
		duplicate, err := owner.ReserveTerminal(pair.server)
		if duplicate != nil {
			_ = duplicate.Close()
		}
		if err == nil || duplicate != nil {
			t.Fatal("one secure connection was transferred to multiple reservation owners")
		}
	}
	first.admissionMu.Lock()
	firstReserved := first.reservedAccepted
	first.admissionMu.Unlock()
	other.admissionMu.Lock()
	otherReserved := other.reservedAccepted
	other.admissionMu.Unlock()
	if firstReserved != 1 || otherReserved != 0 {
		t.Fatal("duplicate reservation leaked shared admission", firstReserved, otherReserved)
	}
}

func TestTerminalIngressSharedAcceptedCapacityMustFailBeforeProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	pair := newSecureAdapterFixture(t, ctx)
	actual := terminalRuntimeID(t, target)
	// Model already-admitted legacy traffic using only the admission counters.
	// The test deliberately opens no 512-flow environment and resets its owned
	// synthetic occupancy before Runtime cleanup.
	target.admissionMu.Lock()
	target.activeAccepted.Store(MaxAcceptedSessions)
	target.activeSessions = MaxAcceptedSessions
	target.admissionMu.Unlock()
	defer func() {
		target.admissionMu.Lock()
		target.activeAccepted.Store(0)
		target.activeSessions = 0
		target.closeSessionsIfDrainedLocked()
		target.admissionMu.Unlock()
	}()
	reservation, err := target.ReserveTerminal(pair.server)
	if err != nil {
		if reservation != nil || !errors.Is(err, ErrSessionCapacity) {
			t.Fatal("quota fixture did not reject at its pre-proof capacity boundary", err)
		}
		return
	}
	defer reservation.Close()
	accepted := make(chan error, 1)
	go func() { accepted <- reservation.Accept(ctx) }()
	carrier, err := SecureCarrier(ctx, pair.client, actual)
	if carrier != nil {
		_ = carrier.Close()
	}
	if err == nil {
		t.Fatal("TerminalProof succeeded despite exhausted shared accepted admission")
	}
	awaitTerminalAccept(t, accepted, false)
}

func TestTerminalIngressRuntimeCloseJoinsPendingProofOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	target := newTestRuntime(t)
	pair := newSecureAdapterFixture(t, ctx)
	actual := terminalRuntimeID(t, target)
	reservation, err := target.ReserveTerminal(pair.server)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.CloseContext(ctx); err != nil {
		t.Fatal("Runtime did not join pending terminal owner", err)
	}
	if _, err := SecureCarrier(ctx, pair.client, actual); err == nil {
		t.Fatal("closed Runtime still produced a terminal carrier")
	}
	if err := reservation.validate(); err == nil {
		t.Fatal("closed Runtime reservation remained current")
	}
	if pair.serverOwner.InUse() != 0 {
		t.Fatal("Runtime closure released itself before NodeSession cleanup")
	}
}

type terminalObservedEgress struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *terminalObservedEgress) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}
func (c *terminalObservedEgress) CloseWrite() error {
	half, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return ErrHalfCloseUnsupported
	}
	return half.CloseWrite()
}

func waitTerminalSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal(description)
	}
}

func TestAcceptedAuthorityOutlivesCarrierButRevokesRecoveredTCPAndPacketFlow(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			target, origin := newTestRuntime(t), newTestRuntime(t)
			first := newSecureAdapterFixture(t, ctx)
			defer first.cancelAuthority()
			second := replacementSecureAdapterFixture(t, ctx, first)
			actual := terminalRuntimeID(t, target)
			var address string
			if network == "tcp" {
				address = startEcho(t).Addr().String()
			} else {
				address = packetEcho(t).LocalAddr().String()
			}
			observed := make(chan *terminalObservedEgress, 1)
			var egressCalls atomic.Int32
			egress := func(ctx context.Context, request EgressRequest) (net.Conn, error) {
				if err := request.Validate(); err != nil {
					return nil, err
				}
				if request.Claim.Origin.Assurance != OriginAssuranceNodeSession {
					return nil, errors.New("recovery lost secure origin assurance")
				}
				egressCalls.Add(1)
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				tracked := &terminalObservedEgress{Conn: conn, closed: make(chan struct{})}
				observed <- tracked
				return tracked, nil
			}
			if network == "tcp" {
				if err := target.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, egress); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := target.SetPacketEgressDialer(func(ctx context.Context, request EgressRequest) (PacketEndpoint, error) { return egress(ctx, request) }); err != nil {
					t.Fatal(err)
				}
			}
			firstIngress, err := target.ReserveTerminal(first.server)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = firstIngress.Close() })
			secondIngress, err := target.ReserveTerminal(second.server)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = secondIngress.Close() })
			firstAccepted, secondAccepted := make(chan error, 1), make(chan error, 1)
			go func() { firstAccepted <- firstIngress.Accept(ctx) }()
			var dialCalls atomic.Int32
			replacementReady := make(chan struct{})
			binding := &CarrierBinding{ExpectedRuntime: actual, Dial: func(dialCtx context.Context) (net.Conn, error) {
				var pair *secureAdapterFixture
				switch dialCalls.Add(1) {
				case 1:
					pair = first
				case 2:
					pair = second
					go func() { secondAccepted <- secondIngress.Accept(ctx) }()
				default:
					return nil, net.ErrClosed
				}
				carrier, err := SecureCarrier(dialCtx, pair.client, actual)
				if pair == second && err == nil {
					close(replacementReady)
				}
				return carrier, err
			}, Release: func() error { return errors.Join(first.client.Close(), second.client.Close()) }}
			var application io.Closer
			var roundTrip func([]byte) error
			if network == "tcp" {
				stream, err := origin.DialWithCarrier(ctx, "recoverable-terminal", destinationFromAddr(t, address), binding)
				if err != nil {
					t.Fatal(err)
				}
				application = stream
				roundTrip = func(payload []byte) error {
					if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						return err
					}
					if _, err := stream.Write(payload); err != nil {
						return err
					}
					reply := make([]byte, len(payload))
					if _, err := io.ReadFull(stream, reply); err != nil {
						return err
					}
					if !bytes.Equal(reply, payload) {
						return errors.New("recovered stream payload changed")
					}
					return nil
				}
			} else {
				packet, err := origin.DialPacketWithCarrier(ctx, "recoverable-terminal", destinationFromAddr(t, address), binding)
				if err != nil {
					t.Fatal(err)
				}
				application = packet
				remote, err := net.ResolveUDPAddr("udp", address)
				if err != nil {
					t.Fatal(err)
				}
				roundTrip = func(payload []byte) error {
					if err := packet.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						return err
					}
					if _, err := packet.WriteTo(payload, remote); err != nil {
						return err
					}
					reply := make([]byte, 128)
					n, _, err := packet.ReadFrom(reply)
					if err != nil {
						return err
					}
					if !bytes.Equal(reply[:n], payload) {
						return errors.New("recovered packet payload changed")
					}
					return nil
				}
			}
			defer application.Close()
			awaitTerminalAccept(t, firstAccepted, true)
			var upstream *terminalObservedEgress
			select {
			case upstream = <-observed:
			case <-ctx.Done():
				t.Fatal("accepted egress was not created")
			}
			if err := roundTrip([]byte("before-carrier-loss")); err != nil {
				t.Fatal(err)
			}
			if err := first.client.Close(); err != nil {
				t.Fatal(err)
			}
			waitTerminalSignal(t, first.server.Done(), "broken original NodeSession transport did not close")
			if first.server.AuthorityContext().Err() != nil {
				t.Fatal("carrier closure canceled the independent permission generation")
			}
			closeJoined := make(chan struct{})
			go func() { _ = firstIngress.Close(); close(closeJoined) }()
			// The actual Rendr business flow must recover through the second secure
			// carrier, keeping the original accepted egress and original authority.
			if err := roundTrip([]byte("after-secure-carrier-recovery")); err != nil {
				t.Fatal("same business flow did not recover", err)
			}
			waitTerminalSignal(t, replacementReady, "Rendr did not attach the replacement secure carrier")
			awaitTerminalAccept(t, secondAccepted, true)
			if egressCalls.Load() != 1 {
				t.Fatal("recovery opened a replacement business egress", egressCalls.Load())
			}
			select {
			case <-upstream.closed:
				t.Fatal("transport loss prematurely closed still-authorized egress")
			default:
			}
			select {
			case <-firstIngress.flowDone:
				t.Fatal("live recovered application lost original flow owner")
			default:
			}
			select {
			case <-closeJoined:
				t.Fatal("reservation.Close returned before its adopted application ended")
			default:
			}
			target.secureMu.Lock()
			_, held := target.secureIngress[firstIngress]
			target.secureMu.Unlock()
			if !held {
				t.Fatal("original Runtime reservation released while its recovered application stayed live")
			}
			first.cancelAuthority()
			waitTerminalSignal(t, upstream.closed, "authority revocation did not close accepted egress")
			waitTerminalSignal(t, firstIngress.flowDone, "authority revocation did not join the accepted application pumps")
			waitTerminalSignal(t, closeJoined, "reservation.Close did not join revoked application ownership")
			_ = application.Close()
			waitRuntimeStatusWithin(t, target, 3*time.Second, func(status RuntimeStatus) bool {
				target.secureMu.Lock()
				secure := len(target.secureIngress)
				target.secureMu.Unlock()
				target.admissionMu.Lock()
				reserved := target.reservedAccepted
				target.admissionMu.Unlock()
				target.ingressMu.Lock()
				claims := target.pendingIngress + len(target.ingresses)
				target.ingressMu.Unlock()
				return status.ActiveAccepted == 0 && status.PendingCleanup == 0 && secure == 0 && reserved == 0 && claims == 0
			})
			// The origin releases its pinned carriers once its Rendr session
			// ended (here: reset by the terminal's revocation), which may
			// complete just after the application Close returned.
			released := time.Now().Add(3 * time.Second)
			for first.clientOwner.InUse() != 0 || first.serverOwner.InUse() != 0 {
				if time.Now().After(released) {
					t.Fatal("revoked recovered flow retained TLS owner slots", first.clientOwner.InUse(), first.serverOwner.InUse())
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}
