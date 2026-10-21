package nodesession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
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
)

type authState struct {
	mu    sync.Mutex
	view  VerificationView
	deny  bool
	hook  func(Phase) error
	calls map[Phase]int
}

func (s *authState) authorize(ctx context.Context, _ ExpectedBinding, phase Phase) (VerificationView, error) {
	if err := ctx.Err(); err != nil {
		return VerificationView{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[phase]++
	if s.deny {
		return VerificationView{}, ErrAuthorization
	}
	if s.hook != nil {
		if err := s.hook(phase); err != nil {
			return VerificationView{}, err
		}
	}
	copy := s.view
	copy.Local.RevokedKeyIDs = copyBools(copy.Local.RevokedKeyIDs)
	copy.Peer.RevokedKeyIDs = copyBools(copy.Peer.RevokedKeyIDs)
	return copy, nil
}
func copyBools(input map[string]bool) map[string]bool {
	result := make(map[string]bool, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

type pairFixture struct {
	ignoreDeadlines            bool
	client, server             Config
	clientAuth, serverAuth     *authState
	clientRevoke, serverRevoke context.CancelFunc
	clientSet, serverSet       nodekeys.SignedKeySet
	clientReadObserver         *readObserver
}

type readObserver struct {
	net.Conn
	armed    atomic.Bool
	once     sync.Once
	entered  chan struct{}
	capture  bool
	writesMu sync.Mutex
	writes   []byte
}

func (c *readObserver) Read(p []byte) (int, error) {
	if c.armed.Load() {
		c.once.Do(func() { close(c.entered) })
	}
	return c.Conn.Read(p)
}
func (c *readObserver) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.capture && n > 0 {
		c.writesMu.Lock()
		c.writes = append(c.writes, p[:n]...)
		c.writesMu.Unlock()
	}
	return n, err
}

func rootForTest(t *testing.T, value byte) *identity.Identity {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{value}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func newPairFixture(t *testing.T) *pairFixture {
	t.Helper()
	clientRoot, serverRoot := rootForTest(t, 0x35), rootForTest(t, 0x64)
	digest := sha256.Sum256([]byte("nodesession fixture book"))
	book := hex.EncodeToString(digest[:])
	now := time.Now().Truncate(time.Second)
	options := nodekeys.GenerationOptions{BookID: book, Epoch: 1, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour)}
	cm, cs, err := nodekeys.Generate(clientRoot, options)
	if err != nil {
		t.Fatal(err)
	}
	sm, ss, err := nodekeys.Generate(serverRoot, options)
	if err != nil {
		t.Fatal(err)
	}
	cc := nodekeys.VerificationContext{TrustedRoot: clientRoot.Public(), ExpectedBookID: book, ExpectedNodeID: clientRoot.NodeID(), AcceptedEpoch: 1, AcceptedDigest: cs.Digest(), Now: now}
	sc := nodekeys.VerificationContext{TrustedRoot: serverRoot.Public(), ExpectedBookID: book, ExpectedNodeID: serverRoot.NodeID(), AcceptedEpoch: 1, AcceptedDigest: ss.Digest(), Now: now}
	clientAuthorization := AuthorizationSnapshot{Authority: clientRoot.NodeID(), Revision: 7, ScopeDigest: strings.Repeat("a", 64), CapabilityDigest: strings.Repeat("b", 64), ValidUntil: now.Add(time.Hour)}
	serverAuthorization := AuthorizationSnapshot{Authority: serverRoot.NodeID(), Revision: 11, ScopeDigest: strings.Repeat("c", 64), CapabilityDigest: strings.Repeat("d", 64), ValidUntil: now.Add(time.Hour)}
	ca := &authState{view: VerificationView{Local: cc, Peer: sc, LocalAuthorization: clientAuthorization, PeerAuthorization: serverAuthorization}, calls: make(map[Phase]int)}
	sa := &authState{view: VerificationView{Local: sc, Peer: cc, LocalAuthorization: serverAuthorization, PeerAuthorization: clientAuthorization}, calls: make(map[Phase]int)}
	manifest := sha256.Sum256([]byte("known manifest fixture"))
	binding, err := NewRequestBinding(ExpectedBinding{BookID: book, SourceNodeID: clientRoot.NodeID(), TargetNodeID: serverRoot.NodeID(),
		InboundID: "node-entry", ClaimedPrincipal: "synthetic-bearer-handle", ClaimedNodeID: clientRoot.NodeID(), PrincipalClass: "node", Mode: Hop, Service: Admin,
		ManifestDigest: hex.EncodeToString(manifest[:])})
	if err != nil {
		t.Fatal(err)
	}
	co, err := NewOwner(Admin, 8)
	if err != nil {
		t.Fatal(err)
	}
	so, err := NewOwner(Admin, 8)
	if err != nil {
		t.Fatal(err)
	}
	cr, ccancel := context.WithCancel(context.Background())
	sr, scancel := context.WithCancel(context.Background())
	t.Cleanup(ccancel)
	t.Cleanup(scancel)
	return &pairFixture{
		client:     Config{Binding: binding, LocalKeySet: cs.Bytes(), PeerKeySet: ss.Bytes(), LocalMaterial: cm, Authorize: ca.authorize, Revocation: cr, Owner: co},
		server:     Config{Binding: binding, LocalKeySet: ss.Bytes(), PeerKeySet: cs.Bytes(), LocalMaterial: sm, Authorize: sa.authorize, Revocation: sr, Owner: so},
		clientAuth: ca, serverAuth: sa, clientRevoke: ccancel, serverRevoke: scancel, clientSet: cs, serverSet: ss,
	}
}

type connectResult struct {
	connection *Conn
	err        error
}

func connectFixture(t *testing.T, fixture *pairFixture) (*Conn, *Conn, error, error) {
	t.Helper()
	a, b := net.Pipe()
	if fixture.ignoreDeadlines {
		a, b = noDeadlineConn{a}, noDeadlineConn{b}
	}
	if fixture.clientReadObserver != nil {
		fixture.clientReadObserver.Conn = a
		a = fixture.clientReadObserver
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	server := make(chan connectResult, 1)
	go func() { conn, err := Server(ctx, b, fixture.server); server <- connectResult{conn, err} }()
	client, clientErr := Client(ctx, a, fixture.client)
	var response connectResult
	select {
	case response = <-server:
	case <-ctx.Done():
		t.Fatal("pair handshake did not finish")
	}
	if client != nil {
		t.Cleanup(func() { _ = client.Close() })
	}
	if response.connection != nil {
		t.Cleanup(func() { _ = response.connection.Close() })
	}
	return client, response.connection, clientErr, response.err
}
func connectedFixture(t *testing.T, fixture *pairFixture) (*Conn, *Conn) {
	t.Helper()
	client, server, ce, se := connectFixture(t, fixture)
	if ce != nil || se != nil {
		t.Fatalf("secure pair failed: client=%v server=%v", ce, se)
	}
	return client, server
}
func awaitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("session cleanup did not complete")
	}
}

func TestTLS13FullDuplexKeepsPayloadEncrypted(t *testing.T) {
	f := newPairFixture(t)
	f.clientReadObserver = &readObserver{capture: true}
	client, server := connectedFixture(t, f)
	if state := client.secure.ConnectionState(); state.Version != tls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != ALPN {
		t.Fatal("TLS mode was not fixed")
	}
	f.clientAuth.mu.Lock()
	clientChecks := f.clientAuth.calls[HandshakePhase]
	f.clientAuth.mu.Unlock()
	f.serverAuth.mu.Lock()
	serverChecks := f.serverAuth.calls[ReadyPhase]
	f.serverAuth.mu.Unlock()
	if clientChecks < 2 || serverChecks < 2 {
		t.Fatal("fresh handshake and final-ready authorization were not repeated")
	}
	a, b := bytes.Repeat([]byte("client-"), 10000), bytes.Repeat([]byte("server-"), 10000)
	var group sync.WaitGroup
	group.Add(4)
	errors := make(chan error, 4)
	go func() { defer group.Done(); _, err := client.Write(a); errors <- err }()
	go func() { defer group.Done(); _, err := server.Write(b); errors <- err }()
	go func() {
		defer group.Done()
		got := make([]byte, len(b))
		_, err := io.ReadFull(client, got)
		if err == nil && !bytes.Equal(got, b) {
			err = ErrTransport
		}
		errors <- err
	}()
	go func() {
		defer group.Done()
		got := make([]byte, len(a))
		_, err := io.ReadFull(server, got)
		if err == nil && !bytes.Equal(got, a) {
			err = ErrTransport
		}
		errors <- err
	}()
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal("full-duplex payload failed", err)
		}
	}
	f.clientReadObserver.writesMu.Lock()
	onWire := append([]byte(nil), f.clientReadObserver.writes...)
	f.clientReadObserver.writesMu.Unlock()
	if len(onWire) == 0 || bytes.Contains(onWire, a[:128]) || bytes.Contains(onWire, []byte(f.client.Binding.SourceNodeID)) {
		t.Fatal("application or binding plaintext appeared on the raw carrier")
	}
	proof, err := client.Proof()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.VerifyProof(proof); err != nil {
		t.Fatal("same TLS channel proof did not match", err)
	}
	if _, err := json.Marshal(proof); err == nil {
		t.Fatal("opaque channel proof was serialized as transferable identity")
	}
}

func TestHalfCloseKeepsReverseDirectionOpen(t *testing.T) {
	f := newPairFixture(t)
	client, server := connectedFixture(t, f)
	finished := make(chan error, 1)
	go func() {
		request, err := io.ReadAll(server)
		if err != nil || string(request) != "request" {
			finished <- ErrTransport
			return
		}
		if _, err = server.Write([]byte("response")); err == nil {
			err = server.CloseWrite()
		}
		finished <- err
	}()
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(client)
	if err != nil || string(response) != "response" {
		t.Fatal("half-close destroyed the reverse direction", err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("after-fin")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("write after CloseWrite succeeded")
	}
}

func TestWrongExpectedBindingsAndPeerAreRejected(t *testing.T) {
	for _, name := range []string{"book", "peer", "mode", "service", "nonce", "manifest", "request", "inbound", "principal"} {
		t.Run(name, func(t *testing.T) {
			f := newPairFixture(t)
			switch name {
			case "book":
				f.server.Binding.BookID = strings.Repeat("a", 64)
			case "peer":
				f.client.PeerKeySet = f.client.LocalKeySet
			case "mode":
				f.server.Binding.Mode = Terminal
			case "service":
				f.server.Binding.Service = AddressSync
				f.server.Owner, _ = NewOwner(AddressSync, 8)
			case "nonce":
				f.server.Binding.Nonce = strings.Repeat("b", 64)
			case "manifest":
				f.server.Binding.ManifestDigest = strings.Repeat("c", 64)
			case "request":
				f.server.Binding.RequestID = strings.Repeat("d", 32)
			case "inbound":
				f.server.Binding.InboundID = "different-inbound"
			case "principal":
				f.server.Binding.ClaimedPrincipal = "different-claimed-account"
			}
			client, server, ce, se := connectFixture(t, f)
			if ce == nil || se == nil || client != nil || server != nil {
				t.Fatal("mismatched binding gained a ready connection")
			}
			if f.client.Owner.InUse() != 0 || f.server.Owner.InUse() != 0 {
				t.Fatal("failed handshake leaked owner capacity")
			}
		})
	}
}

func TestClientReadyRejectionNeverReleasesServer(t *testing.T) {
	f := newPairFixture(t)
	f.clientAuth.hook = func(phase Phase) error {
		if phase == ReadyPhase {
			return ErrAuthorization
		}
		return nil
	}
	client, server, ce, se := connectFixture(t, f)
	if ce == nil || se == nil || client != nil || server != nil {
		t.Fatal("server became ready after client authorization failed")
	}
}

func TestHandshakeDoesNotPromoteAnUnacceptedKeySetTransition(t *testing.T) {
	f := newPairFixture(t)
	now := time.Now().Truncate(time.Second)
	material, successor, err := nodekeys.Generate(rootForTest(t, 0x35), nodekeys.GenerationOptions{
		BookID: f.client.Binding.BookID, Epoch: 2, PreviousDigest: f.clientSet.Digest(),
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client.LocalMaterial = material
	f.client.LocalKeySet = successor.Bytes()
	f.server.PeerKeySet = successor.Bytes()
	client, server, ce, se := connectFixture(t, f)
	if client != nil || server != nil || ce == nil || se == nil {
		t.Fatal("handshake accepted a transition instead of requiring an already accepted head")
	}
}

func TestChannelProofCannotReplayOnAnotherTLSChannel(t *testing.T) {
	f := newPairFixture(t)
	first, firstServer := connectedFixture(t, f)
	second, secondServer := connectedFixture(t, f)
	proof, err := first.Proof()
	if err != nil {
		t.Fatal(err)
	}
	if firstServer.VerifyProof(proof) != nil {
		t.Fatal("original channel proof failed")
	}
	if !errors.Is(second.VerifyProof(proof), ErrProof) || !errors.Is(secondServer.VerifyProof(proof), ErrProof) {
		t.Fatal("proof replayed across TLS channels with the same expected binding")
	}
}

func TestBearerWithoutSessionPrivateKeyAndRevokedKeyCannotHandshake(t *testing.T) {
	for _, mode := range []string{"missing-private", "other-material", "revoked-local", "revoked-peer", "expired-grant", "expired-key"} {
		t.Run(mode, func(t *testing.T) {
			f := newPairFixture(t)
			switch mode {
			case "missing-private":
				f.client.LocalMaterial = nil
			case "other-material":
				f.client.LocalMaterial = f.server.LocalMaterial
			case "revoked-local":
				f.clientAuth.view.Local.KeySetRevoked = true
			case "revoked-peer":
				f.serverAuth.view.Peer.KeySetRevoked = true
			case "expired-grant":
				f.clientAuth.view.LocalAuthorization.ValidUntil = time.Now().Add(-time.Second)
			case "expired-key":
				root := rootForTest(t, 0x35)
				now := time.Now().Truncate(time.Second)
				material, set, err := nodekeys.Generate(root, nodekeys.GenerationOptions{BookID: f.client.Binding.BookID, Epoch: 1, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(-time.Second)})
				if err != nil {
					t.Fatal(err)
				}
				f.client.LocalMaterial = material
				f.client.LocalKeySet = set.Bytes()
				f.server.PeerKeySet = set.Bytes()
				f.clientAuth.view.Local.AcceptedDigest = set.Digest()
				f.serverAuth.view.Peer.AcceptedDigest = set.Digest()
			}
			client, server, ce, se := connectFixture(t, f)
			if client != nil || server != nil || ce == nil || se == nil {
				t.Fatal("bearer/invalid key state became a secure session")
			}
		})
	}
}

func TestRevocationAfterDecryptLeavesCallerBufferUntouched(t *testing.T) {
	f := newPairFixture(t)
	client, server := connectedFixture(t, f)
	entered := make(chan struct{})
	calls := 0
	f.clientAuth.mu.Lock()
	f.clientAuth.hook = func(phase Phase) error {
		if phase == IOPhase {
			calls++
			if calls == 1 {
				close(entered)
			}
			if calls >= 2 {
				return ErrAuthorization
			}
		}
		return nil
	}
	f.clientAuth.mu.Unlock()
	buffer := bytes.Repeat([]byte{0x5a}, 32)
	before := append([]byte(nil), buffer...)
	read := make(chan error, 1)
	go func() {
		n, err := client.Read(buffer)
		if n != 0 || err == nil {
			read <- ErrTransport
			return
		}
		read <- nil
	}()
	<-entered
	_, _ = server.Write([]byte("plaintext-must-not-escape"))
	if err := <-read; err != nil {
		t.Fatal("revoked read exposed success")
	}
	if !bytes.Equal(buffer, before) {
		t.Fatal("revoked plaintext reached the caller buffer")
	}
	awaitDone(t, client.Done())
}

func TestLiveRevocationAndEpochChangeCancelBlockedIO(t *testing.T) {
	for _, mode := range []string{"event", "callback", "epoch", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newPairFixture(t)
			f.clientReadObserver = &readObserver{entered: make(chan struct{})}
			client, _ := connectedFixture(t, f)
			f.clientReadObserver.armed.Store(true)
			read := make(chan struct{})
			go func() { defer close(read); _, _ = client.Read(make([]byte, 16)) }()
			awaitDone(t, f.clientReadObserver.entered)
			switch mode {
			case "event":
				f.clientRevoke()
			case "callback":
				f.clientAuth.mu.Lock()
				f.clientAuth.deny = true
				f.clientAuth.mu.Unlock()
			case "epoch":
				f.clientAuth.mu.Lock()
				f.clientAuth.view.Peer.AcceptedEpoch = 2
				f.clientAuth.view.Peer.AcceptedDigest = strings.Repeat("a", 64)
				f.clientAuth.mu.Unlock()
			case "expiry":
				f.clientAuth.mu.Lock()
				f.clientAuth.view.LocalAuthorization.ValidUntil = time.Now().Add(-time.Second)
				f.clientAuth.mu.Unlock()
			}
			awaitDone(t, read)
			awaitDone(t, client.Done())
			if f.client.Owner.InUse() != 0 {
				t.Fatal("revoked session retained owner capacity")
			}
		})
	}
}

func TestHandshakeCancellationAndOwnerLimit(t *testing.T) {
	f := newPairFixture(t)
	f.client.Owner, _ = NewOwner(Admin, 1)
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := Client(ctx, a, f.client); first <- err }()
	deadline := time.Now().Add(time.Second)
	for f.client.Owner.InUse() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	x, y := net.Pipe()
	defer y.Close()
	if _, err := Client(context.Background(), x, f.client); !errors.Is(err, ErrCapacity) {
		t.Fatal("per-service owner admitted a second handshake", err)
	}
	cancel()
	select {
	case err := <-first:
		if err == nil {
			t.Fatal("canceled handshake succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake cancellation did not close carrier")
	}
	if f.client.Owner.InUse() != 0 {
		t.Fatal("canceled handshake retained its slot")
	}
	closeCtx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := f.client.Owner.Close(closeCtx); err != nil {
		t.Fatal(err)
	}
	x, y = net.Pipe()
	defer y.Close()
	if _, err := Client(context.Background(), x, f.client); !errors.Is(err, ErrClosed) {
		t.Fatal("closed owner accepted a handshake")
	}
}

func TestConcurrentCloseJoinsWatchersAndOperations(t *testing.T) {
	f := newPairFixture(t)
	f.clientReadObserver = &readObserver{entered: make(chan struct{})}
	client, server := connectedFixture(t, f)
	f.clientReadObserver.armed.Store(true)
	readDone := make(chan struct{})
	go func() { defer close(readDone); _, _ = client.Read(make([]byte, 32)) }()
	awaitDone(t, f.clientReadObserver.entered)
	var group sync.WaitGroup
	var failed atomic.Bool
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			if client.Close() != nil {
				failed.Store(true)
			}
		}()
	}
	group.Wait()
	awaitDone(t, readDone)
	awaitDone(t, client.Done())
	if failed.Load() || f.client.Owner.InUse() != 0 {
		t.Fatal("concurrent Close did not join cleanup")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if f.server.Owner.InUse() != 0 {
		t.Fatal("peer Close did not release capacity")
	}
}
