package bookruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func startNodeService(t *testing.T, ctx context.Context, store *statestore.Store, opts NodeOptions) *NodeService {
	t.Helper()
	s, err := NewNodeService(ctx, store, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error("node service did not join", err)
		}
	})
	return s
}

func nodeListener(t *testing.T, store *statestore.Store, book, inbound string, maxSessions int) *NodeService {
	t.Helper()
	for attempt := 0; attempt < 5; attempt++ {
		reserved, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := reserved.Addr().String()
		_ = reserved.Close()
		s, err := NewNodeService(context.Background(), store, NodeOptions{BookID: book, InboundID: inbound, Listen: addr, MaxSessions: maxSessions})
		if errors.Is(err, addressInUse) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.Close(ctx); err != nil {
				t.Error(err)
			}
		})
		return s
	}
	t.Fatal("could not reserve node listener")
	return nil
}

func awaitNodeStatus(t *testing.T, s *NodeService, want func(NodeStatus) bool) NodeStatus {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		s.mu.Lock()
		changed := s.changed
		s.mu.Unlock()
		status := s.Status()
		if want(status) {
			return status
		}
		select {
		case <-changed:
		case <-timer.C:
			t.Fatalf("node service status did not settle: %+v", s.Status())
		}
	}
}

func nodeTestID(t *testing.T, marker byte) identity.NodeID {
	t.Helper()
	id, err := identity.NewNodeID(ed25519.PublicKey(bytes.Repeat([]byte{marker}, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNodeControllerLeavesProtectedStateUninitialized(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	s := startNodeService(t, ctx, store, NodeOptions{})
	if status := s.Status(); status.Paused || status.Closed || status.Addr != "" || status.MaxSessions != 8 {
		t.Fatal(status)
	}
	if _, err := store.Read(statestore.IdentitySeed, 8192); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("controller initialized identity", err)
	}
	if _, err := store.ReadConfig(1 << 20); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("controller initialized configuration", err)
	}
	if _, err := s.Fetch(ctx, strings.Repeat("a", 64), nodeTestID(t, 1), "127.0.0.1:1", "sync-main"); !errors.Is(err, ErrIdentity) {
		t.Fatal("unconfigured fetch did not reject missing identity", err)
	}
	if s.Status().ClientInUse != 0 {
		t.Fatal("failed preparation leaked job")
	}
	if err := s.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	resumeCtx, cancel := context.WithCancel(ctx)
	if err := s.Resume(resumeCtx); err != nil {
		t.Fatal(err)
	}
	cancel()
	job, err := s.begin(ctx, false)
	if err != nil {
		t.Fatal("Resume retained caller context", err)
	}
	job.finish()
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(ctx); !errors.Is(err, ErrClosed) {
		t.Fatal("closed controller resumed", err)
	}
	if _, err := store.ReadConfig(1 << 20); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("controller closed caller-owned store", err)
	}
}

func TestNodeOptionsAndLiteralTargets(t *testing.T) {
	ctx := context.Background()
	book := strings.Repeat("a", 64)
	store := openStore(t)
	for _, opts := range []NodeOptions{
		{BookID: book}, {InboundID: "main"}, {Listen: "127.0.0.1:1"},
		{BookID: strings.ToUpper(book), InboundID: "main", Listen: "127.0.0.1:1"},
		{BookID: book, InboundID: strings.Repeat("a", 65), Listen: "127.0.0.1:1"},
		{BookID: book, InboundID: "space here", Listen: "127.0.0.1:1"},
		{MaxSessions: -1}, {MaxSessions: 9}, {Budget: -time.Second}, {Budget: time.Minute + time.Nanosecond},
	} {
		if s, err := NewNodeService(ctx, store, opts); !errors.Is(err, ErrConfig) {
			if s != nil {
				_ = s.Close(ctx)
			}
			t.Fatalf("invalid options accepted: %+v: %v", opts, err)
		}
	}
	s := startNodeService(t, ctx, store, NodeOptions{})
	for _, addr := range []string{"localhost:443", "https://127.0.0.1:443", "127.0.0.1:0", "0.0.0.0:443", "[::]:443", "[::ffff:0.0.0.0]:443", "224.0.0.1:443", "[::ffff:224.0.0.1]:443", "[fe80::1%1]:443"} {
		if _, err := s.Fetch(ctx, book, nodeTestID(t, 2), addr, "main"); !errors.Is(err, ErrAddress) {
			t.Fatalf("invalid target %q: %v", addr, err)
		}
	}
	for _, addr := range []string{"localhost:443", "127.0.0.1:0", "[ff02::1]:443"} {
		if _, err := NewNodeService(ctx, store, NodeOptions{BookID: book, InboundID: "main", Listen: addr}); !errors.Is(err, ErrAddress) {
			t.Fatalf("invalid listener %q: %v", addr, err)
		}
	}
	if _, err := NewNodeService(ctx, store, NodeOptions{BookID: book, InboundID: "main", Listen: "127.0.0.1:1"}); !errors.Is(err, ErrIdentity) {
		t.Fatal("listener did not require existing identity", err)
	}
	configured, _, _ := configuredStore(t)
	if s, err := NewNodeService(ctx, configured, NodeOptions{BookID: book, InboundID: "main", Listen: "127.0.0.1:1"}); !errors.Is(err, bookstore.ErrUnknownBook) {
		if s != nil {
			_ = s.Close(ctx)
		}
		t.Fatal("listener accepted unknown book", err)
	}
}

func nodeTestBinding(t *testing.T, book string, source, target identity.NodeID, inbound string) nodesession.ExpectedBinding {
	t.Helper()
	manifest, err := nodeManifest(book, source, target, inbound)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{BookID: book, SourceNodeID: source, TargetNodeID: target, InboundID: inbound, ClaimedPrincipal: source.String(), ClaimedNodeID: source, PrincipalClass: "node", Mode: nodesession.Hop, Service: nodesession.AddressSync, ManifestDigest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

func TestNodePrefixRejectsScopeMutationsAndNoncanonicalInput(t *testing.T) {
	book, inbound := strings.Repeat("a", 64), "sync-main"
	source, target := nodeTestID(t, 1), nodeTestID(t, 2)
	binding := nodeTestBinding(t, book, source, target, inbound)
	if err := validateNodeBinding(binding, book, target, inbound); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*nodesession.ExpectedBinding){
		"book":              func(b *nodesession.ExpectedBinding) { b.BookID = strings.Repeat("b", 64) },
		"source":            func(b *nodesession.ExpectedBinding) { b.SourceNodeID = target },
		"target":            func(b *nodesession.ExpectedBinding) { b.TargetNodeID = source },
		"inbound":           func(b *nodesession.ExpectedBinding) { b.InboundID = "other" },
		"claimed-node":      func(b *nodesession.ExpectedBinding) { b.ClaimedNodeID = target },
		"claimed-principal": func(b *nodesession.ExpectedBinding) { b.ClaimedPrincipal = target.String() },
		"class":             func(b *nodesession.ExpectedBinding) { b.PrincipalClass = "user" },
		"mode":              func(b *nodesession.ExpectedBinding) { b.Mode = nodesession.Terminal },
		"service":           func(b *nodesession.ExpectedBinding) { b.Service = nodesession.Relay },
		"descriptor":        func(b *nodesession.ExpectedBinding) { b.ManifestDigest = strings.Repeat("c", 64) },
		"request":           func(b *nodesession.ExpectedBinding) { b.RequestID = strings.Repeat("0", 32) },
		"nonce":             func(b *nodesession.ExpectedBinding) { b.Nonce = strings.Repeat("A", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			mutate(&changed)
			if err := validateNodeBinding(changed, book, target, inbound); !errors.Is(err, ErrNodeProtocol) {
				t.Fatal("scope mutation accepted", err)
			}
		})
	}
	raw, err := addressbook.CanonicalPayload(mustJSON(binding))
	if err != nil {
		t.Fatal(err)
	}
	var decoded nodesession.ExpectedBinding
	if err := decodeNodeJSON(raw, &decoded, true); err != nil || decoded != binding {
		t.Fatal("canonical prefix did not round trip", err)
	}
	for _, invalid := range [][]byte{
		append([]byte(" "), raw...),
		append(append([]byte(nil), raw...), '\n'),
		append(append([]byte(nil), raw...), []byte("{}")...),
		[]byte(strings.Replace(string(raw), "{", "{\"unknown\":true,", 1)),
		[]byte(strings.Replace(string(raw), "{", "{\"book_id\":\""+book+"\",", 1)),
		mustJSON(binding), // Struct declaration order differs from canonical key order.
		[]byte("null"),
	} {
		if err := decodeNodeJSON(invalid, new(nodesession.ExpectedBinding), true); !errors.Is(err, ErrNodeProtocol) {
			t.Fatal("noncanonical, duplicate, or unknown prefix accepted", err)
		}
	}
}

type shortNodeWriter struct{ bytes.Buffer }

func (w *shortNodeWriter) Write(p []byte) (int, error) {
	return w.Buffer.Write(p[:min(len(p), 3)])
}

func TestNodeFramesBoundBeforeAllocationAndHandleShortWrites(t *testing.T) {
	var writer shortNodeWriter
	payload := []byte("framed control facts")
	if err := writeNodeFrame(&writer, payload, maxNodePrefix); err != nil {
		t.Fatal(err)
	}
	if got, err := readNodeFrame(&writer, maxNodePrefix); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("short writer corrupted frame", err)
	}
	for _, wire := range [][]byte{
		{}, {0, 0, 0}, binary.BigEndian.AppendUint32(nil, 0),
		binary.BigEndian.AppendUint32(nil, maxNodePrefix+1),
		binary.BigEndian.AppendUint32(nil, ^uint32(0)),
		append(binary.BigEndian.AppendUint32(nil, 2), 'x'),
	} {
		if _, err := readNodeFrame(bytes.NewReader(wire), maxNodePrefix); !errors.Is(err, ErrNodeProtocol) {
			t.Fatal("invalid length or truncated frame accepted", err)
		}
	}
	if err := writeNodeFrame(io.Discard, make([]byte, maxNodeResponse+1), maxNodeResponse); !errors.Is(err, ErrNodeProtocol) {
		t.Fatal("oversized response accepted", err)
	}
}

func TestNodeExportValidatesRecordCommitmentsAndExactShape(t *testing.T) {
	f := realFixture(t)
	exported, err := f.managerA.ExportGovernance(context.Background(), f.book)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNodeExport(exported, f.book); err != nil {
		t.Fatal("real export rejected", err)
	}
	raw := mustJSON(exported)
	var round bookstore.GovernanceExport
	if err := decodeNodeJSON(raw, &round, false); err != nil {
		t.Fatal("response shape did not round trip", err)
	}
	for name, mutate := range map[string]func(*bookstore.GovernanceExport){
		"book":             func(e *bookstore.GovernanceExport) { e.BookID = strings.Repeat("d", 64) },
		"format":           func(e *bookstore.GovernanceExport) { e.Format = "snapshot" },
		"revision":         func(e *bookstore.GovernanceExport) { e.InventoryRevision = 1 << 53 },
		"empty":            func(e *bookstore.GovernanceExport) { e.Records = nil },
		"duplicate-stream": func(e *bookstore.GovernanceExport) { e.Records = append(e.Records, e.Records[0]) },
		"digest":           func(e *bookstore.GovernanceExport) { e.Records[0].Digest = addressbook.Digest(strings.Repeat("a", 64)) },
		"kind":             func(e *bookstore.GovernanceExport) { e.Records[0].Kind = addressbook.Kind("unknown") },
		"encoded-record":   func(e *bookstore.GovernanceExport) { e.Records[0].WireBase64URL += "=" },
		"record-bound": func(e *bookstore.GovernanceExport) {
			e.Records[0].WireBase64URL = base64.RawURLEncoding.EncodeToString(make([]byte, maxNodeRecord+1))
		},
		"trust-copies":  func(e *bookstore.GovernanceExport) { e.TrustBinding = json.RawMessage("{}") },
		"missing-trust": func(e *bookstore.GovernanceExport) { e.TrustBinding = nil; e.TrustBindingWireBase64URL = "" },
	} {
		t.Run(name, func(t *testing.T) {
			var changed bookstore.GovernanceExport
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			mutate(&changed)
			if err := validateNodeExport(changed, f.book); !errors.Is(err, ErrNodeProtocol) {
				t.Fatal("invalid export accepted", err)
			}
		})
	}
	for _, invalid := range [][]byte{
		append([]byte(" "), raw...),
		[]byte(strings.Replace(string(raw), "{", "{\"unknown\":true,", 1)),
		[]byte(strings.Replace(string(raw), "{", "{\"book_id\":\""+f.book+"\",", 1)),
		append(append([]byte(nil), raw...), []byte("{}")...),
	} {
		if err := decodeNodeJSON(invalid, new(bookstore.GovernanceExport), false); !errors.Is(err, ErrNodeProtocol) {
			t.Fatal("nonexact response accepted", err)
		}
	}
}

func TestNodeRawPrefixCapacitySharesClientQuotaAndPauseJoins(t *testing.T) {
	f := realFixture(t)
	s := nodeListener(t, f.a, f.book, "sync-main", 1)
	addr := s.Status().Addr
	stalled := dial(t, addr)
	awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.ServerInUse == 1 })
	expectClosed(t, dial(t, addr))
	if _, err := s.Fetch(context.Background(), f.book, nodeTestID(t, 3), "127.0.0.1:1", "sync-main"); !errors.Is(err, ErrCapacity) {
		t.Fatal("client bypassed shared raw-prefix capacity", err)
	}
	if err := s.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, stalled)
	if status := s.Status(); status.ServerInUse != 0 || status.ClientInUse != 0 || !status.Paused || status.Addr != addr {
		t.Fatal("Pause did not join all jobs while retaining listener", status)
	}
	expectClosed(t, dial(t, addr))
	if err := s.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	client, err := s.begin(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.finish()
	expectClosed(t, dial(t, addr))
	client.finish()
	resumed := dial(t, addr)
	awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.ServerInUse == 1 })
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, resumed)
}

type nodeNoDeadlineConn struct{ net.Conn }

func (nodeNoDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (nodeNoDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (nodeNoDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

func TestNodeBudgetClosesTransportWithNoopDeadlines(t *testing.T) {
	s := startNodeService(t, context.Background(), openStore(t), NodeOptions{Budget: 25 * time.Millisecond})
	job, err := s.begin(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		defer job.finish()
		done <- s.serve(job, nodeNoDeadlineConn{a})
	}()
	if err := receiveError(t, done); !errors.Is(err, ErrNodeProtocol) {
		t.Fatal("overall budget did not interrupt raw-prefix read", err)
	}
	expectClosed(t, b)
	awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.ClientInUse == 0 })
}

func TestNodePauseRetiresEarlierQueuedResume(t *testing.T) {
	for _, operation := range []string{"pause", "close"} {
		t.Run(operation, func(t *testing.T) {
			s := startNodeService(t, context.Background(), openStore(t), NodeOptions{})
			if err := s.Pause(context.Background()); err != nil {
				t.Fatal(err)
			}
			ctx, release := newGateStepContext(t)
			resumed := make(chan error, 1)
			go func() { resumed <- s.Resume(ctx) }()
			awaitGateStep(t, ctx)
			var err error
			want := ErrPaused
			if operation == "pause" {
				err = s.Pause(context.Background())
			} else {
				err, want = s.Close(context.Background()), ErrClosed
			}
			if err != nil {
				t.Fatal(err)
			}
			release()
			if err := receiveError(t, resumed); !errors.Is(err, want) {
				t.Fatal("queued Resume crossed later lifecycle barrier", err)
			}
			if !s.Status().Paused {
				t.Fatal("queued Resume reopened admission")
			}
		})
	}
}

func TestNodePauseRetiresResumeThatWonGateAfterFirstBarrier(t *testing.T) {
	s := startNodeService(t, context.Background(), openStore(t), NodeOptions{})
	ctx, release := newGateStepContext(t)
	paused := make(chan error, 1)
	go func() { paused <- s.Pause(ctx) }()
	awaitGateStep(t, ctx)
	if err := s.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := receiveError(t, paused); err != nil {
		t.Fatal(err)
	}
	if !s.Status().Paused {
		t.Fatal("Pause returned after intervening Resume without closing admission")
	}
}

func TestNodeCloseRetainsUnjoinedJobUntilLaterClose(t *testing.T) {
	s := startNodeService(t, context.Background(), openStore(t), NodeOptions{})
	job, err := s.begin(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer job.finish()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := s.Close(ctx); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatal("Close reported retained job joined", err)
	}
	if status := s.Status(); !status.Closed || !status.Paused || status.ClientInUse != 1 || job.ctx.Err() == nil {
		t.Fatal("Close lost retained ownership or did not cancel", status)
	}
	job.finish()
	if err := s.Close(context.Background()); err != nil || s.Status().ClientInUse != 0 {
		t.Fatal("later Close did not join same cleanup", err)
	}
}

func TestNodeCloseRetainsBlockedProtectedStoreWork(t *testing.T) {
	store, _, _ := configuredStore(t)
	s := startNodeService(t, context.Background(), store, NodeOptions{})
	unlock := holdStoreLock(t, store)
	done := make(chan error, 1)
	book, peer := strings.Repeat("a", 64), nodeTestID(t, 2)
	go func() {
		_, err := s.Fetch(context.Background(), book, peer, "127.0.0.1:1", "sync-main")
		done <- err
	}()
	awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.ClientInUse == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := s.Close(ctx); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatal("Close lost blocked protected-store work", err)
	}
	unlock()
	if err := receiveError(t, done); err == nil {
		t.Fatal("canceled fetch continued after store-lock release")
	}
	if err := s.Close(context.Background()); err != nil || s.Status().ClientInUse != 0 {
		t.Fatal("Close did not join resumed protected-store worker", err)
	}
}

func TestNodeListenerFailureStaysPaused(t *testing.T) {
	f := realFixture(t)
	s := nodeListener(t, f.a, f.book, "sync-main", 1)
	if err := s.listener.Close(); err != nil {
		t.Fatal(err)
	}
	awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.Paused })
	if err := s.Resume(context.Background()); !errors.Is(err, ErrListener) {
		t.Fatal("dead accept loop reopened admission", err)
	}
}

// The transport fixture obtains actual membership through bootstrap admission,
// then distributes an explicit signed Sync grant. No permissive authorizer or
// network assertion stands in for accepted bookstore authority.
type nodeSyncFixture struct {
	*fixture
	rootA, rootB *identity.Identity
	syncInbound  string
	grantID      string
}

func realNodeSyncFixture(t *testing.T) *nodeSyncFixture {
	t.Helper()
	f := realFixture(t)
	ctx := context.Background()
	prepared, err := f.managerB.PrepareOperationalJoin(ctx, 1, f.book, "members", f.proof, bookstore.Profile{DisplayName: "Address-sync applicant"}, 120, 600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	join, err := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	rootA, err := identity.LoadStore(f.a)
	if err != nil {
		t.Fatal(err)
	}
	rootB, err := identity.LoadStore(f.b)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := f.managerA.IssueInvite(ctx, f.issued.AfterRevision, f.book, bookstore.InviteIssueOptions{JoinWire: join, IntendedNode: rootB.NodeID(), HelperInbound: f.inbound, ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("direct address-sync fixture")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := base64.RawURLEncoding.DecodeString(issued.View.InviteWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapServer := f.server(t)
	bootstrapClient := startRuntime(t, ctx, f.b, Options{Limits: f.limits})
	joined, err := bootstrapClient.RunClient(ctx, prepared.Request.RequestID, f.proof, invite, bootstrapServer.Status().Addr, f.inbound)
	if err != nil || joined.State != "joined" {
		t.Fatal("fixture did not establish real membership", joined.State, err)
	}
	for _, r := range []*Runtime{bootstrapServer, bootstrapClient} {
		if err := r.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	out := &nodeSyncFixture{fixture: f, rootA: rootA, rootB: rootB, syncInbound: "sync-main", grantID: "runtime-address-sync"}
	now := time.Now().UTC()
	view, err := f.managerA.List(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: out.grantID, ID: out.grantID, Issuer: rootA.NodeID(), Subject: rootB.NodeID(), Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{rootA.NodeID()}, Resources: []string{out.syncInbound}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	result, err := f.managerA.PublishGovernance(ctx, view.Revision, f.book, addressbook.CapabilityGrant, mustJSON(grant), 30, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.managerA.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 120, now, false); err != nil {
		t.Fatal(err)
	}
	exported, err := f.managerA.ExportGovernance(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	local, err := f.managerB.List(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.managerB.ApplyControlBundle(ctx, local.Revision, f.book, exported, now, false); err != nil {
		t.Fatal("fixture could not distribute explicit Sync capability", err)
	}
	return out
}

func TestNodeRealAuthenticatedFetchIndependentCheckpointsAndRevocation(t *testing.T) {
	f := realNodeSyncFixture(t)
	ctx := context.Background()
	server := nodeListener(t, f.a, f.book, f.syncInbound, 2)
	client := startNodeService(t, ctx, f.b, NodeOptions{})
	before, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	exported, err := client.Fetch(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, f.syncInbound)
	if err != nil || exported.BookID != f.book || len(exported.Records) == 0 {
		t.Fatal("real authorized Fetch failed", err)
	}
	after, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil || after.Revision != before.Revision {
		t.Fatal("Fetch implicitly mutated local book", err)
	}
	if _, err := client.Fetch(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, "different-inbound"); !errors.Is(err, ErrNodeExchange) {
		t.Fatal("out-of-scope inbound accepted", err)
	}
	if err := server.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	newer, err := f.managerA.PublishGovernance(ctx, exported.InventoryRevision, f.book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	exported, err = client.Fetch(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, f.syncInbound)
	if err != nil || exported.InventoryRevision != newer.AfterRevision {
		t.Fatal("independently accepted fresh checkpoint blocked sync", err)
	}
	if err := server.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	revoke := membership.Revocation{ResourceID: membership.GovernanceRevocations, Version: membership.Version, BookID: addressbook.BookID(f.book), Issuer: f.rootA.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: f.rootA.NodeID(), ID: f.grantID}, Emergency: true}}}
	if _, err := f.managerA.PublishGovernance(ctx, newer.AfterRevision, f.book, addressbook.Revocation, mustJSON(revoke), 30, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	if err := server.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, f.syncInbound); err == nil {
		t.Fatal("client's older view bypassed server's accepted revocation")
	}
	awaitNodeStatus(t, server, func(status NodeStatus) bool { return status.ServerInUse == 0 })
}

func TestNodeRealPrefixIsNotAuthentication(t *testing.T) {
	f := realNodeSyncFixture(t)
	server := nodeListener(t, f.a, f.book, f.syncInbound, 2)
	for _, alpn := range []string{nodesession.ALPN, nodesession.IndependentALPN} {
		t.Run(alpn, func(t *testing.T) {
			raw := dial(t, server.Status().Addr)
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			binding := nodeTestBinding(t, f.book, f.rootB.NodeID(), f.rootA.NodeID(), f.syncInbound)
			prefix, err := addressbook.CanonicalPayload(mustJSON(binding))
			if err != nil || writeNodeFrame(raw, prefix, maxNodePrefix) != nil {
				t.Fatal("prefix send failed", err)
			}
			// A perfectly matching public selector cannot replace possession of
			// B's operational TLS key. InsecureSkipVerify is deliberate attacker
			// behavior, confined to this negative client.
			attacker := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{alpn}})
			defer attacker.Close()
			if err := attacker.Handshake(); err == nil {
				var response [1]byte
				if _, err := attacker.Read(response[:]); err == nil {
					t.Fatal("public prefix authenticated attacker without operational key")
				}
			}
		})
	}
	awaitNodeStatus(t, server, func(status NodeStatus) bool { return status.ServerInUse == 0 })
}

func TestNodeRealKeysRejectOldALPNAndSubstitutedPeerPin(t *testing.T) {
	f := realNodeSyncFixture(t)
	server := nodeListener(t, f.a, f.book, f.syncInbound, 2)
	for _, mutation := range []string{"old-alpn", "substituted-peer-pin", "wrong-target"} {
		t.Run(mutation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			authority, err := f.managerB.NodeSessionAuthority(ctx, f.book)
			if err != nil {
				t.Fatal(err)
			}
			owner, err := nodesession.NewOwner(nodesession.AddressSync, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(context.Background())
			binding := nodeTestBinding(t, f.book, f.rootB.NodeID(), f.rootA.NodeID(), f.syncInbound)
			cfg, err := authority.Prepare(binding, owner, ctx)
			if err != nil {
				t.Fatal("fixture lacks actual Sync authorization", err)
			}
			wireBinding := binding
			switch mutation {
			case "old-alpn":
				cfg.IndependentViews = false
			case "substituted-peer-pin":
				cfg.PeerKeySet = append([]byte(nil), cfg.LocalKeySet...)
			case "wrong-target":
				wireBinding.TargetNodeID = f.rootB.NodeID()
			}
			raw := dial(t, server.Status().Addr)
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
			prefix, err := addressbook.CanonicalPayload(mustJSON(wireBinding))
			if err != nil || writeNodeFrame(raw, prefix, maxNodePrefix) != nil {
				t.Fatal("prefix send failed", err)
			}
			secure, err := nodesession.Client(ctx, raw, cfg)
			if err == nil {
				_ = secure.CloseContext(context.Background())
				t.Fatal("mutated endpoint/profile established authenticated transport")
			}
		})
	}
	awaitNodeStatus(t, server, func(status NodeStatus) bool { return status.ServerInUse == 0 })
}

func TestNodeRealClientCancellationClosesActualTLSConnection(t *testing.T) {
	f := realNodeSyncFixture(t)
	for _, operation := range []string{"pause", "close", "caller-cancel", "parent-cancel"} {
		t.Run(operation, func(t *testing.T) {
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			s := startNodeService(t, parent, f.b, NodeOptions{MaxSessions: 1})
			addr, ready, peerDone := stalledPeer(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := s.Fetch(ctx, f.book, f.rootA.NodeID(), addr, f.syncInbound)
				done <- err
			}()
			if err := receiveError(t, ready); err != nil {
				t.Fatal("client never reached actual socket", err)
			}
			if _, err := s.Fetch(ctx, f.book, f.rootA.NodeID(), addr, f.syncInbound); !errors.Is(err, ErrCapacity) {
				t.Fatal("client quota bypassed", err)
			}
			switch operation {
			case "pause":
				if err := s.Pause(context.Background()); err != nil {
					t.Fatal(err)
				}
			case "close":
				if err := s.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
			case "caller-cancel":
				cancel()
			case "parent-cancel":
				cancelParent()
			}
			if err := receiveError(t, done); err == nil {
				t.Fatal("canceled TLS exchange succeeded")
			}
			if err := receiveError(t, peerDone); err != nil {
				t.Fatal("canceled transport did not close", err)
			}
			awaitNodeStatus(t, s, func(status NodeStatus) bool { return status.ClientInUse == 0 })
		})
	}
}
