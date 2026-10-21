package bookruntime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func openStore(t *testing.T) *statestore.Store {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func configuredStore(t *testing.T) (*statestore.Store, *identity.Identity, *bookstore.Manager) {
	t.Helper()
	store := openStore(t)
	root, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	return store, root, manager
}

func startRuntime(t *testing.T, ctx context.Context, store *statestore.Store, options Options) *Runtime {
	t.Helper()
	r, err := New(ctx, store, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := r.Close(ctx); err != nil {
			t.Error("runtime did not join", err)
		}
	})
	return r
}

func awaitStatus(t *testing.T, r *Runtime, want func(Status) bool) Status {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		r.mu.Lock()
		changed := r.changed
		r.mu.Unlock()
		status := r.Status()
		if want(status) {
			return status
		}
		select {
		case <-changed:
		case <-timer.C:
			t.Fatalf("runtime status did not settle: %+v", r.Status())
		}
	}
}

func receiveError(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("operation did not join")
		return nil
	}
}

func TestDisabledRuntimeDoesNotInitializeProtectedState(t *testing.T) {
	store := openStore(t)
	r := startRuntime(t, context.Background(), store, Options{})
	if s := r.Status(); s.Paused || s.Closed || s.Addr != "" {
		t.Fatal(s)
	}
	if _, err := store.Read(statestore.IdentitySeed, 8192); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("client controller initialized identity", err)
	}
	if _, err := store.ReadConfig(1 << 20); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("client controller initialized configuration", err)
	}
	if _, err := r.RunClient(context.Background(), "request", nil, nil, "127.0.0.1:1", "main"); !errors.Is(err, ErrIdentity) {
		t.Fatal("unconfigured client did not fail identity check", err)
	}
	if r.Status().ClientInUse != 0 {
		t.Fatal("failed client retained admission")
	}
	if err := r.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	resumeCtx, cancel := context.WithCancel(context.Background())
	if err := r.Resume(resumeCtx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := r.RunClient(context.Background(), "request", nil, nil, "127.0.0.1:1", "main"); !errors.Is(err, ErrIdentity) {
		t.Fatal("successful Resume remained attached to caller context", err)
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Resume(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal("closed runtime resumed", err)
	}
	if _, err := store.ReadConfig(1 << 20); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("runtime closed or initialized caller-owned store", err)
	}
}

func TestInvalidConfigurationAndLiteralAddresses(t *testing.T) {
	store := openStore(t)
	book := strings.Repeat("a", 64)
	for _, options := range []Options{
		{BookID: book}, {Listen: "127.0.0.1:1"},
		{BookID: book, Listen: "127.0.0.1:1", InboundID: "has space"},
		{BookID: strings.ToUpper(book), Listen: "127.0.0.1:1", InboundID: "main"},
		{MaxClients: 129}, {MaxAccepted: -1}, {DialTimeout: time.Minute},
		{Limits: bootstrapauth.Limits{MaxSessions: 1}},
	} {
		if r, err := New(context.Background(), store, options); !errors.Is(err, ErrConfig) {
			if r != nil {
				_ = r.Close(context.Background())
			}
			t.Fatalf("invalid options accepted: %+v: %v", options, err)
		}
	}
	r := startRuntime(t, context.Background(), store, Options{})
	for _, target := range []string{"localhost:443", "https://127.0.0.1:443", "127.0.0.1:0", "0.0.0.0:443", "[::]:443", "[::ffff:0.0.0.0]:443", "224.0.0.1:443", "[::ffff:224.0.0.1]:443", "[fe80::1%1]:443"} {
		if _, err := r.RunClient(context.Background(), "request", nil, nil, target, "main"); !errors.Is(err, ErrAddress) {
			t.Fatalf("invalid target %q: %v", target, err)
		}
	}
	for _, listen := range []string{"localhost:443", "127.0.0.1:0", "[ff02::1]:443"} {
		if _, err := New(context.Background(), store, Options{BookID: book, InboundID: "main", Listen: listen}); !errors.Is(err, ErrAddress) {
			t.Fatalf("invalid listen %q: %v", listen, err)
		}
	}
	if _, err := New(context.Background(), store, Options{BookID: book, InboundID: "main", Listen: "127.0.0.1:1"}); !errors.Is(err, ErrIdentity) {
		t.Fatal("server did not require existing identity", err)
	}
}

func TestConfiguredIdentityMustMatchProtectedRoot(t *testing.T) {
	store, _, _ := configuredStore(t)
	_, other, _ := configuredStore(t)
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Node.NodeID, cfg.Node.PublicKey = other.NodeID().String(), other.Public().PublicKey
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	r := startRuntime(t, context.Background(), store, Options{})
	if _, err := r.RunClient(context.Background(), "request", nil, nil, "127.0.0.1:1", "main"); !errors.Is(err, ErrIdentity) {
		t.Fatal("mismatched client root accepted", err)
	}
	if _, err := New(context.Background(), store, Options{BookID: strings.Repeat("a", 64), InboundID: "main", Listen: "127.0.0.1:1"}); !errors.Is(err, ErrIdentity) {
		t.Fatal("mismatched server root accepted", err)
	}
}

type fixture struct {
	a, b                   *statestore.Store
	managerA, managerB     *bookstore.Manager
	book, request, inbound string
	issued                 bookstore.InviteResult
	proof, invite          []byte
	limits                 bootstrapauth.Limits
}

func realFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	a, rootA, managerA := configuredStore(t)
	b, rootB, managerB := configuredStore(t)
	created, err := managerA.Create(ctx, 0, bookstore.CreateOptions{Name: "Runtime test", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Server"}}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	governance := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 3600, PolicyLifetimeSeconds: 600, CheckpointLifetimeSeconds: 300, GrantLifetimeSeconds: 600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		governance.RevocationSLA[action] = bookstore.GovernanceSLA{Immediate: true}
		governance.ExpirySLA[action] = bookstore.GovernanceSLA{Immediate: true}
	}
	result, err := managerA.InitGovernance(ctx, created.AfterRevision, created.BookID, governance, now, false)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := managerB.PrepareJoin(ctx, 0, created.BookID, "members", 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{a: a, b: b, managerA: managerA, managerB: managerB, book: created.BookID, request: prepared.Request.RequestID, inbound: "bootstrap-main", limits: bootstrapauth.Limits{MaxSessions: 2, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}}
	for _, action := range []membership.Action{membership.Admit, membership.BootstrapAction} {
		scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
		if action == membership.Admit {
			scope.AdmitSubjects, scope.Groups = []identity.NodeID{rootB.NodeID()}, []string{"members"}
		} else {
			scope.Targets, scope.Resources = []identity.NodeID{rootA.NodeID()}, []string{f.inbound}
		}
		id := "runtime-" + string(action)
		grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: id, ID: id, Issuer: rootA.NodeID(), Subject: rootA.NodeID(), Action: action, Scope: scope, PolicyEpoch: 1}
		wire, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		result, err = managerA.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.CapabilityGrant, wire, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err = managerA.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	join, err := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	f.issued, err = managerA.IssueInvite(ctx, result.AfterRevision, f.book, bookstore.InviteIssueOptions{JoinWire: join, IntendedNode: rootB.NodeID(), HelperInbound: f.inbound, ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("isolated runtime test")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.invite, err = base64.RawURLEncoding.DecodeString(f.issued.View.InviteWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := managerA.ExportInitialCheckpointProof(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	f.proof, err = proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) server(t *testing.T) *Runtime {
	t.Helper()
	// Production rejects port zero. Reserve a local ephemeral test address and
	// retry only a bind collision in the release-to-New interval.
	for attempt := 0; attempt < 5; attempt++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		_ = listener.Close()
		r, err := New(context.Background(), f.a, Options{BookID: f.book, InboundID: f.inbound, Listen: addr, Limits: f.limits, MaxAccepted: 1})
		if err != nil {
			if errors.Is(err, addressInUse) {
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := r.Close(ctx); err != nil {
				t.Error(err)
			}
		})
		return r
	}
	t.Fatal("could not reserve a local runtime listener")
	return nil
}

func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	_, err := conn.Read(buf[:])
	var timeout net.Error
	if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("connection was not closed", err)
	}
}

func TestRealTLSListenerQuotaPauseResumeAndNoImplicitMembership(t *testing.T) {
	f := realFixture(t)
	server := f.server(t)
	addr := server.Status().Addr
	stalled := dial(t, addr)
	awaitStatus(t, server, func(s Status) bool { return s.ServerInUse == 1 })
	overflow := dial(t, addr)
	expectClosed(t, overflow)
	if err := server.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, stalled)
	if s := server.Status(); !s.Paused || s.ServerInUse != 0 || s.Addr != addr {
		t.Fatal("pause did not join while preserving listener", s)
	}
	expectClosed(t, dial(t, addr))
	resumeCtx, cancel := context.WithCancel(context.Background())
	if err := server.Resume(resumeCtx); err != nil {
		t.Fatal(err)
	}
	cancel()
	client := startRuntime(t, context.Background(), f.b, Options{Limits: f.limits})
	result, err := client.RunClient(context.Background(), f.request, f.proof, f.invite, addr, f.inbound)
	if err != nil || result.State != "membership-prepared" || len(result.Membership) == 0 || result.MembershipDigest == "" {
		t.Fatal("actual TCP/TLS exchange failed", result.State, err)
	}
	awaitStatus(t, server, func(s Status) bool { return s.ServerInUse == 0 })
	view, err := f.managerA.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || view.State != enrollment.Consumed || view.InventoryRevision != f.issued.AfterRevision+1 {
		t.Fatal("real exchange did not durably consume invitation", err)
	}
	books, err := f.managerB.List(context.Background(), time.Now().UTC())
	if err != nil || len(books.Books) != 0 {
		t.Fatal("exchange implicitly installed foreign membership", err)
	}
	if client.Status().ClientInUse != 0 {
		t.Fatal("completed client retained slot")
	}
	if err := server.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("Close retained bound listener")
	}
}

// The peer accepts and consumes ClientHello but deliberately sends no TLS data.
// This exercises cancellation of real socket I/O rather than a fake exchange.
func stalledPeer(t *testing.T) (string, <-chan error, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan error, 1), make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			ready <- err
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		var hello [1]byte
		_, err = io.ReadFull(conn, hello[:])
		ready <- err
		_, err = io.Copy(io.Discard, conn)
		done <- err
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String(), ready, done
}

func TestClientQuotaAndSocketCancellation(t *testing.T) {
	f := realFixture(t)
	for _, operation := range []string{"pause", "close", "caller-cancel", "parent-cancel"} {
		t.Run(operation, func(t *testing.T) {
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			r := startRuntime(t, parent, f.b, Options{Limits: f.limits, MaxClients: 1})
			addr, ready, peerDone := stalledPeer(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clientDone := make(chan error, 1)
			go func() {
				_, err := r.RunClient(ctx, f.request, f.proof, f.invite, addr, f.inbound)
				clientDone <- err
			}()
			if err := receiveError(t, ready); err != nil {
				t.Fatal("client never reached actual TLS socket", err)
			}
			if _, err := r.RunClient(context.Background(), f.request, f.proof, f.invite, addr, f.inbound); !errors.Is(err, ErrCapacity) {
				t.Fatal("client quota bypassed", err)
			}
			switch operation {
			case "pause":
				if err := r.Pause(context.Background()); err != nil {
					t.Fatal(err)
				}
				if _, err := r.RunClient(ctx, f.request, f.proof, f.invite, addr, f.inbound); !errors.Is(err, ErrPaused) {
					t.Fatal("paused client admitted", err)
				}
			case "close":
				if err := r.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
			case "caller-cancel":
				cancel()
			case "parent-cancel":
				cancelParent()
			}
			if err := receiveError(t, clientDone); err == nil {
				t.Fatal("canceled stalled TLS exchange succeeded")
			}
			if err := receiveError(t, peerDone); err != nil {
				t.Fatal("socket cancellation did not produce EOF", err)
			}
			awaitStatus(t, r, func(s Status) bool { return s.ClientInUse == 0 })
			if operation == "parent-cancel" {
				if err := r.Close(context.Background()); err != nil || !r.Status().Closed {
					t.Fatal("parent cancellation did not join runtime", err)
				}
			}
		})
	}
}

func TestResumeUsesCurrentStateAndFailureStaysPaused(t *testing.T) {
	f := realFixture(t)
	r := f.server(t)
	addr := r.Status().Addr
	if err := r.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg, err := configstore.LoadStoreExisting(f.a)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := configuredStore(t)
	bad := cfg
	bad.Node.NodeID, bad.Node.PublicKey = other.NodeID().String(), other.Public().PublicKey
	if err := configstore.SaveStore(f.a, bad); err != nil {
		t.Fatal(err)
	}
	if err := r.Resume(context.Background()); !errors.Is(err, ErrIdentity) {
		t.Fatal("resume ignored changed protected configuration", err)
	}
	if s := r.Status(); !s.Paused || s.Addr != addr || s.LastError != "resume_failed" {
		t.Fatal("failed rebuild reopened admission", s)
	}
	expectClosed(t, dial(t, addr))
	if err := configstore.SaveStore(f.a, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := f.managerA.RevokeInvite(context.Background(), f.issued.AfterRevision, f.book, f.issued.View.InviteID, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	if err := r.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	client := startRuntime(t, context.Background(), f.b, Options{Limits: f.limits})
	result, err := client.RunClient(context.Background(), f.request, f.proof, f.invite, addr, f.inbound)
	if err == nil || result.State == "membership-prepared" {
		t.Fatal("rebuild used stale invitation authority", result.State, err)
	}
	view, err := f.managerA.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || view.State != enrollment.Revoked {
		t.Fatal("revoked invite changed during refused exchange", err)
	}
}

func holdStoreLock(t *testing.T, store *statestore.Store) func() {
	t.Helper()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- configstore.WithStoreLock(store, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("could not hold protected store lock", err)
	case <-time.After(3 * time.Second):
		t.Fatal("protected store lock did not start")
	}
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			close(release)
			if err := receiveError(t, done); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(unlock)
	return unlock
}

func TestCanceledRebuildCannotPublishAfterPauseOrClose(t *testing.T) {
	f := realFixture(t)
	for _, operation := range []string{"pause", "close"} {
		t.Run(operation, func(t *testing.T) {
			r := f.server(t)
			if err := r.Pause(context.Background()); err != nil {
				t.Fatal(err)
			}
			unlock := holdStoreLock(t, f.a)
			resumed := make(chan error, 1)
			go func() { resumed <- r.Resume(context.Background()) }()
			deadline := time.Now().Add(3 * time.Second)
			for {
				r.mu.Lock()
				building := r.buildCancel != nil
				r.mu.Unlock()
				if building {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("resume never entered rebuild")
				}
				time.Sleep(time.Millisecond)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
			defer cancel()
			var err error
			if operation == "pause" {
				err = r.Pause(ctx)
			} else {
				err = r.Close(ctx)
			}
			if !errors.Is(err, ErrShutdownIncomplete) {
				t.Fatal("blocked store work reported complete shutdown", err)
			}
			if !r.Status().Paused {
				t.Fatal("incomplete shutdown admitted work")
			}
			unlock()
			if err := receiveError(t, resumed); err == nil {
				t.Fatal("canceled rebuild published stale owner")
			}
			if operation == "pause" {
				if err := r.Pause(context.Background()); err != nil {
					t.Fatal(err)
				}
				expectClosed(t, dial(t, r.Status().Addr))
			} else if err := r.Close(context.Background()); err != nil {
				t.Fatal("later Close could not join original cleanup", err)
			}
			if !r.Status().Paused {
				t.Fatal("stale rebuild reopened admission")
			}
		})
	}
}

func TestCloseReportsPendingClientStoreWorkAndCanJoinLater(t *testing.T) {
	store, _, _ := configuredStore(t)
	r := startRuntime(t, context.Background(), store, Options{})
	unlock := holdStoreLock(t, store)
	clientDone := make(chan error, 1)
	go func() {
		_, err := r.RunClient(context.Background(), "request", nil, nil, "127.0.0.1:1", "main")
		clientDone <- err
	}()
	awaitStatus(t, r, func(s Status) bool { return s.ClientInUse == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := r.Close(ctx); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatal("Close lost ownership of blocked client job", err)
	}
	if s := r.Status(); !s.Closed || !s.Paused || s.ClientInUse != 1 {
		t.Fatal(s)
	}
	unlock()
	if err := receiveError(t, clientDone); err == nil {
		t.Fatal("canceled job continued after store lock release")
	}
	if err := r.Close(context.Background()); err != nil || r.Status().ClientInUse != 0 {
		t.Fatal("repeated Close did not join retained job", err)
	}
}

func TestAlreadyCanceledClientDoesNotWaitForProtectedStore(t *testing.T) {
	store, _, _ := configuredStore(t)
	r := startRuntime(t, context.Background(), store, Options{})
	unlock := holdStoreLock(t, store)
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := make(chan error, 1)
	go func() {
		_, err := r.RunClient(ctx, "request", nil, nil, "127.0.0.1:1", "main")
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("canceled request entered preparation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("already canceled client waited for store lock")
	}
	if r.Status().ClientInUse != 0 {
		t.Fatal("already canceled client retained a slot")
	}
}

func TestUnexpectedListenerFailureCannotResumeDeadAcceptLoop(t *testing.T) {
	f := realFixture(t)
	r := f.server(t)
	if err := r.listener.Close(); err != nil {
		t.Fatal(err)
	}
	awaitStatus(t, r, func(s Status) bool { return s.Paused && s.LastError == "listener_failed" })
	if err := r.Resume(context.Background()); !errors.Is(err, ErrListener) {
		t.Fatal("dead accept loop silently resumed", err)
	}
}

// Gate entry reads the caller's Done channel. Blocking that single read gives
// a deterministic scheduling point without altering the runtime or network.
type gateStepContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (c *gateStepContext) Done() <-chan struct{} {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
	})
	return c.Context.Done()
}

func newGateStepContext(t *testing.T) (*gateStepContext, func()) {
	t.Helper()
	c := &gateStepContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(c.release) }) }
	t.Cleanup(release)
	return c, release
}

func awaitGateStep(t *testing.T, c *gateStepContext) {
	t.Helper()
	select {
	case <-c.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("lifecycle call never reached gate")
	}
}

func TestPauseRetiresResumeThatWinsGateAfterInitialBarrier(t *testing.T) {
	r := startRuntime(t, context.Background(), openStore(t), Options{})
	ctx, release := newGateStepContext(t)
	paused := make(chan error, 1)
	go func() { paused <- r.Pause(ctx) }()
	awaitGateStep(t, ctx)
	if !r.Status().Paused {
		t.Fatal("initial Pause barrier was not applied")
	}
	if err := r.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := receiveError(t, paused); err != nil {
		t.Fatal(err)
	}
	if !r.Status().Paused {
		t.Fatal("Pause returned with admission reopened by intervening Resume")
	}
	if _, err := r.RunClient(context.Background(), "request", nil, nil, "127.0.0.1:1", "main"); !errors.Is(err, ErrPaused) {
		t.Fatal("paused runtime still admitted clients", err)
	}
}

func TestPauseRetiresEarlierResumeStillWaitingForGate(t *testing.T) {
	r := startRuntime(t, context.Background(), openStore(t), Options{})
	if err := r.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, release := newGateStepContext(t)
	resumed := make(chan error, 1)
	go func() { resumed <- r.Resume(ctx) }()
	awaitGateStep(t, ctx)
	if err := r.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := receiveError(t, resumed); !errors.Is(err, ErrPaused) {
		t.Fatal("queued Resume crossed a later Pause barrier", err)
	}
	if !r.Status().Paused {
		t.Fatal("queued Resume reopened admission")
	}
}

func queuedRefresh(t *testing.T, r *Runtime) (uint64, *bootstrapauth.ServerOwner, context.Context) {
	t.Helper()
	r.mu.Lock()
	owner, generation := r.owner, r.generation
	r.mu.Unlock()
	ticket, queued := r.queueRefresh(owner, generation)
	if !queued {
		t.Fatal("active owner refresh did not queue")
	}
	return ticket, owner, generation
}

func refreshWorker(r *Runtime, ctx context.Context, ticket uint64) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer r.refreshJobs.Done()
		done <- r.resumeAtVersion(ctx, ticket)
	}()
	return done
}

func TestQueuedOwnerRefreshCannotReopenExternalPause(t *testing.T) {
	f := realFixture(t)
	r := f.server(t)
	ticket, owner, generation := queuedRefresh(t, r)
	ctx, release := newGateStepContext(t)
	done := refreshWorker(r, ctx, ticket)
	awaitGateStep(t, ctx)
	if err := r.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	release()
	if err := receiveError(t, done); !errors.Is(err, ErrPaused) {
		t.Fatal("queued refresh crossed external Pause", err)
	}
	if !r.Status().Paused {
		t.Fatal("refresh reopened paused runtime")
	}
	if _, queued := r.queueRefresh(owner, generation); queued {
		r.refreshJobs.Done()
		t.Fatal("paused runtime queued another stale refresh")
	}
}

func TestCloseHoldingGateJoinsCanceledQueuedRefresh(t *testing.T) {
	f := realFixture(t)
	r := f.server(t)
	ticket, _, _ := queuedRefresh(t, r)
	if err := r.lockGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	step, release := newGateStepContext(t)
	step.Context = r.ctx
	done := refreshWorker(r, step, ticket)
	awaitGateStep(t, step)
	short, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := r.Close(short); !errors.Is(err, ErrShutdownIncomplete) {
		r.unlockGate()
		release()
		t.Fatal("Close forgot queued refresh ownership", err)
	}
	r.unlockGate()
	// Only Close is currently queued on the gate; the refresh is stopped
	// before its select. Confirm cleanup took the gate before releasing it.
	deadline := time.Now().Add(time.Second)
	for len(r.gate) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(r.gate) != 0 {
		t.Fatal("Close never took lifecycle gate")
	}
	select {
	case <-r.closeDone:
		t.Fatal("Close completed before queued refresh joined")
	default:
	}
	release()
	if err := receiveError(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal("queued refresh waited on gate despite closed runtime", err)
	}
	ctx, end := context.WithTimeout(context.Background(), time.Second)
	defer end()
	if err := r.Close(ctx); err != nil {
		t.Fatal("Close deadlocked while holding gate and joining refresh", err)
	}
}

func TestCloseJoinsOwnerRefreshBlockedOnProtectedStore(t *testing.T) {
	f := realFixture(t)
	r := f.server(t)
	ticket, _, _ := queuedRefresh(t, r)
	unlock := holdStoreLock(t, f.a)
	done := refreshWorker(r, r.ctx, ticket)
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		building := r.buildCancel != nil
		r.mu.Unlock()
		if building {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("refresh did not reach protected rebuild")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := r.Close(ctx); !errors.Is(err, ErrShutdownIncomplete) {
		t.Fatal("Close did not retain blocked refresh", err)
	}
	unlock()
	if err := receiveError(t, done); err == nil {
		t.Fatal("canceled refresh published an owner")
	}
	joined, end := context.WithTimeout(context.Background(), time.Second)
	defer end()
	if err := r.Close(joined); err != nil || !r.Status().Closed || !r.Status().Paused {
		t.Fatal("Close did not join canceled builder", err)
	}
}

func TestRealV2ResultCompletesBeforeAutomaticOwnerRefresh(t *testing.T) {
	f := realFixture(t)
	ctx := context.Background()
	prepared, err := f.managerB.PrepareOperationalJoin(ctx, 1, f.book, "members", f.proof, bookstore.Profile{DisplayName: "Runtime joined applicant"}, 120, 600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	joinWire, err := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	applicant, err := identity.LoadStore(f.b)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := f.managerA.IssueInvite(ctx, f.issued.AfterRevision, f.book, bookstore.InviteIssueOptions{JoinWire: joinWire, IntendedNode: applicant.NodeID(), HelperInbound: f.inbound, ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("runtime owner refresh test")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	inviteWire, err := base64.RawURLEncoding.DecodeString(issued.View.InviteWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	server := f.server(t)
	server.mu.Lock()
	oldOwner, oldGeneration := server.owner, server.generation
	server.mu.Unlock()
	client := startRuntime(t, ctx, f.b, Options{Limits: f.limits})
	result, err := client.RunClient(ctx, prepared.Request.RequestID, f.proof, inviteWire, server.Status().Addr, f.inbound)
	if err != nil || result.State != "joined" || len(result.Checkpoint) == 0 || len(result.Membership) == 0 {
		t.Fatal("automatic refresh interrupted verified Result delivery", result.State, err)
	}
	installed, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil || len(installed.Books) != 1 || installed.Books[0].ID != f.book {
		t.Fatal("joined result preceded durable local installation", err)
	}
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for {
		server.mu.Lock()
		changed := server.changed
		refreshed := server.owner != nil && server.owner != oldOwner && server.generation != oldGeneration && !server.paused && server.accepted == 0
		server.mu.Unlock()
		if refreshed {
			break
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("post-admission owner did not refresh from durable state", server.Status())
		}
	}
	if _, queued := server.queueRefresh(oldOwner, oldGeneration); queued {
		server.refreshJobs.Done()
		t.Fatal("late old owner completion invalidated current generation")
	}
	newProof, err := f.managerA.ExportInitialCheckpointProof(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := newProof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bookstore.VerifyInitialCheckpointProof(ctx, f.book, wire, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := verified.KeySet(applicant.NodeID()); !ok {
		t.Fatal("refresh test did not commit applicant operational keys")
	}
	stalled := dial(t, server.Status().Addr)
	awaitStatus(t, server, func(s Status) bool { return s.ServerInUse == 1 })
	if err := server.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, stalled)
}
