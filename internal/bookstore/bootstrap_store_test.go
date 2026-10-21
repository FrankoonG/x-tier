package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type durableBootstrapFixture struct {
	a, b                   *Manager
	book, request, inbound string
	issued                 InviteResult
	proof, invite          []byte
	limits                 bootstrapauth.Limits
}

func newDurableBootstrapFixture(t *testing.T) *durableBootstrapFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	a, _ := bookTestManager(t)
	store, err := statestore.Open(filepath.Join(t.TempDir(), "applicant.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{67}, 32))
	root, _ := identity.FromSeed(seed)
	b, err := NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	created, err := a.Create(ctx, 0, bookTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.InitGovernance(ctx, created.AfterRevision, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := b.PrepareJoin(ctx, 0, created.BookID, "members", 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f := &durableBootstrapFixture{a: a, b: b, book: created.BookID, request: prepared.Request.RequestID, inbound: "bootstrap-main", limits: bootstrapauth.Limits{MaxSessions: 4, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}}
	for _, action := range []membership.Action{membership.Admit, membership.BootstrapAction} {
		scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
		if action == membership.Admit {
			scope.AdmitSubjects = []identity.NodeID{b.root.NodeID()}
			scope.Groups = []string{"members"}
		} else {
			scope.Targets = []identity.NodeID{a.root.NodeID()}
			scope.Resources = []string{f.inbound}
		}
		id := "live-" + string(action)
		grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: id, ID: id, Issuer: a.root.NodeID(), Subject: a.root.NodeID(), Action: action, Scope: scope, PolicyEpoch: 1}
		raw, _ := json.Marshal(grant)
		result, err = a.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.CapabilityGrant, raw, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	result, err = a.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	join, _ := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	f.issued, err = a.IssueInvite(ctx, result.AfterRevision, f.book, InviteIssueOptions{JoinWire: join, IntendedNode: b.root.NodeID(), HelperInbound: f.inbound, ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("isolated synthetic bootstrap configuration")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.invite, err = base64.RawURLEncoding.DecodeString(f.issued.View.InviteWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := a.ExportInitialCheckpointProof(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	f.proof, err = proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *durableBootstrapFixture) exchange(t *testing.T, owner *bootstrapauth.ServerOwner) (bootstrapauth.Outcome, error, bootstrapauth.Outcome, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cfg, release, err := f.b.PrepareBootstrapClient(ctx, f.request, f.proof, f.invite, f.inbound, ctx, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type result struct {
		out bootstrapauth.Outcome
		err error
	}
	completed := make(chan result, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			completed <- result{err: err}
			return
		}
		out, err := owner.Accept(ctx, raw, cfg.Ingress)
		completed <- result{out, err}
	}()
	raw, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, clientErr := bootstrapauth.RunClient(ctx, raw, cfg)
	select {
	case server := <-completed:
		return client, clientErr, server.out, server.err
	case <-ctx.Done():
		t.Fatal("real bootstrap storage exchange did not join")
		return bootstrapauth.Outcome{}, ctx.Err(), bootstrapauth.Outcome{}, ctx.Err()
	}
}
func (f *durableBootstrapFixture) owner(t *testing.T) *bootstrapauth.ServerOwner {
	t.Helper()
	owner, err := f.a.NewBootstrapServer(context.Background(), f.book, f.inbound, context.Background(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return owner
}

func TestRealBootstrapTLSConsumesInviteAndPublishesExactGrantInOneTransaction(t *testing.T) {
	f := newDurableBootstrapFixture(t)
	owner := f.owner(t)
	client, clientErr, server, serverErr := f.exchange(t, owner)
	if clientErr != nil || serverErr != nil || client.State != "membership-prepared" || server.State != client.State || len(client.Membership) == 0 || !bytes.Equal(client.Membership, server.Membership) || client.MembershipDigest != server.MembershipDigest {
		t.Fatal("real TLS+protected consumption failed", client, clientErr, server, serverErr)
	}
	restarted, err := NewManager(f.a.store, f.a.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := restarted.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || view.State != enrollment.Consumed || view.InventoryRevision != f.issued.AfterRevision+1 {
		t.Fatal("consumed state did not survive restart", view, err)
	}
	var stored []byte
	err = restarted.locked(context.Background(), func() error {
		current, err := restarted.loadLocked(true)
		if err != nil {
			return err
		}
		book := current.Books[f.book]
		saved := book.Invites[view.InviteID]
		stored = saved.Entry.Membership
		state, err := restoreGovernance(book)
		if err != nil {
			return err
		}
		head, ok := state.Head(addressbook.MembershipGrant, f.a.root.NodeID().String(), view.GrantID)
		if !ok || head.Digest != client.MembershipDigest {
			return ErrIntegrity
		}
		wire, ok := state.Record(head)
		if !ok || !bytes.Equal(wire, stored) {
			return ErrIntegrity
		}
		return nil
	})
	if err != nil || !bytes.Equal(stored, client.Membership) {
		t.Fatal("grant and invite were not committed together", err)
	}
	if books, err := f.b.List(context.Background(), time.Now().UTC()); err != nil || len(books.Books) != 0 {
		t.Fatal("received grant silently installed a foreign book", err)
	}
	client, _, _, serverErr = f.exchange(t, owner)
	if serverErr == nil || client.State == "membership-prepared" {
		t.Fatal("consumed invite replayed on fresh TLS")
	}
	if owner.InUse() != 0 {
		t.Fatal("bootstrap owner leaked session slot")
	}
}

func TestRealBootstrapUnknownCommitReadbackDoesNotRepublishMembership(t *testing.T) {
	f := newDurableBootstrapFixture(t)
	owner := f.owner(t)
	f.a.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("synthetic durable consume interruption")
		}
		return nil
	}
	client, clientErr, server, serverErr := f.exchange(t, owner)
	if clientErr != nil || client.State != "commit-unknown" || server.State != "commit-unknown" || !errors.Is(serverErr, &enrollment.Error{Reason: enrollment.CommitUnknown}) {
		t.Fatal("uncertain durable consumption misreported", client, clientErr, server, serverErr)
	}
	f.a.fault = nil
	restarted, _ := NewManager(f.a.store, f.a.root)
	view, err := restarted.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || view.State != enrollment.Consumed || view.InventoryRevision != f.issued.AfterRevision+1 {
		t.Fatal("fenced consume did not recover", view, err)
	}
	_, _, _, err = f.exchange(t, owner)
	if err == nil {
		t.Fatal("unknown commit retried as another consumption")
	}
	latest, err := restarted.ShowInvite(context.Background(), f.book, view.InviteID, time.Now().UTC())
	if err != nil || latest.InventoryRevision != view.InventoryRevision {
		t.Fatal("readback/retry republished membership", err)
	}
}

func TestBootstrapClientUsesStoredBookAndActivePrivateRequest(t *testing.T) {
	f := newDurableBootstrapFixture(t)
	ctx := context.Background()
	if _, err := f.b.CancelJoin(ctx, 1, f.request, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	if _, release, err := f.b.PrepareBootstrapClient(ctx, f.request, f.proof, f.invite, f.inbound, ctx, f.limits); err == nil {
		release()
		t.Fatal("canceled local enrollment key used for live root proof")
	}
}

type changedBootstrapAuthorityConsumer struct {
	fixture *durableBootstrapFixture
	change  string
}

func (c changedBootstrapAuthorityConsumer) Consume(ctx context.Context, call bootstrapauth.ConsumeCall) (bootstrapauth.Artifacts, error) {
	f := c.fixture
	if c.change == "checkpoint" {
		if _, err := f.a.PublishGovernance(ctx, f.issued.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 300, time.Now().UTC(), false); err != nil {
			return bootstrapauth.Artifacts{}, err
		}
	} else {
		err := f.a.locked(ctx, func() error {
			current, err := f.a.loadLocked(true)
			if err != nil {
				return err
			}
			book := current.Books[f.book]
			g := *book.Governance
			binding, err := NewGovernanceTrust(f.a.root, book.Genesis, initialGovernancePolicy(book), g.Parameters, g.Options, time.Now().UTC(), time.Unix(int64(g.Anchor.Admin.ExpiresAt), 0).Add(-time.Minute))
			if err != nil {
				return err
			}
			g.TrustBinding = binding.Bytes()
			book.Governance = &g
			next := advancedInventory(current)
			next.Books[f.book] = book
			return f.a.commitLocked(current, next)
		})
		if err != nil {
			return bootstrapauth.Artifacts{}, err
		}
	}
	return (bootstrapStoreProvider{manager: f.a, bookID: f.book, inbound: f.inbound}).Consume(ctx, call)
}

func TestCurrentAuthorityProofMustMatchLiveTLSAtProtectedClaim(t *testing.T) {
	for _, change := range []string{"checkpoint", "trust-binding"} {
		t.Run(change, func(t *testing.T) {
			f := newDurableBootstrapFixture(t)
			p := bootstrapStoreProvider{manager: f.a, bookID: f.book, inbound: f.inbound}
			var keys nodekeys.VerifiedKeySet
			var material *nodekeys.KeyMaterial
			var public bootstrapPublicSnapshot
			if err := p.withEntry(context.Background(), func(book bookEntry) error {
				var err error
				keys, err = f.a.verifiedKeys(book, time.Now().UTC())
				if err != nil {
					return err
				}
				public, err = publicBootstrapSnapshot(book, keys, f.inbound, time.Now().UTC())
				if err != nil {
					return err
				}
				material, err = nodekeys.ImportFromSecretStore(book.Material, keys)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			owner, err := bootstrapauth.NewServerOwner(bootstrapauth.ServerConfig{BookID: addressbook.BookID(f.book), ServerNodeID: f.a.root.NodeID(), ServerKeySet: keys, Material: material, Authority: public, AuthProvider: public, Recipes: p, Consumer: changedBootstrapAuthorityConsumer{fixture: f, change: change}, Revocation: context.Background(), Clock: time.Now, Limits: f.limits, EnrollmentLimits: enrollmentLimits()})
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(context.Background())
			client, _, _, serverErr := f.exchange(t, owner)
			if serverErr == nil || client.State == "membership-prepared" {
				t.Fatal("changed authority accepted stale live proof", client, serverErr)
			}
			view, err := f.a.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
			if err != nil || view.State != enrollment.Pending || view.InventoryRevision != f.issued.AfterRevision+1 {
				t.Fatal("stale proof consumed or republished state", view, err)
			}
		})
	}
}

func TestBootstrapPublishedAuthorityAvoidsStoreLockButStillExpires(t *testing.T) {
	f := newDurableBootstrapFixture(t)
	p := bootstrapStoreProvider{manager: f.a, bookID: f.book, inbound: f.inbound}
	var public bootstrapPublicSnapshot
	if err := p.withEntry(context.Background(), func(book bookEntry) error {
		keys, err := f.a.verifiedKeys(book, time.Now().UTC())
		if err != nil {
			return err
		}
		public, err = publicBootstrapSnapshot(book, keys, f.inbound, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg, release, err := f.b.PrepareBootstrapClient(context.Background(), f.request, f.proof, f.invite, f.inbound, context.Background(), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	entered, unblock, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- f.a.locked(context.Background(), func() error { close(entered); <-unblock; return nil })
	}()
	<-entered
	defer func() {
		close(unblock)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	type result struct {
		snapshot bootstrapauth.SecuritySnapshot
		err      error
	}
	checked := make(chan result, 1)
	go func() {
		snapshot, err := public.Snapshot(context.Background(), cfg.Join, cfg.Invite.Header(), bootstrapauth.MonitorPhase, time.Now().UTC())
		checked <- result{snapshot, err}
	}()
	select {
	case got := <-checked:
		if got.err != nil || !got.snapshot.Admit.Valid() || !got.snapshot.Helper.Valid() {
			t.Fatal("published current authority refused", got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("authorization monitor waited for protected-store transaction")
	}
	if _, err := public.Snapshot(context.Background(), cfg.Join, cfg.Invite.Header(), bootstrapauth.MonitorPhase, time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatal("public authority cache renewed expired evidence")
	}
}
