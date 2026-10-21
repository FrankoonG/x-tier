package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type inviteFixture struct {
	m         *Manager
	store     *statestore.Store
	book      string
	revision  int64
	now       time.Time
	applicant *identity.Identity
	join      enrollment.VerifiedJoin
	private   *enrollment.PrivateKey
	options   InviteIssueOptions
}

func newInviteFixture(t *testing.T, admit, helper bool) *inviteFixture {
	t.Helper()
	m, store, created, result, now := initialProofFixture(t)
	applicant := initialProofOtherRoot(t)
	f := &inviteFixture{m: m, store: store, book: created.BookID, revision: result.AfterRevision, now: now, applicant: applicant}
	for _, action := range []membership.Action{membership.Admit, membership.BootstrapAction} {
		if action == membership.Admit && !admit || action == membership.BootstrapAction && !helper {
			continue
		}
		scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
		if action == membership.Admit {
			scope.AdmitSubjects = []identity.NodeID{applicant.NodeID()}
			scope.Groups = []string{"members"}
		} else {
			scope.Targets = []identity.NodeID{m.root.NodeID()}
			scope.Resources = []string{"bootstrap-main"}
		}
		id := "invite-" + string(action)
		grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: id, ID: id, Issuer: m.root.NodeID(), Subject: m.root.NodeID(), Action: action, Scope: scope, PolicyEpoch: 1}
		raw, _ := json.Marshal(grant)
		result, err := m.PublishGovernance(context.Background(), f.revision, f.book, addressbook.CapabilityGrant, raw, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
		f.revision = result.AfterRevision
	}
	result, err := m.PublishGovernance(context.Background(), f.revision, f.book, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
	request, private, err := enrollment.NewJoin(applicant, addressbook.BookID(f.book), "members", now, now.Add(5*time.Minute), enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(private.Destroy)
	f.private = private
	f.join, err = enrollment.VerifyJoin(request.Bytes(), addressbook.BookID(f.book), applicant.NodeID(), now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	f.options = InviteIssueOptions{JoinWire: request.Bytes(), IntendedNode: applicant.NodeID(), HelperInbound: "bootstrap-main", ExpiresAt: now.Add(time.Minute), Bootstrap: []byte("synthetic-private-bootstrap-value-never-public")}
	return f
}

func TestInviteIssuePersistsExactArtifactsWithoutAdmissionOrSecretOutput(t *testing.T) {
	f := newInviteFixture(t, true, true)
	before, err := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, true)
	if err != nil || !preview.Changed || !preview.DryRun || preview.View != nil || preview.AfterRevision != f.revision+1 {
		t.Fatal("issue preview published an artifact or failed", preview, err)
	}
	after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("preview persisted private bootstrap/candidate state")
	}
	issued, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
	if err != nil || issued.View == nil || issued.View.State != enrollment.Pending {
		t.Fatal("issue failed", err)
	}
	f.revision = issued.AfterRevision
	restarted, err := NewManager(f.store, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := restarted.ShowInvite(context.Background(), f.book, issued.View.InviteID, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if view.InviteWireBase64URL != issued.View.InviteWireBase64URL || view.JoinWireBase64URL != issued.View.JoinWireBase64URL || view.GrantID != "enroll-"+view.InviteID {
		t.Fatal("restart changed the exact invitation/recipe")
	}
	list, err := restarted.ListInvites(context.Background(), f.book, f.now)
	if err != nil || len(list.Invites) != 1 || list.Revision != f.revision || list.Invites[0].InviteWireBase64URL != "" {
		t.Fatal("inventory list failed or inlined unbounded artifacts", err)
	}
	var entry bookEntry
	if err := restarted.locked(context.Background(), func() error { current, e := restarted.loadLocked(true); entry = current.Books[f.book]; return e }); err != nil {
		t.Fatal(err)
	}
	authority, err := issueInviteAuthority(entry, f.options.HelperInbound, f.now)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := base64.RawURLEncoding.DecodeString(view.InviteWireBase64URL)
	verified, err := enrollment.VerifyInvite(context.Background(), wire, f.join, f.m.root.NodeID(), authority, f.now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	secret, err := enrollment.OpenBootstrap(context.Background(), verified, f.private, authority, f.now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	plaintext, err := secret.CopyForBootstrap()
	defer clear(plaintext)
	if err != nil || !bytes.Equal(plaintext, f.options.Bootstrap) {
		t.Fatal("HPKE recipient did not recover the exact bootstrap value", err)
	}
	decision, err := restarted.EvaluateGovernance(context.Background(), f.book, membership.Request{Subject: f.applicant.NodeID(), Action: membership.Membership}, f.now)
	if err != nil || decision.State == membership.Ready {
		t.Fatal("issuing invitation implicitly admitted applicant", err)
	}
	privateInventory, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	public, _ := json.Marshal([]any{issued, view, list})
	for _, output := range [][]byte{privateInventory, public, []byte(fmt.Sprintf("%+v %#v", f.options, f.options))} {
		if bytes.Contains(output, f.options.Bootstrap) || bytes.Contains(output, []byte(base64.StdEncoding.EncodeToString(f.options.Bootstrap))) {
			t.Fatal("plaintext bootstrap escaped its explicit secret boundary")
		}
	}
	if _, err := json.Marshal(f.options); !errors.Is(err, ErrSecretExport) {
		t.Fatal("secret-bearing options serialized")
	}
	if _, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false); !errors.Is(err, &enrollment.Error{Reason: enrollment.Replay}) {
		t.Fatal("same join reissued another random invite", err)
	}
	late, err := restarted.ShowInvite(context.Background(), f.book, view.InviteID, f.now.Add(2*time.Hour))
	if err != nil || !late.Expired || late.InviteWireBase64URL != view.InviteWireBase64URL {
		t.Fatal("expired signed artifact was lost or made live", err)
	}
}

func TestInviteIssueRequiresExactCurrentCapabilitiesAndExplicitRecipient(t *testing.T) {
	for _, scenario := range []string{"no-admit", "no-helper", "wrong-helper", "wrong-node", "wrong-book", "wrong-group", "expired-join", "expired-proof", "empty-bootstrap", "canceled", "stale-cas"} {
		t.Run(scenario, func(t *testing.T) {
			f := newInviteFixture(t, scenario != "no-admit", scenario != "no-helper")
			options := f.options
			ctx := context.Background()
			at := f.now
			revision := f.revision
			switch scenario {
			case "wrong-helper":
				options.HelperInbound = "bootstrap-other"
			case "wrong-node":
				options.IntendedNode = f.m.root.NodeID()
			case "wrong-book", "wrong-group":
				book, group := f.book, "members"
				if scenario == "wrong-book" {
					book = strings.Repeat("a", 64)
				} else {
					group = "other"
				}
				request, key, err := enrollment.NewJoin(f.applicant, addressbook.BookID(book), group, f.now, f.now.Add(5*time.Minute), enrollmentLimits())
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				options.JoinWire = request.Bytes()
			case "expired-join":
				at = f.now.Add(6 * time.Minute)
				options.ExpiresAt = at.Add(time.Minute)
			case "expired-proof":
				at = f.now.Add(301 * time.Second)
				options.ExpiresAt = at.Add(time.Minute)
				request, key, err := enrollment.NewJoin(f.applicant, addressbook.BookID(f.book), "members", at, at.Add(5*time.Minute), enrollmentLimits())
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				options.JoinWire = request.Bytes()
			case "empty-bootstrap":
				options.Bootstrap = nil
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "stale-cas":
				revision--
			}
			before, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
			if _, err := f.m.IssueInvite(ctx, revision, f.book, options, at, false); err == nil {
				t.Fatal("invalid scope/state issued invitation")
			}
			after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
			if !bytes.Equal(before, after) {
				t.Fatal("rejected issuance changed protected inventory")
			}
		})
	}
}

func TestInviteUnknownCommitRecoversOriginalCiphertextAndCAS(t *testing.T) {
	for _, stage := range []string{"before-journal", "after-journal", "after-fence", "after-data"} {
		t.Run(stage, func(t *testing.T) {
			f := newInviteFixture(t, true, true)
			f.m.fault = func(point string) error {
				if point == stage {
					return errors.New("injected invite persistence boundary")
				}
				return nil
			}
			result, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
			if err == nil || result.View != nil {
				t.Fatal("failed issuance published success/candidate")
			}
			advanced := stage == "after-fence" || stage == "after-data"
			if advanced && (!errors.Is(err, &enrollment.Error{Reason: enrollment.CommitUnknown}) || !errors.Is(err, statestore.ErrCommitOutcomeUnknown)) {
				t.Fatal("lost shared unknown-commit classification", err)
			}
			var candidate []byte
			if advanced {
				journal, _ := f.store.Read(statestore.BookPending, MaxInventoryBytes+4096)
				var pending pendingJournal
				if strictDecode(journal, &pending) != nil {
					t.Fatal("invalid journal")
				}
				candidate = bytes.Clone(pending.Candidate)
			}
			restarted, _ := NewManager(f.store, f.m.root)
			list, err := restarted.ListInvites(context.Background(), f.book, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if !advanced {
				if len(list.Invites) != 0 || list.Revision != f.revision {
					t.Fatal("unfenced candidate became accepted invitation")
				}
				return
			}
			if len(list.Invites) != 1 || list.Revision != f.revision+1 {
				t.Fatal("fenced invitation was lost")
			}
			actual, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
			if !bytes.Equal(actual, candidate) {
				t.Fatal("recovery regenerated random invitation instead of exact journal candidate")
			}
			show, err := restarted.ShowInvite(context.Background(), f.book, list.Invites[0].InviteID, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if show.InviteWireBase64URL == "" || show.JoinWireBase64URL == "" {
				t.Fatal("unknown-outcome public readback lost exact artifacts")
			}
			var book bookEntry
			if err := restarted.locked(context.Background(), func() error { inv, e := restarted.loadLocked(true); book = inv.Books[f.book]; return e }); err != nil {
				t.Fatal(err)
			}
			authority, err := issueInviteAuthority(book, f.options.HelperInbound, f.now)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := base64.RawURLEncoding.DecodeString(show.InviteWireBase64URL)
			verified, err := enrollment.VerifyInvite(context.Background(), wire, f.join, f.m.root.NodeID(), authority, f.now, enrollmentLimits())
			if err != nil {
				t.Fatal(err)
			}
			secret, err := enrollment.OpenBootstrap(context.Background(), verified, f.private, authority, f.now, enrollmentLimits())
			if err != nil {
				t.Fatal(err)
			}
			plain, err := secret.CopyForBootstrap()
			secret.Destroy()
			if err != nil || !bytes.Equal(plain, f.options.Bootstrap) {
				clear(plain)
				t.Fatal("unknown commit readback did not preserve recipient ciphertext", err)
			}
			clear(plain)
			if _, err := restarted.IssueInvite(context.Background(), list.Revision, f.book, f.options, f.now, false); !errors.Is(err, &enrollment.Error{Reason: enrollment.Replay}) {
				t.Fatal("unknown-outcome retry generated another invitation", err)
			}
		})
	}
}

func TestInviteIssueRejectsArtifactsBeyondDirectBootstrapProfile(t *testing.T) {
	f := newInviteFixture(t, true, true)
	f.options.Bootstrap = bytes.Repeat([]byte{'s'}, 16<<10)
	before, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	for _, dry := range []bool{true, false} {
		if _, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, dry); !errors.Is(err, ErrLimit) {
			t.Fatal("oversize direct profile invite was publishable", dry, err)
		}
	}
	after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("oversize invite persisted a candidate/artifact")
	}
}

// This collects genuine enrollment.Issue artifacts without a fake authority.
// The final fixture publishes their whole batch through the real book fence.
type inviteArtifactCollector struct {
	authority enrollment.Authority
	entry     enrollment.Entry
}

func (c *inviteArtifactCollector) Transact(ctx context.Context, fn func(enrollment.Transaction) error) error {
	return fn(c)
}
func (c *inviteArtifactCollector) Authority() enrollment.Authority   { return c.authority }
func (*inviteArtifactCollector) Channel() enrollment.ChannelVerifier { return nil }
func (*inviteArtifactCollector) Issuer() enrollment.MembershipIssuer { return nil }
func (*inviteArtifactCollector) Get(enrollment.InviteKey) (enrollment.Entry, bool, error) {
	return enrollment.Entry{}, false, nil
}
func (*inviteArtifactCollector) FindJoin(addressbook.BookID, addressbook.Digest) (enrollment.InviteKey, bool, error) {
	return enrollment.InviteKey{}, false, nil
}
func (*inviteArtifactCollector) PendingCount(addressbook.BookID, identity.NodeID) (int, int, error) {
	return 0, 0, nil
}
func (*inviteArtifactCollector) StoredCount(addressbook.BookID, identity.NodeID) (int, int, error) {
	return 0, 0, nil
}
func (c *inviteArtifactCollector) CreatePending(entry enrollment.Entry) error {
	c.entry = cloneInviteEntry(entry)
	return nil
}
func (*inviteArtifactCollector) CommitConsumed(enrollment.Entry) error { return ErrInvalid }

func TestInviteAllTombstonesCountTowardProtectedBound(t *testing.T) {
	f := newInviteFixture(t, true, true)
	var current inventory
	if err := f.m.locked(context.Background(), func() error { var e error; current, e = f.m.loadLocked(true); return e }); err != nil {
		t.Fatal(err)
	}
	book := current.Books[f.book]
	authority, err := issueInviteAuthority(book, f.options.HelperInbound, f.now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := addressbook.NewIdentitySigner(f.m.root)
	secret, err := enrollment.NewBootstrapSecret(f.options.Bootstrap, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	book.Invites = map[string]inviteEntry{}
	for range MaxInvitesPerBook {
		request, key, err := enrollment.NewJoin(f.applicant, addressbook.BookID(f.book), "members", f.now, f.now.Add(5*time.Minute), enrollmentLimits())
		if err != nil {
			t.Fatal(err)
		}
		key.Destroy()
		join, err := enrollment.VerifyJoin(request.Bytes(), addressbook.BookID(f.book), f.applicant.NodeID(), f.now, enrollmentLimits())
		if err != nil {
			t.Fatal(err)
		}
		collector := &inviteArtifactCollector{authority: authority}
		invite, err := enrollment.Issue(context.Background(), enrollment.Config{Sponsor: f.m.root.NodeID(), KeyID: "governance-root", KeyEpoch: 1, Signer: signer, Authority: authority, Store: collector, Clock: func() time.Time { return f.now }, Limits: enrollmentLimits()}, join, []enrollment.Helper{{NodeID: f.m.root.NodeID(), InboundID: f.options.HelperInbound}}, f.now.Add(time.Minute), secret)
		if err != nil {
			t.Fatal(err)
		}
		h := invite.Header()
		collector.entry.State = enrollment.Revoked
		book.Invites[h.InviteID] = inviteEntry{Entry: collector.entry, GrantID: "enroll-" + h.InviteID, IssuedAt: h.IssuedAt, MembershipPolicyEpoch: 1, MembershipNotBefore: h.IssuedAt, MembershipExpiresAt: h.ExpiresAt}
	}
	if err := f.m.locked(context.Background(), func() error {
		next := advancedInventory(current)
		next.Books[f.book] = book
		return f.m.commitLocked(current, next)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.IssueInvite(context.Background(), f.revision+1, f.book, f.options, f.now, false); !errors.Is(err, ErrLimit) {
		t.Fatal("revoked tombstones were ignored to reclaim invitation slots", err)
	}
	list, err := f.m.ListInvites(context.Background(), f.book, f.now.Add(2*time.Hour))
	if err != nil || len(list.Invites) != MaxInvitesPerBook {
		t.Fatal("retained inventory did not remain bounded/readable", err)
	}
}

func TestInviteConsumedValidationRequiresExactFrozenGrant(t *testing.T) {
	f := newInviteFixture(t, true, true)
	issued, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	var current inventory
	if err := f.m.locked(context.Background(), func() error { var e error; current, e = f.m.loadLocked(true); return e }); err != nil {
		t.Fatal(err)
	}
	book := current.Books[f.book]
	book.Invites = cloneInviteEntries(book.Invites)
	saved := book.Invites[issued.View.InviteID]
	header, payload, err := inviteMembershipRecipe(book, saved, f.join)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := addressbook.NewIdentitySigner(f.m.root)
	grant, err := membership.Sign(header, payload, signer, book.Governance.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	state, err := restoreGovernance(book)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = membership.Apply(context.Background(), state, grant.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveGovernance(&book, state); err != nil {
		t.Fatal(err)
	}
	saved.Entry.State = enrollment.Consumed
	saved.Entry.Membership = grant.Bytes()
	saved.Entry.ChannelBinding = addressbook.Digest(strings.Repeat("a", 64))
	book.Invites[issued.View.InviteID] = saved
	if err := f.m.locked(context.Background(), func() error {
		next := advancedInventory(current)
		next.Books[f.book] = book
		return f.m.commitLocked(current, next)
	}); err != nil {
		t.Fatal("legitimate future consumer commit was incompatible with stored invitation", err)
	}
	if _, err := f.m.RevokeInvite(context.Background(), issued.AfterRevision+1, f.book, issued.View.InviteID, f.now, false); !errors.Is(err, ErrInviteConsumed) {
		t.Fatal("pending revoke reinterpreted an already consumed grant", err)
	}
	bad := book
	bad.Invites = cloneInviteEntries(book.Invites)
	wrong := saved
	payload.Scope.Groups = []string{"other"}
	raw, _ := canonicalPublic(payload)
	forged, err := addressbook.Sign(header, raw, signer, book.Governance.Parameters.Records)
	if err != nil {
		t.Fatal(err)
	}
	wrong.Entry.Membership = forged.Bytes()
	bad.Invites[issued.View.InviteID] = wrong
	if err := f.m.validateInviteEntries(bad); err == nil {
		t.Fatal("consumed state accepted a different root-signed grant recipe")
	}
}

func TestInviteRevokeIsIdempotentAndRetainsReplayTombstone(t *testing.T) {
	f := newInviteFixture(t, true, true)
	issued, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := f.m.RevokeInvite(context.Background(), issued.AfterRevision, f.book, issued.View.InviteID, f.now, true)
	if err != nil || !preview.Changed || preview.View.State != enrollment.Revoked {
		t.Fatal("revoke preview failed", err)
	}
	still, err := f.m.ShowInvite(context.Background(), f.book, issued.View.InviteID, f.now)
	if err != nil || still.State != enrollment.Pending {
		t.Fatal("preview revoked pending state", err)
	}
	revoked, err := f.m.RevokeInvite(context.Background(), issued.AfterRevision, f.book, issued.View.InviteID, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.m.RevokeInvite(context.Background(), revoked.AfterRevision, f.book, issued.View.InviteID, f.now, false)
	if err != nil || again.Changed || again.AfterRevision != revoked.AfterRevision {
		t.Fatal("repeat revoke advanced CAS", err)
	}
	if again.View.InviteWireBase64URL != issued.View.InviteWireBase64URL {
		t.Fatal("revocation replaced historical signed artifact")
	}
	if _, err := f.m.IssueInvite(context.Background(), again.AfterRevision, f.book, f.options, f.now, false); !errors.Is(err, &enrollment.Error{Reason: enrollment.Replay}) {
		t.Fatal("revoked join identity reissued", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.m.RevokeInvite(ctx, again.AfterRevision, f.book, issued.View.InviteID, f.now, false); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled revoke ignored context", err)
	}
}

func TestInviteConcurrentManagersCommitOneCASWinner(t *testing.T) {
	f := newInviteFixture(t, true, true)
	otherStore, err := statestore.Open(f.store.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	defer otherStore.Close()
	other, err := NewManager(otherStore, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for _, manager := range []*Manager{f.m, other} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := manager.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	wins, conflicts := 0, 0
	for err := range results {
		if err == nil {
			wins++
		} else if errors.Is(err, ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatal("independent handles did not serialize book CAS", wins, conflicts)
	}
}

func TestInviteHistoricalValidationSurvivesAuthorityRevocationAndRejectsTampering(t *testing.T) {
	f := newInviteFixture(t, true, true)
	issued, err := f.m.IssueInvite(context.Background(), f.revision, f.book, f.options, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	revoke := membership.Revocation{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: membership.GovernanceRevocations, Issuer: f.m.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: f.m.root.NodeID(), ID: "invite-admit"}}}}
	raw, _ := json.Marshal(revoke)
	result, err := f.m.PublishGovernance(context.Background(), issued.AfterRevision, f.book, addressbook.Revocation, raw, 300, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.ShowInvite(context.Background(), f.book, issued.View.InviteID, f.now.Add(2*time.Hour)); err != nil {
		t.Fatal("known revoked authority prevented historical artifact integrity/readback", err)
	}
	request, key, err := enrollment.NewJoin(f.applicant, addressbook.BookID(f.book), "members", f.now, f.now.Add(5*time.Minute), enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	options := f.options
	options.JoinWire = request.Bytes()
	if _, err := f.m.IssueInvite(context.Background(), result.AfterRevision, f.book, options, f.now, false); err == nil {
		t.Fatal("historical issuance authority became new permission")
	}
	var original bookEntry
	if err := f.m.locked(context.Background(), func() error { inv, e := f.m.loadLocked(true); original = inv.Books[f.book]; return e }); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"wire", "digest", "join", "recipe", "state"} {
		t.Run(change, func(t *testing.T) {
			candidate := original
			candidate.Invites = cloneInviteEntries(original.Invites)
			saved := candidate.Invites[issued.View.InviteID]
			switch change {
			case "wire":
				saved.Entry.InviteWire[0] ^= 1
			case "digest":
				saved.Entry.InviteDigest = addressbook.Digest(strings.Repeat("a", 64))
			case "join":
				saved.Entry.JoinWire = nil
			case "recipe":
				saved.GrantID = "other"
			case "state":
				saved.Entry.State = "unknown"
			}
			candidate.Invites[issued.View.InviteID] = saved
			if err := f.m.validateInviteEntries(candidate); err == nil {
				t.Fatal("inconsistent protected invitation accepted")
			}
			if err := f.m.validateInviteEntries(original); err != nil {
				t.Fatal("candidate mutation changed original snapshot", err)
			}
		})
	}
}
