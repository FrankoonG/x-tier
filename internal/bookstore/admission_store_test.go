package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type acceptanceFixture struct {
	f                     *admissionFixture
	request               string
	member, invite, proof []byte
	beforeRevision        int64
}

func newAcceptanceFixture(t *testing.T) *acceptanceFixture {
	t.Helper()
	ctx := context.Background()
	d := newDurableBootstrapFixture(t)
	now := time.Now().UTC()
	prepared, err := d.b.PrepareOperationalJoin(ctx, 1, d.book, "members", d.proof, Profile{DisplayName: "Installed applicant"}, 120, 600, now, false)
	if err != nil {
		t.Fatal(err)
	}
	joinRaw, _ := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	join, err := enrollment.VerifyJoin(joinRaw, addressbook.BookID(d.book), d.b.root.NodeID(), now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	issued, err := d.a.IssueInvite(ctx, d.issued.AfterRevision, d.book, InviteIssueOptions{JoinWire: joinRaw, IntendedNode: d.b.root.NodeID(), HelperInbound: d.inbound, ExpiresAt: now.Add(60 * time.Second), Bootstrap: []byte("synthetic installation payload")}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	// IssueInvite advances its clock through protected-store work. A request
	// prepared near a second boundary can therefore have a later signed issue
	// second; subsequent proof/candidate/accept checks must use a fresh clock.
	now = time.Now().UTC()
	f := &admissionFixture{base: d, join: join, now: now}
	f.baseline, err = VerifyInitialCheckpointProof(ctx, d.book, d.proof, now)
	if err != nil {
		t.Fatal(err)
	}
	f.records, _ = join.OperationalRecords()
	if err := d.a.locked(ctx, func() error {
		inventory, err := d.a.loadLocked(true)
		if err == nil {
			f.book = inventory.Books[d.book]
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	saved := f.book.Invites[issued.View.InviteID]
	authority, err := f.baseline.EnrollmentAuthority(enrollment.Helper{NodeID: d.a.root.NodeID(), InboundID: d.inbound})
	if err != nil {
		t.Fatal(err)
	}
	f.invite, err = enrollment.VerifyInvite(ctx, saved.Entry.InviteWire, join, d.a.root.NodeID(), authority, now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	header, payload, err := inviteMembershipRecipe(f.book, saved, join)
	if err != nil {
		t.Fatal(err)
	}
	f.recipe = bootstrapauth.GrantRecipe{Header: header, Payload: payload}
	signer, _ := addressbook.NewIdentitySigner(d.a.root)
	f.member, err = membership.Sign(header, payload, signer, f.book.Governance.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	f.proof = f.candidate(t, f.records.KeySet, nil)
	proof, err := f.proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &acceptanceFixture{f: f, request: prepared.Request.RequestID, member: f.member.Bytes(), invite: f.invite.Bytes(), proof: proof, beforeRevision: prepared.AfterRevision}
}

func TestAcceptanceFixtureUsesPostIssuanceClockAcrossSecondBoundary(t *testing.T) {
	f := newAcceptanceFixture(t)
	issued := time.Unix(int64(f.f.invite.Header().IssuedAt), 0).UTC()
	if f.f.now.Before(issued) {
		t.Fatal("acceptance fixture retained a pre-issuance clock")
	}
	authority, err := f.f.baseline.EnrollmentAuthority(enrollment.Helper{NodeID: f.f.base.a.root.NodeID(), InboundID: f.f.base.inbound})
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the old fixture's stale-second input deterministically, without
	// sleeping or altering production clocks/timeouts. Header skew permits this
	// one-second difference, but current authority correctly refuses issuance
	// from its future. The test fixture must not weaken that production check.
	before := issued.Add(-time.Nanosecond)
	if _, err := enrollment.VerifyInvite(context.Background(), f.invite, f.f.join, f.f.base.a.root.NodeID(), authority, before, enrollmentLimits()); !errors.Is(err, &enrollment.Error{Reason: enrollment.Unauthorized}) {
		t.Fatal("stale pre-issuance clock did not reproduce the authorization failure", err)
	}
	if _, err := enrollment.VerifyInvite(context.Background(), f.invite, f.f.join, f.f.base.a.root.NodeID(), authority, f.f.now, enrollmentLimits()); err != nil {
		t.Fatal("post-issuance fixture clock refused signed invitation", err)
	}
}
func (f *acceptanceFixture) accept(t *testing.T) JoinAcceptanceResult {
	t.Helper()
	result, err := f.f.base.b.AcceptJoinResult(context.Background(), f.request, f.invite, f.member, f.proof, f.f.now)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestJoinAcceptanceInstallsForeignBookAndClearsPendingSecrets(t *testing.T) {
	f := newAcceptanceFixture(t)
	b := f.f.base.b
	result := f.accept(t)
	if !result.Changed || result.State != "completed" || result.BeforeRevision != f.beforeRevision || result.AfterRevision != f.beforeRevision+1 || result.MembershipDigest != f.f.member.Digest() {
		t.Fatal("installation result missing", result)
	}
	restarted, err := NewManager(b.store, b.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.locked(context.Background(), func() error {
		current, err := restarted.loadLocked(true)
		if err != nil {
			return err
		}
		pending := current.JoinRequests[f.request]
		book := current.Books[f.f.base.book]
		if pending.Completed == nil || pending.Canceled || len(pending.Material) != 0 || pending.Operational == nil || len(pending.Operational.Material) != 0 || len(book.Material) == 0 || book.Genesis.Genesis.AdminRoot == b.root.Public() || book.Admission == nil {
			return ErrIntegrity
		}
		if !bytes.Equal(book.KeySet, pending.Operational.KeySet) || book.Profile != pending.Operational.Profile || book.Admission.Result.ValidUntil != result.ValidUntil {
			return ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal("restart lost foreign acceptance or secret transfer", err)
	}
	view, err := restarted.JoinRequest(context.Background(), f.request, f.f.now)
	if err != nil || view.State != "completed" || view.WireBase64URL != "" {
		t.Fatal("completed request still advertised for invitation", view, err)
	}
	book, err := restarted.Show(context.Background(), f.f.base.book, f.f.now)
	if err != nil || book.KeyEpoch != 1 || book.Profile.DisplayName != "Installed applicant" {
		t.Fatal("foreign book unavailable", err)
	}
	if _, err := restarted.CancelJoin(context.Background(), result.AfterRevision, f.request, f.f.now, false); !errors.Is(err, ErrJoinCompleted) {
		t.Fatal("completed installation canceled as pending", err)
	}
	if _, release, err := restarted.PrepareBootstrapClient(context.Background(), f.request, f.f.base.proof, f.invite, f.f.base.inbound, context.Background(), f.f.base.limits); err == nil {
		release()
		t.Fatal("completed enrollment used private key again")
	}
}

func TestJoinAcceptanceExactIdempotencyDoesNotRenewLease(t *testing.T) {
	f := newAcceptanceFixture(t)
	first := f.accept(t)
	b := f.f.base.b
	before, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	second, err := b.AcceptJoinResult(context.Background(), f.request, f.invite, f.member, f.proof, time.Unix(int64(first.ValidUntil), 0).Add(time.Hour))
	if err != nil || second.Changed || second.AfterRevision != first.AfterRevision || second.ValidUntil != first.ValidUntil {
		t.Fatal("exact historical retry changed lease/state", second, err)
	}
	after, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("idempotent acceptance rewrote state")
	}
	for _, which := range []string{"invite", "member", "proof"} {
		t.Run(which, func(t *testing.T) {
			i, m, p := bytes.Clone(f.invite), bytes.Clone(f.member), bytes.Clone(f.proof)
			switch which {
			case "invite":
				i[0] ^= 1
			case "member":
				m[0] ^= 1
			case "proof":
				p[0] ^= 1
			}
			if _, err := b.AcceptJoinResult(context.Background(), f.request, i, m, p, f.f.now); !errors.Is(err, ErrJoinCompleted) {
				t.Fatal("completed result replaced", err)
			}
		})
	}
}

func TestJoinAcceptanceRejectsCanceledMismatchedAndExpiredResults(t *testing.T) {
	for _, mode := range []string{"canceled", "bad-invite", "bad-member", "bad-proof", "expired", "existing-book"} {
		t.Run(mode, func(t *testing.T) {
			f := newAcceptanceFixture(t)
			b := f.f.base.b
			now := f.f.now
			invite, member, proof := bytes.Clone(f.invite), bytes.Clone(f.member), bytes.Clone(f.proof)
			switch mode {
			case "canceled":
				if _, err := b.CancelJoin(context.Background(), f.beforeRevision, f.request, now, false); err != nil {
					t.Fatal(err)
				}
			case "bad-invite":
				invite[0] ^= 1
			case "bad-member":
				member[0] ^= 1
			case "bad-proof":
				proof[0] ^= 1
			case "expired":
				now = now.Add(time.Hour)
			case "existing-book":
				other, err := b.PrepareOperationalJoin(context.Background(), f.beforeRevision, f.f.base.book, "members", f.f.base.proof, Profile{DisplayName: "Other pending keys"}, 120, 600, now, false)
				if err != nil {
					t.Fatal(err)
				}
				f.accept(t)
				f.request = other.Request.RequestID
			}
			before, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
			if _, err := b.AcceptJoinResult(context.Background(), f.request, invite, member, proof, now); err == nil {
				t.Fatal("invalid installation accepted", mode)
			}
			after, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
			if !bytes.Equal(before, after) {
				t.Fatal("failed acceptance changed inventory")
			}
		})
	}
}

func TestJoinAcceptanceLeaseAndOwnKeyRotationRetainForeignOrigin(t *testing.T) {
	f := newAcceptanceFixture(t)
	b := f.f.base.b
	result := f.accept(t)
	ctx := context.Background()
	request := membership.Request{Subject: b.root.NodeID(), Action: membership.Membership}
	decision, err := b.EvaluateGovernance(ctx, f.f.base.book, request, f.f.now)
	if err != nil || decision.State != membership.Ready || decision.ValidUntil.After(time.Unix(int64(result.ValidUntil), 0)) {
		t.Fatal("accepted view lost lease", decision, err)
	}
	rotated, err := b.RotateKeys(ctx, result.AfterRevision, f.f.base.book, 600, f.f.now.Add(time.Second), false)
	if err != nil || rotated.ProposedKeyEpoch != 2 {
		t.Fatal("member rotated genesis admin instead of own keys", err)
	}
	view, err := b.Show(ctx, f.f.base.book, f.f.now.Add(time.Second))
	if err != nil || view.KeyEpoch != 2 {
		t.Fatal("own key rotation did not persist", err)
	}
	if err := b.locked(ctx, func() error {
		current, err := b.loadLocked(true)
		if err != nil {
			return err
		}
		book := current.Books[f.f.base.book]
		if book.Admission.Result.ValidUntil != result.ValidUntil {
			return ErrIntegrity
		}
		state, err := restoreGovernance(book)
		if err != nil {
			return err
		}
		keys, ok := state.KeySet(b.root.NodeID())
		if !ok || keys.Public().Epoch != 2 {
			return ErrIntegrity
		}
		admin, ok := state.KeySet(f.f.base.a.root.NodeID())
		if !ok || admin.Public().Epoch != 1 {
			return ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	decision, err = b.EvaluateGovernance(ctx, f.f.base.book, request, time.Unix(int64(result.ValidUntil), 0))
	if err != nil || decision.State == membership.Ready {
		t.Fatal("rotation renewed expired admission", decision, err)
	}
}

func TestJoinAcceptanceUnknownCommitRecoversExactInstallation(t *testing.T) {
	f := newAcceptanceFixture(t)
	b := f.f.base.b
	b.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("synthetic local acceptance crash")
		}
		return nil
	}
	_, err := b.AcceptJoinResult(context.Background(), f.request, f.invite, f.member, f.proof, f.f.now)
	if !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("uncertain local commit reported rollback", err)
	}
	b.fault = nil
	restarted, _ := NewManager(b.store, b.root)
	result, err := restarted.AcceptJoinResult(context.Background(), f.request, f.invite, f.member, f.proof, f.f.now)
	if err != nil || result.Changed || result.AfterRevision != f.beforeRevision+1 {
		t.Fatal("recovery republished or failed", result, err)
	}
}

func TestForeignBookRequiresExactProtectedAdmissionBinding(t *testing.T) {
	f := newAcceptanceFixture(t)
	f.accept(t)
	b := f.f.base.b
	if err := b.locked(context.Background(), func() error {
		current, err := b.loadLocked(true)
		if err != nil {
			return err
		}
		original := current.Books[f.f.base.book]
		for _, mode := range []string{"missing", "lease", "root", "join-tombstone", "governance-rollback"} {
			changed := cloneInventory(current)
			entry := original
			binding := *entry.Admission
			entry.Admission = &binding
			switch mode {
			case "missing":
				entry.Admission = nil
			case "lease":
				binding.Result.ValidUntil++
			case "root":
				entry.Genesis.Genesis.AdminRoot = b.root.Public()
			case "join-tombstone":
				delete(changed.JoinRequests, f.request)
			case "governance-rollback":
				g := *entry.Governance
				g.Snapshot, g.Fence, err = membership.EncodeLocalSnapshot(f.f.baseline.state)
				if err != nil {
					return err
				}
				entry.Governance = &g
			}
			changed.Books[f.f.base.book] = entry
			if b.validateInventory(changed) == nil {
				t.Errorf("foreign authority inferred without matching evidence: %s", mode)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestJoinAcceptanceInstallsRealTLSAdmissionResult(t *testing.T) {
	f := newOperationalBootstrapFixture(t)
	client, clientErr, server, serverErr := f.exchange(t, f.owner(t))
	if clientErr != nil || serverErr != nil || client.State != "membership-prepared" || len(client.Checkpoint) == 0 || !bytes.Equal(client.Membership, server.Membership) {
		t.Fatal("real TLS did not supply exact admission artifacts", clientErr, serverErr)
	}
	result, err := f.b.AcceptJoinResult(context.Background(), f.request, f.invite, client.Membership, client.Checkpoint, time.Now().UTC())
	if err != nil || !result.Changed || result.MembershipDigest != client.MembershipDigest {
		t.Fatal("real TLS admission not installed", result, err)
	}
	restarted, _ := NewManager(f.b.store, f.b.root)
	decision, err := restarted.EvaluateGovernance(context.Background(), f.book, membership.Request{Subject: f.b.root.NodeID(), Action: membership.Membership}, time.Now().UTC())
	if err != nil || decision.State != membership.Ready {
		t.Fatal("real admitted member unavailable after local restart", decision, err)
	}
	if _, err := restarted.AcceptJoinResult(context.Background(), f.request, f.invite, client.Membership, client.Checkpoint, time.Now().UTC()); err != nil {
		t.Fatal("exact real reply could not reconcile", err)
	}
}

func TestJoinAcceptanceAndCancellationSerializeWithoutKeyRevival(t *testing.T) {
	f := newAcceptanceFixture(t)
	b := f.f.base.b
	start := make(chan struct{})
	accepted, canceled := make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		_, err := b.AcceptJoinResult(context.Background(), f.request, f.invite, f.member, f.proof, f.f.now)
		accepted <- err
	}()
	go func() {
		<-start
		_, err := b.CancelJoin(context.Background(), f.beforeRevision, f.request, f.f.now, false)
		canceled <- err
	}()
	close(start)
	a, c := <-accepted, <-canceled
	if (a == nil) == (c == nil) {
		t.Fatal("accept/cancel did not have exactly one winner", a, c)
	}
	if err := b.locked(context.Background(), func() error {
		current, err := b.loadLocked(true)
		if err != nil {
			return err
		}
		pending := current.JoinRequests[f.request]
		_, installed := current.Books[f.f.base.book]
		if len(pending.Material) != 0 || pending.Operational == nil || len(pending.Operational.Material) != 0 || installed != (pending.Completed != nil) || pending.Canceled == installed {
			return ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal("race restored a pending key or split the installation", err)
	}
}

func TestJoinAcceptanceExplicitRevisionChecksBeforeInstallAndReplay(t *testing.T) {
	f := newAcceptanceFixture(t)
	b := f.f.base.b
	ctx := context.Background()
	before, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if _, err := b.AcceptJoinResultAtRevision(ctx, f.beforeRevision-1, f.request, f.invite, f.member, f.proof, f.f.now); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("stale acceptance CAS accepted", err)
	}
	after, _ := b.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("stale CAS wrote installation")
	}
	result, err := b.AcceptJoinResultAtRevision(ctx, f.beforeRevision, f.request, f.invite, f.member, f.proof, f.f.now)
	if err != nil || !result.Changed {
		t.Fatal("current acceptance CAS refused", err)
	}
	if _, err := b.AcceptJoinResultAtRevision(ctx, f.beforeRevision, f.request, f.invite, f.member, f.proof, f.f.now); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("idempotent content bypassed explicit CAS", err)
	}
	replayed, err := b.AcceptJoinResultAtRevision(ctx, result.AfterRevision, f.request, f.invite, f.member, f.proof, f.f.now)
	if err != nil || replayed.Changed || replayed.AfterRevision != result.AfterRevision {
		t.Fatal("exact repeat with current CAS changed result", replayed, err)
	}
}
