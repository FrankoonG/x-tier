package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/membership"
)

// Exact public artifacts of a single committed admission. Readback never signs
// a replacement checkpoint or renews the original admission's validity.
type storedAdmissionResult struct {
	Baseline   []byte `json:"baseline"`
	Proof      []byte `json:"proof"`
	PreparedAt uint64 `json:"prepared_at"`
}

func (tx *bootstrapConsumeTransaction) prepareAdmission(ctx context.Context, invite enrollment.VerifiedInvite, channel enrollment.ChannelBinding, now time.Time) error {
	join := tx.store.call.Join()
	records, ok := join.OperationalRecords()
	if !ok {
		return ErrAdmissionResult
	}
	baseline, err := initialProofForEntry(ctx, tx.book, now)
	if err != nil {
		return err
	}
	baselineWire, err := baseline.Bytes()
	if err != nil || len(baselineWire) > bootstrapauth.MaxAdmissionProofBytes {
		return ErrLimit
	}
	// Verify against the owner generation before Claim. A concurrent committed
	// admission must not consume another invite using an obsolete starting view.
	if _, _, err = closedAdmissionCheckpoint(tx.store.provider.baseline); err != nil {
		return err
	}
	next, _, err := membership.Apply(ctx, tx.next, records.KeySet, now)
	if err != nil || next.HasQuarantine() {
		return ErrAdmissionResult
	}
	cp, err := membership.CheckpointCandidate(next)
	if err != nil {
		return err
	}
	policy, err := currentGovernancePolicy(next)
	if err != nil {
		return err
	}
	lifetime := tx.book.Governance.Options.CheckpointLifetimeSeconds
	if remaining := int64(policy.Admin.ExpiresAt) - now.Unix(); remaining < lifetime {
		lifetime = remaining
	}
	if lifetime < 1 {
		return ErrAdmissionResult
	}
	checkpoint, err := tx.store.provider.manager.signGovernance(next, tx.book.Governance.Anchor, tx.book.Governance.Parameters, addressbook.BookCheckpoint, tx.book.Genesis.Genesis.BookID, "", cp, now, lifetime, policy.Admin)
	if err != nil {
		return err
	}
	next, _, err = membership.Apply(ctx, next, checkpoint.Bytes(), now)
	if err != nil {
		return err
	}
	candidateBook := tx.book
	if err = saveGovernance(&candidateBook, next); err != nil {
		return err
	}
	proof, err := initialProofForEntry(ctx, candidateBook, now)
	if err != nil {
		return err
	}
	proofWire, err := proof.Bytes()
	if err != nil {
		return err
	}
	if _, err = VerifyAdmissionResult(ctx, tx.store.provider.baseline, join, invite, tx.store.call.Recipe(), tx.prepared.Bytes(), proofWire, now); err != nil {
		return err
	}
	saved := tx.saved
	saved.Entry = cloneInviteEntry(saved.Entry)
	saved.Entry.State, saved.Entry.Membership, saved.Entry.ChannelBinding = enrollment.Consumed, tx.prepared.Bytes(), channel.Binding
	saved.Admission = &storedAdmissionResult{Baseline: baselineWire, Proof: proofWire, PreparedAt: uint64(now.Unix())}
	candidateBook.Invites = cloneInviteEntries(tx.book.Invites)
	candidateBook.Invites[saved.Entry.Key.InviteID] = saved
	candidate := advancedInventory(tx.current)
	candidate.Books[tx.store.provider.bookID] = candidateBook
	// Complete candidate validation and all persistent/wire size checks precede
	// Claim. There are still no writes or externally visible publications here.
	if err = tx.store.provider.manager.validateInventory(candidate); err != nil {
		return err
	}
	raw, err := json.Marshal(candidate)
	if err != nil || len(raw) > MaxInventoryBytes {
		return ErrLimit
	}
	tx.next, tx.admission = next, saved.Admission
	return nil
}

func validateStoredAdmission(book bookEntry, saved inviteEntry, join enrollment.VerifiedJoin) error {
	if join.Version() == enrollment.Version || saved.Entry.State != enrollment.Consumed {
		if saved.Admission != nil {
			return ErrIntegrity
		}
		return nil
	}
	a := saved.Admission
	if a == nil || a.PreparedAt < saved.IssuedAt || a.PreparedAt >= saved.Entry.ExpiresAt || len(a.Baseline) > bootstrapauth.MaxAdmissionProofBytes {
		return ErrIntegrity
	}
	at := time.Unix(int64(a.PreparedAt), 0).UTC()
	baseline, err := VerifyInitialCheckpointProof(context.Background(), book.Genesis.Genesis.BookID, a.Baseline, at)
	if err != nil {
		return ErrIntegrity
	}
	// The actual helper is taken from the signed invitation, never inferred
	// from the current listener or a newly minted authority.
	stored, err := storedAdmissionInvite(baseline, join, saved, at)
	if err != nil {
		return ErrIntegrity
	}
	header, payload, err := inviteMembershipRecipe(book, saved, join)
	if err != nil {
		return ErrIntegrity
	}
	if _, err = VerifyAdmissionResult(context.Background(), baseline, join, stored, bootstrapauth.GrantRecipe{Header: header, Payload: payload}, saved.Entry.Membership, a.Proof, at); err != nil {
		return ErrIntegrity
	}
	return nil
}

func storedAdmissionInvite(baseline VerifiedInitialCheckpoint, join enrollment.VerifiedJoin, saved inviteEntry, at time.Time) (enrollment.VerifiedInvite, error) {
	var document struct {
		Header enrollment.InviteHeader `json:"header"`
	}
	if json.Unmarshal(saved.Entry.InviteWire, &document) != nil || len(document.Header.Helpers) != 1 {
		return enrollment.VerifiedInvite{}, ErrIntegrity
	}
	authority, err := baseline.EnrollmentAuthority(document.Header.Helpers[0])
	if err != nil {
		return enrollment.VerifiedInvite{}, err
	}
	return enrollment.VerifyInvite(context.Background(), saved.Entry.InviteWire, join, saved.Entry.Sponsor, authority, at, enrollmentLimits())
}

type AdmissionReadback struct {
	BookID                  string `json:"book_id"`
	InviteID                string `json:"invite_id"`
	RequestID               string `json:"request_id"`
	MembershipWireBase64URL string `json:"membership_wire_base64url"`
	ProofWireBase64URL      string `json:"proof_wire_base64url"`
	InviteWireBase64URL     string `json:"invite_wire_base64url"`
	PreparedAt              uint64 `json:"prepared_at"`
}

// ReadAdmissionResult reads the original fenced result even after expiry.
// Historical readback is not authorization to install an expired result.
func (manager *Manager) ReadAdmissionResult(ctx context.Context, bookID, inviteID string) (AdmissionReadback, error) {
	if !validDigest(bookID) || !validRequestID(inviteID) {
		return AdmissionReadback{}, ErrInvalid
	}
	var result AdmissionReadback
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		book, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		saved, ok := book.Invites[inviteID]
		if !ok || saved.Entry.State != enrollment.Consumed || saved.Admission == nil {
			return ErrUnknownInvite
		}
		_, join, err := manager.historicalInvite(book, saved)
		if err != nil {
			return err
		}
		result = AdmissionReadback{BookID: bookID, InviteID: inviteID, RequestID: join.Body().RequestID, MembershipWireBase64URL: base64.RawURLEncoding.EncodeToString(bytes.Clone(saved.Entry.Membership)), ProofWireBase64URL: base64.RawURLEncoding.EncodeToString(bytes.Clone(saved.Admission.Proof)), InviteWireBase64URL: base64.RawURLEncoding.EncodeToString(bytes.Clone(saved.Entry.InviteWire)), PreparedAt: saved.Admission.PreparedAt}
		return nil
	})
	return result, err
}
