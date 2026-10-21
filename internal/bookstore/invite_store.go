package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const MaxInvitesPerBook = 128

// The first direct TLS bootstrap profile has a smaller artifact cap than the
// general enrollment codec. Enforce it on new issuance, not historical reads.
const MaxDirectBootstrapInviteBytes = 16 << 10

var (
	ErrUnknownInvite  = errors.New("bookstore: invitation does not exist")
	ErrInviteConsumed = errors.New("bookstore: a consumed invitation cannot be revoked as pending")
)

// All fields are protected by the outer inventory/fence transaction. Ciphertext
// and the signed join are public; no bootstrap plaintext/private key is stored.
type inviteEntry struct {
	Entry                 enrollment.Entry       `json:"entry"`
	GrantID               string                 `json:"grant_id"`
	IssuedAt              uint64                 `json:"issued_at"`
	MembershipParent      membership.GrantRef    `json:"membership_parent"`
	MembershipPolicyEpoch uint64                 `json:"membership_policy_epoch"`
	MembershipNotBefore   uint64                 `json:"membership_not_before"`
	MembershipExpiresAt   uint64                 `json:"membership_expires_at"`
	Admission             *storedAdmissionResult `json:"admission,omitempty"`
}

type InviteIssueOptions struct {
	JoinWire      []byte
	IntendedNode  identity.NodeID
	HelperInbound string
	ExpiresAt     time.Time
	Bootstrap     []byte
}

func (InviteIssueOptions) String() string               { return "[REDACTED invitation options]" }
func (InviteIssueOptions) GoString() string             { return "bookstore.InviteIssueOptions{[REDACTED]}" }
func (InviteIssueOptions) MarshalJSON() ([]byte, error) { return nil, ErrSecretExport }

type InviteView struct {
	InviteID            string                `json:"invite_id"`
	BookID              string                `json:"book_id"`
	InventoryRevision   int64                 `json:"inventory_revision"`
	RevisionScope       string                `json:"revision_scope"`
	RequestID           string                `json:"request_id"`
	IntendedNode        identity.NodeID       `json:"intended_node_id"`
	Sponsor             identity.NodeID       `json:"sponsor_node_id"`
	Helper              enrollment.Helper     `json:"helper"`
	Group               string                `json:"group"`
	State               enrollment.EntryState `json:"state"`
	Expired             bool                  `json:"expired"`
	IssuedAt            uint64                `json:"issued_at"`
	ExpiresAt           uint64                `json:"expires_at"`
	InviteDigest        addressbook.Digest    `json:"invite_digest"`
	JoinDigest          addressbook.Digest    `json:"join_digest"`
	GrantID             string                `json:"grant_id"`
	InviteWireBase64URL string                `json:"invite_wire_base64url,omitempty"`
	JoinWireBase64URL   string                `json:"join_wire_base64url,omitempty"`
}
type InvitesView struct {
	BookID        string       `json:"book_id"`
	Revision      int64        `json:"revision"`
	RevisionScope string       `json:"revision_scope"`
	Invites       []InviteView `json:"invites"`
}
type InviteResult struct {
	Action         string      `json:"action"`
	BookID         string      `json:"book_id"`
	BeforeRevision int64       `json:"before_revision"`
	AfterRevision  int64       `json:"after_revision"`
	RevisionScope  string      `json:"revision_scope"`
	DryRun         bool        `json:"dry_run"`
	Changed        bool        `json:"changed"`
	View           *InviteView `json:"view,omitempty"`
}

func cloneInviteEntry(entry enrollment.Entry) enrollment.Entry {
	entry.InviteWire = bytes.Clone(entry.InviteWire)
	entry.JoinWire = bytes.Clone(entry.JoinWire)
	entry.Membership = bytes.Clone(entry.Membership)
	return entry
}
func cloneInviteEntries(source map[string]inviteEntry) map[string]inviteEntry {
	if source == nil {
		return nil
	}
	result := make(map[string]inviteEntry, len(source))
	for id, value := range source {
		value.Entry = cloneInviteEntry(value.Entry)
		if value.Admission != nil {
			copy := *value.Admission
			copy.Baseline, copy.Proof = bytes.Clone(copy.Baseline), bytes.Clone(copy.Proof)
			value.Admission = &copy
		}
		result[id] = value
	}
	return result
}

func (manager *Manager) historicalInvite(book bookEntry, saved inviteEntry) (enrollment.Invite, enrollment.VerifiedJoin, error) {
	bad := func() (enrollment.Invite, enrollment.VerifiedJoin, error) {
		return enrollment.Invite{}, enrollment.VerifiedJoin{}, ErrIntegrity
	}
	entry := saved.Entry
	if book.Governance == nil || saved.IssuedAt == 0 || saved.IssuedAt >= 253402300799 || !validRequestID(entry.Key.InviteID) || entry.Key.BookID != addressbook.BookID(book.Genesis.Genesis.BookID) || entry.Sponsor != manager.root.NodeID() || len(entry.InviteWire) > enrollmentLimits().MaxInviteBytes || len(entry.JoinWire) > enrollmentLimits().MaxJoinBytes {
		return bad()
	}
	admin := book.Governance.Anchor.Admin
	if admin.Identity != book.Genesis.Genesis.AdminRoot || admin.Identity != manager.root.Public() || admin.Generation != 1 || admin.KeyID != "governance-root" {
		return bad()
	}
	at := time.Unix(int64(saved.IssuedAt), 0)
	join, err := enrollment.VerifyJoin(entry.JoinWire, entry.Key.BookID, entry.Key.IntendedNode, at, enrollmentLimits())
	if err != nil || join.Digest() != entry.JoinDigest {
		return bad()
	}
	public, err := proofRootPublic(admin.Identity)
	if err != nil {
		return bad()
	}
	invite, err := enrollment.VerifyStoredInvite(entry.InviteWire, join, entry.Sponsor, admin.KeyID, admin.Generation, public, entry.InviteDigest, at, enrollmentLimits())
	if err != nil {
		return bad()
	}
	h := invite.Header()
	if h.InviteID != entry.Key.InviteID || h.ExpiresAt != entry.ExpiresAt || h.IssuedAt < admin.NotBefore || h.ExpiresAt > admin.ExpiresAt || len(h.Helpers) != 1 || h.Helpers[0].NodeID != entry.Sponsor || saved.GrantID != "enroll-"+h.InviteID || saved.MembershipParent != (membership.GrantRef{}) || saved.MembershipPolicyEpoch != 1 || saved.MembershipNotBefore != h.IssuedAt || saved.MembershipExpiresAt != h.ExpiresAt {
		return bad()
	}
	return invite, join, nil
}

// Frozen recipe for the explicitly supported original-admin direct helper.
// The root signs it only in the later real consumption transaction; Issue never
// publishes membership or upgrades the applicant's admission state.
func inviteMembershipRecipe(book bookEntry, saved inviteEntry, join enrollment.VerifiedJoin) (addressbook.Header, membership.MembershipGrant, error) {
	if book.Governance == nil {
		return addressbook.Header{}, membership.MembershipGrant{}, ErrGovernanceMissing
	}
	if saved.Entry.Key.BookID != book.Governance.Anchor.BookID || join.Digest() != saved.Entry.JoinDigest || !bytes.Equal(join.Bytes(), saved.Entry.JoinWire) || join.Body().BookID != saved.Entry.Key.BookID || join.Body().Identity.NodeID != saved.Entry.Key.IntendedNode {
		return addressbook.Header{}, membership.MembershipGrant{}, ErrIntegrity
	}
	admin := book.Governance.Anchor.Admin
	stream, err := addressbook.StreamID(saved.Entry.Key.BookID, addressbook.MembershipGrant, saved.Entry.Sponsor.String(), saved.GrantID)
	if err != nil {
		return addressbook.Header{}, membership.MembershipGrant{}, err
	}
	header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: saved.Entry.Key.BookID, Kind: addressbook.MembershipGrant, LogicalOwner: saved.Entry.Sponsor.String(), SignerNodeID: saved.Entry.Sponsor.String(), SignerKeyID: admin.KeyID, KeyEpoch: admin.Generation, StreamID: stream, Sequence: 1, IssuedAt: saved.IssuedAt, ValidUntil: saved.MembershipExpiresAt}
	payload := membership.MembershipGrant{Version: membership.Version, BookID: saved.Entry.Key.BookID, ResourceID: saved.GrantID, ID: saved.GrantID, Parent: saved.MembershipParent, Issuer: saved.Entry.Sponsor, Subject: join.Body().Identity, Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{join.Body().Identity.NodeID}, Groups: []string{join.Body().Group}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, NotBefore: saved.MembershipNotBefore, ExpiresAt: saved.MembershipExpiresAt, PolicyEpoch: saved.MembershipPolicyEpoch}
	return header, payload, nil
}

func (manager *Manager) validateInviteEntries(book bookEntry) error {
	if len(book.Invites) > MaxInvitesPerBook {
		return ErrLimit
	}
	seen := make(map[addressbook.Digest]bool, len(book.Invites))
	for id, saved := range book.Invites {
		if saved.Entry.Key.InviteID != id || seen[saved.Entry.JoinDigest] {
			return ErrIntegrity
		}
		_, join, err := manager.historicalInvite(book, saved)
		if err != nil {
			return err
		}
		seen[saved.Entry.JoinDigest] = true
		switch saved.Entry.State {
		case enrollment.Pending, enrollment.Revoked:
			if len(saved.Entry.Membership) != 0 || saved.Entry.ChannelBinding != "" {
				return ErrIntegrity
			}
		case enrollment.Consumed:
			if !validDigest(string(saved.Entry.ChannelBinding)) || len(saved.Entry.Membership) == 0 || len(saved.Entry.Membership) > book.Governance.Parameters.Records.MaxEnvelopeBytes {
				return ErrIntegrity
			}
			header, payload, err := inviteMembershipRecipe(book, saved, join)
			if err != nil {
				return ErrIntegrity
			}
			body, err := canonicalPublic(payload)
			if err != nil {
				return ErrIntegrity
			}
			public, err := proofRootPublic(book.Governance.Anchor.Admin.Identity)
			if err != nil {
				return ErrIntegrity
			}
			scope := addressbook.SigningScope{BookID: header.BookID, Kind: header.Kind, LogicalOwner: header.LogicalOwner, ResourceID: payload.ID, SignerNodeID: header.SignerNodeID, SignerKeyID: header.SignerKeyID, KeyEpoch: header.KeyEpoch, Purpose: header.Purpose}
			authority := addressbook.AuthorizerFunc(func(_ context.Context, r addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
				if r.Header != header || r.Scope != scope || r.Tombstone {
					return addressbook.AuthorizedKey{}, ErrIntegrity
				}
				return addressbook.AuthorizedKey{Scope: scope, PublicKey: public, NotBefore: book.Governance.Anchor.Admin.NotBefore, ExpiresAt: book.Governance.Anchor.Admin.ExpiresAt, MaxSequenceAdvance: 1}, nil
			})
			validator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, raw json.RawMessage, tombstone bool) error {
				if tombstone || !bytes.Equal(raw, body) {
					return ErrIntegrity
				}
				return nil
			})
			if _, err := addressbook.VerifyRecord(context.Background(), header.BookID, saved.Entry.Membership, authority, validator, time.Unix(int64(saved.IssuedAt), 0), book.Governance.Parameters.Records); err != nil {
				return ErrIntegrity
			}
		default:
			return ErrIntegrity
		}
		if err := validateStoredAdmission(book, saved, join); err != nil {
			return err
		}
	}
	return nil
}

func (manager *Manager) inviteView(book bookEntry, saved inviteEntry, revision int64, now time.Time) (InviteView, error) {
	invite, join, err := manager.historicalInvite(book, saved)
	if err != nil {
		return InviteView{}, err
	}
	h := invite.Header()
	return InviteView{InviteID: h.InviteID, BookID: string(h.BookID), InventoryRevision: revision, RevisionScope: RevisionScope, RequestID: join.Body().RequestID, IntendedNode: h.IntendedNode, Sponsor: h.Sponsor, Helper: h.Helpers[0], Group: h.Group, State: saved.Entry.State, Expired: uint64(now.Unix()) >= h.ExpiresAt, IssuedAt: h.IssuedAt, ExpiresAt: h.ExpiresAt, InviteDigest: invite.Digest(), JoinDigest: join.Digest(), GrantID: saved.GrantID, InviteWireBase64URL: base64.RawURLEncoding.EncodeToString(invite.Bytes()), JoinWireBase64URL: base64.RawURLEncoding.EncodeToString(join.Bytes())}, nil
}

func (manager *Manager) ListInvites(ctx context.Context, id string, now time.Time) (InvitesView, error) {
	if !validDigest(id) || !validTime(now) {
		return InvitesView{}, ErrInvalid
	}
	var result InvitesView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		book, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		result = InvitesView{BookID: id, Revision: current.Revision, RevisionScope: RevisionScope, Invites: []InviteView{}}
		ids := make([]string, 0, len(book.Invites))
		for key := range book.Invites {
			ids = append(ids, key)
		}
		slices.Sort(ids)
		for _, key := range ids {
			view, err := manager.inviteView(book, book.Invites[key], current.Revision, now)
			if err != nil {
				return err
			}
			view.InviteWireBase64URL = ""
			view.JoinWireBase64URL = ""
			result.Invites = append(result.Invites, view)
		}
		return nil
	})
	if err != nil {
		return InvitesView{}, err
	}
	return result, nil
}
func (manager *Manager) ShowInvite(ctx context.Context, id, inviteID string, now time.Time) (InviteView, error) {
	if !validDigest(id) || !validRequestID(inviteID) || !validTime(now) {
		return InviteView{}, ErrInvalid
	}
	var result InviteView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		book, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		saved, ok := book.Invites[inviteID]
		if !ok {
			return ErrUnknownInvite
		}
		result, err = manager.inviteView(book, saved, current.Revision, now)
		return err
	})
	if err != nil {
		return InviteView{}, err
	}
	return result, nil
}

// issueInviteAuthority consumes only the already loaded protected state. It
// must not reenter ConfigLock through ExportInitialCheckpointProof/Manager APIs.
func issueInviteAuthority(book bookEntry, helper string, now time.Time) (enrollment.Authority, error) {
	state, err := restoreGovernance(book)
	if err != nil {
		return nil, err
	}
	if state.HasQuarantine() {
		return nil, addressbook.ErrQuarantined
	}
	trust, err := VerifyGovernanceTrust(book.Genesis.Genesis.BookID, book.Genesis, book.Governance.TrustBinding, now)
	if err != nil {
		return nil, err
	}
	policy, err := currentGovernancePolicy(state)
	if err != nil {
		return nil, err
	}
	if policy.Epoch != 1 || policy.Admin != trust.Anchor().Admin {
		return nil, ErrInitialCheckpointUnsupported
	}
	checkpoint, ok := state.Head(addressbook.BookCheckpoint, book.Genesis.Genesis.BookID, "")
	if !ok {
		return nil, ErrInitialCheckpointIncomplete
	}
	proof := VerifiedInitialCheckpoint{state: state, book: state.BookID(), checkpoint: checkpoint, validUntil: bookAuthorizationUntil(book, trust.ValidUntil()), trustBindingDigest: trust.BindingDigest()}
	return proof.EnrollmentAuthority(enrollment.Helper{NodeID: book.Genesis.Genesis.AdminRoot.NodeID, InboundID: helper})
}

type inviteIssueStore struct {
	manager   *Manager
	current   inventory
	bookID    string
	join      enrollment.VerifiedJoin
	authority enrollment.Authority
	clock     func() time.Time
	dryRun    bool
	committed inventory
	created   inviteEntry
	used      bool
}
type inviteIssueTransaction struct {
	store   *inviteIssueStore
	book    bookEntry
	created *inviteEntry
	ctx     context.Context
}

func (tx *inviteIssueTransaction) Authority() enrollment.Authority  { return tx.store.authority }
func (*inviteIssueTransaction) Channel() enrollment.ChannelVerifier { return nil }
func (*inviteIssueTransaction) Issuer() enrollment.MembershipIssuer { return nil }
func (tx *inviteIssueTransaction) Get(key enrollment.InviteKey) (enrollment.Entry, bool, error) {
	if key.BookID != addressbook.BookID(tx.store.bookID) {
		return enrollment.Entry{}, false, ErrInvalid
	}
	entry, ok := tx.book.Invites[key.InviteID]
	if !ok {
		return enrollment.Entry{}, false, nil
	}
	if entry.Entry.Key != key {
		return enrollment.Entry{}, false, ErrIntegrity
	}
	return cloneInviteEntry(entry.Entry), true, nil
}
func (tx *inviteIssueTransaction) FindJoin(book addressbook.BookID, digest addressbook.Digest) (enrollment.InviteKey, bool, error) {
	if book != addressbook.BookID(tx.store.bookID) {
		return enrollment.InviteKey{}, false, ErrInvalid
	}
	for _, entry := range tx.book.Invites {
		if entry.Entry.JoinDigest == digest {
			return entry.Entry.Key, true, nil
		}
	}
	return enrollment.InviteKey{}, false, nil
}
func (tx *inviteIssueTransaction) PendingCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	return tx.count(book, sponsor, true)
}
func (tx *inviteIssueTransaction) StoredCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	return tx.count(book, sponsor, false)
}
func (tx *inviteIssueTransaction) count(book addressbook.BookID, sponsor identity.NodeID, pending bool) (int, int, error) {
	if book != addressbook.BookID(tx.store.bookID) {
		return 0, 0, ErrInvalid
	}
	total, owned := 0, 0
	for _, entry := range tx.book.Invites {
		if pending && entry.Entry.State != enrollment.Pending {
			continue
		}
		total++
		if entry.Entry.Sponsor == sponsor {
			owned++
		}
	}
	return total, owned, nil
}
func (*inviteIssueTransaction) CommitConsumed(enrollment.Entry) error { return ErrInvalid }
func (tx *inviteIssueTransaction) CreatePending(entry enrollment.Entry) error {
	if len(entry.InviteWire) > MaxDirectBootstrapInviteBytes {
		return ErrLimit
	}
	if tx.created != nil || entry.State != enrollment.Pending || entry.Key.BookID != addressbook.BookID(tx.store.bookID) || entry.Key.IntendedNode != tx.store.join.Body().Identity.NodeID || !bytes.Equal(entry.JoinWire, tx.store.join.Bytes()) || len(entry.Membership) != 0 || entry.ChannelBinding != "" {
		return ErrInvalid
	}
	if _, exists := tx.book.Invites[entry.Key.InviteID]; exists {
		return &enrollment.Error{Reason: enrollment.Replay}
	}
	now := tx.store.clock()
	verified, err := enrollment.VerifyInvite(tx.ctx, entry.InviteWire, tx.store.join, tx.store.manager.root.NodeID(), tx.store.authority, now, enrollmentLimits())
	if err != nil {
		return err
	}
	approval, err := tx.store.authority.Authorize(tx.ctx, verified.Header(), enrollment.IssuePhase, now)
	if err != nil {
		return err
	}
	saved := inviteEntry{Entry: cloneInviteEntry(entry), GrantID: approval.MembershipGrantID, IssuedAt: verified.Header().IssuedAt, MembershipParent: approval.MembershipParent, MembershipPolicyEpoch: approval.MembershipPolicyEpoch, MembershipNotBefore: approval.MembershipNotBefore, MembershipExpiresAt: approval.MembershipExpiresAt}
	if tx.book.Invites == nil {
		tx.book.Invites = map[string]inviteEntry{}
	}
	tx.book.Invites[entry.Key.InviteID] = saved
	if err := tx.store.manager.validateInviteEntries(tx.book); err != nil {
		return err
	}
	tx.created = &saved
	return nil
}
func (s *inviteIssueStore) Transact(ctx context.Context, change func(enrollment.Transaction) error) error {
	if ctx == nil || change == nil || s.used {
		return ErrInvalid
	}
	s.used = true
	if err := ctx.Err(); err != nil {
		return err
	}
	book := s.current.Books[s.bookID]
	book.Invites = cloneInviteEntries(book.Invites)
	tx := &inviteIssueTransaction{store: s, book: book, ctx: ctx}
	if err := change(tx); err != nil {
		return err
	}
	if tx.created == nil {
		return ErrInvalid
	}
	next := advancedInventory(s.current)
	next.Books[s.bookID] = tx.book
	if err := s.manager.validateInventory(next); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := enrollment.VerifyInvite(ctx, tx.created.Entry.InviteWire, s.join, s.manager.root.NodeID(), s.authority, s.clock(), enrollmentLimits()); err != nil {
		return err
	}
	if !s.dryRun {
		if err := s.manager.commitLocked(s.current, next); err != nil {
			if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				return errors.Join(&enrollment.Error{Reason: enrollment.CommitUnknown}, err)
			}
			return err
		}
	}
	s.committed = next
	s.created = *tx.created
	return nil
}

func (manager *Manager) IssueInvite(ctx context.Context, expected int64, id string, options InviteIssueOptions, now time.Time, dryRun bool) (InviteResult, error) {
	started := time.Now()
	clock := func() time.Time { return now.Add(time.Since(started)) }
	if !validDigest(id) || !validTime(now) || !validTime(options.ExpiresAt) || options.HelperInbound == "" || options.ExpiresAt.Unix() <= now.Unix() || len(options.JoinWire) > enrollmentLimits().MaxJoinBytes {
		return InviteResult{}, ErrInvalid
	}
	secret, err := enrollment.NewBootstrapSecret(options.Bootstrap, enrollmentLimits())
	if err != nil {
		return InviteResult{}, err
	}
	defer secret.Destroy()
	join, err := enrollment.VerifyJoin(options.JoinWire, addressbook.BookID(id), options.IntendedNode, now, enrollmentLimits())
	if err != nil {
		return InviteResult{}, err
	}
	var result InviteResult
	err = manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		book, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		if len(book.Invites) >= MaxInvitesPerBook {
			return ErrLimit
		}
		authority, err := issueInviteAuthority(book, options.HelperInbound, clock())
		if err != nil {
			return err
		}
		signer, err := addressbook.NewIdentitySigner(manager.root)
		if err != nil {
			return err
		}
		store := &inviteIssueStore{manager: manager, current: current, bookID: id, join: join, authority: authority, clock: clock, dryRun: dryRun}
		admin := book.Governance.Anchor.Admin
		_, err = enrollment.Issue(ctx, enrollment.Config{Sponsor: manager.root.NodeID(), KeyID: admin.KeyID, KeyEpoch: admin.Generation, Signer: signer, Authority: authority, Store: store, Clock: clock, Limits: enrollmentLimits()}, join, []enrollment.Helper{{NodeID: manager.root.NodeID(), InboundID: options.HelperInbound}}, options.ExpiresAt, secret)
		if err != nil {
			return err
		}
		result = InviteResult{Action: "invite-issue", BookID: id, BeforeRevision: current.Revision, AfterRevision: store.committed.Revision, RevisionScope: RevisionScope, DryRun: dryRun, Changed: true}
		if !dryRun {
			view, err := manager.inviteView(store.committed.Books[id], store.created, store.committed.Revision, now)
			if err != nil {
				return commitUnknown(err)
			}
			result.View = &view
		}
		return nil
	})
	if err != nil {
		return InviteResult{}, err
	}
	return result, nil
}

func (manager *Manager) RevokeInvite(ctx context.Context, expected int64, id, inviteID string, now time.Time, dryRun bool) (InviteResult, error) {
	if !validDigest(id) || !validRequestID(inviteID) || !validTime(now) {
		return InviteResult{}, ErrInvalid
	}
	var result InviteResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		book, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		saved, ok := book.Invites[inviteID]
		if !ok {
			return ErrUnknownInvite
		}
		if saved.Entry.State == enrollment.Consumed {
			return ErrInviteConsumed
		}
		result = InviteResult{Action: "invite-revoke", BookID: id, BeforeRevision: current.Revision, AfterRevision: current.Revision, RevisionScope: RevisionScope, DryRun: dryRun, Changed: saved.Entry.State != enrollment.Revoked}
		if result.Changed {
			result.AfterRevision++
			saved.Entry.State = enrollment.Revoked
			book.Invites = cloneInviteEntries(book.Invites)
			book.Invites[inviteID] = saved
			if !dryRun {
				next := advancedInventory(current)
				next.Books[id] = book
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := manager.commitLocked(current, next); err != nil {
					return err
				}
			}
		}
		view, err := manager.inviteView(book, saved, result.AfterRevision, now)
		if err != nil {
			return err
		}
		result.View = &view
		return nil
	})
	if err != nil {
		return InviteResult{}, err
	}
	return result, nil
}

var _ enrollment.AtomicStore = (*inviteIssueStore)(nil)
var _ enrollment.Transaction = (*inviteIssueTransaction)(nil)
