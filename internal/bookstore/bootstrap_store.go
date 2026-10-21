package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type bootstrapStoreProvider struct {
	manager         *Manager
	bookID, inbound string
	baseline        VerifiedInitialCheckpoint
}

// One owner generation uses only its validated public authority snapshot.
// Daemon book mutations invalidate and replace that owner synchronously. The
// transaction below separately loads current protected state and compares its
// exact capability/trust digests before Claim; cached facts cannot authorize a
// stale transaction. Private material and inventory are not retained here.
type bootstrapPublicSnapshot struct {
	proof   VerifiedInitialCheckpoint
	trust   VerifiedGovernanceTrust
	helper  enrollment.Helper
	keys    nodekeys.VerifiedKeySet
	invites map[string]bootstrapInviteMetadata
}
type bootstrapInviteMetadata struct {
	join    addressbook.Digest
	node    identity.NodeID
	revoked bool
}

func (p bootstrapPublicSnapshot) Authorize(ctx context.Context, h enrollment.InviteHeader, phase enrollment.Phase, now time.Time) (enrollment.Approval, error) {
	a, err := p.proof.EnrollmentAuthority(p.helper)
	if err != nil {
		return enrollment.Approval{}, err
	}
	return a.Authorize(ctx, h, phase, now)
}
func (p bootstrapPublicSnapshot) Snapshot(ctx context.Context, join enrollment.VerifiedJoin, h enrollment.InviteHeader, _ bootstrapauth.Phase, now time.Time) (bootstrapauth.SecuritySnapshot, error) {
	known, ok := p.invites[h.InviteID]
	if !ok || known.revoked || known.join != join.Digest() || known.node != join.Body().Identity.NodeID {
		return bootstrapauth.SecuritySnapshot{}, ErrUnknownInvite
	}
	a, err := p.Authorize(ctx, h, enrollment.VerifyPhase, now)
	if err != nil {
		return bootstrapauth.SecuritySnapshot{}, err
	}
	return bootstrapauth.SecuritySnapshot{Admin: p.helper.NodeID, PolicyEpoch: 1, KeyContext: nodekeys.VerificationContext{TrustedRoot: p.keys.Root(), ExpectedBookID: string(p.proof.BookID()), ExpectedNodeID: p.helper.NodeID, AcceptedEpoch: p.keys.Public().Epoch, AcceptedDigest: p.keys.Digest(), Now: now}, TrustBindingDigest: p.trust.BindingDigest(), TrustValidUntil: p.trust.ValidUntil(), Admit: a.Sponsor, Helper: a.Helpers[0]}, nil
}

func publicBootstrapSnapshot(book bookEntry, keys nodekeys.VerifiedKeySet, inbound string, now time.Time) (bootstrapPublicSnapshot, error) {
	state, err := restoreGovernance(book)
	if err != nil {
		return bootstrapPublicSnapshot{}, err
	}
	if state.HasQuarantine() {
		return bootstrapPublicSnapshot{}, addressbook.ErrQuarantined
	}
	trust, err := VerifyGovernanceTrust(book.Genesis.Genesis.BookID, book.Genesis, book.Governance.TrustBinding, now)
	if err != nil {
		return bootstrapPublicSnapshot{}, err
	}
	policy, err := currentGovernancePolicy(state)
	if err != nil || policy.Epoch != 1 || policy.Admin != trust.Anchor().Admin {
		return bootstrapPublicSnapshot{}, ErrInitialCheckpointUnsupported
	}
	cp, ok := state.Head(addressbook.BookCheckpoint, book.Genesis.Genesis.BookID, "")
	if !ok {
		return bootstrapPublicSnapshot{}, ErrInitialCheckpointIncomplete
	}
	p := bootstrapPublicSnapshot{proof: VerifiedInitialCheckpoint{state: state, book: state.BookID(), checkpoint: cp, validUntil: bookAuthorizationUntil(book, trust.ValidUntil()), trustBindingDigest: trust.BindingDigest()}, trust: trust, helper: enrollment.Helper{NodeID: policy.Admin.Identity.NodeID, InboundID: inbound}, keys: keys, invites: map[string]bootstrapInviteMetadata{}}
	for id, saved := range book.Invites {
		p.invites[id] = bootstrapInviteMetadata{join: saved.Entry.JoinDigest, node: saved.Entry.Key.IntendedNode, revoked: saved.Entry.State == enrollment.Revoked}
	}
	return p, nil
}

type bootstrapFirstContactProvider struct {
	proof  VerifiedInitialCheckpoint
	trust  VerifiedGovernanceTrust
	helper enrollment.Helper
}

func (p bootstrapFirstContactProvider) Snapshot(ctx context.Context, join enrollment.VerifiedJoin, h enrollment.InviteHeader, _ bootstrapauth.Phase, now time.Time) (bootstrapauth.SecuritySnapshot, error) {
	if h.JoinDigest != join.Digest() || h.IntendedNode != join.Body().Identity.NodeID {
		return bootstrapauth.SecuritySnapshot{}, ErrInvalid
	}
	authority, err := p.proof.EnrollmentAuthority(p.helper)
	if err != nil {
		return bootstrapauth.SecuritySnapshot{}, err
	}
	approval, err := authority.Authorize(ctx, h, enrollment.VerifyPhase, now)
	if err != nil {
		return bootstrapauth.SecuritySnapshot{}, err
	}
	keys, ok := p.proof.KeySet(p.helper.NodeID)
	if !ok {
		return bootstrapauth.SecuritySnapshot{}, ErrIntegrity
	}
	return bootstrapauth.SecuritySnapshot{Admin: p.helper.NodeID, PolicyEpoch: 1, KeyContext: nodekeys.VerificationContext{TrustedRoot: keys.Root(), ExpectedBookID: string(p.proof.BookID()), ExpectedNodeID: p.helper.NodeID, AcceptedEpoch: keys.Public().Epoch, AcceptedDigest: keys.Digest(), Now: now}, TrustBindingDigest: p.trust.BindingDigest(), TrustValidUntil: p.trust.ValidUntil(), Admit: approval.Sponsor, Helper: approval.Helpers[0]}, nil
}

// PrepareBootstrapClient keeps private keys in opaque handles and verifies the
// received public proof only against the BookID already stored in this pending
// local request. The caller owns event cancellation and must call release after
// RunClient exits. This does not install any remote book or membership state.
func (manager *Manager) PrepareBootstrapClient(ctx context.Context, requestID string, proofWire, inviteWire []byte, inbound string, revocation context.Context, limits bootstrapauth.Limits) (bootstrapauth.ClientConfig, func(), error) {
	if !validRequestID(requestID) || inbound == "" || revocation == nil {
		return bootstrapauth.ClientConfig{}, nil, ErrInvalid
	}
	var cfg bootstrapauth.ClientConfig
	var private *enrollment.PrivateKey
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		pending, ok := current.JoinRequests[requestID]
		if !ok || pending.Canceled || pending.Completed != nil {
			return ErrInvalid
		}
		if pending.Operational != nil && !bytes.Equal(pending.Operational.Proof, proofWire) {
			return ErrInitialCheckpointIncomplete
		}
		now := time.Now().UTC()
		join, err := enrollment.VerifyJoin(pending.Wire, addressbook.BookID(pending.BookID), manager.root.NodeID(), now, enrollmentLimits())
		if err != nil {
			return err
		}
		proof, err := VerifyInitialCheckpointProof(ctx, pending.BookID, proofWire, now)
		if err != nil {
			return err
		}
		var proofDocument InitialCheckpointProof
		if json.Unmarshal(proofWire, &proofDocument) != nil {
			return ErrInvalid
		}
		bindingWire, err := proofWireDecode(proofDocument.GenesisBindingWireBase64URL)
		if err != nil {
			return err
		}
		trust, err := VerifyGovernanceTrust(pending.BookID, proofDocument.Genesis, bindingWire, now)
		if err != nil {
			return err
		}
		helper := enrollment.Helper{NodeID: trust.Anchor().Admin.Identity.NodeID, InboundID: inbound}
		authority, err := proof.EnrollmentAuthority(helper)
		if err != nil {
			return err
		}
		invite, err := enrollment.VerifyInvite(ctx, inviteWire, join, helper.NodeID, authority, now, enrollmentLimits())
		if err != nil {
			return err
		}
		keys, known := proof.KeySet(helper.NodeID)
		if !known {
			return ErrIntegrity
		}
		private, err = enrollment.ImportFromSecretStore(pending.Material, join)
		if err != nil {
			return err
		}
		authenticator, err := bootstrapauth.NewApplicantAuthenticator(manager.root, private)
		if err != nil {
			return err
		}
		cfg = bootstrapauth.ClientConfig{BookID: proof.BookID(), ServerNodeID: helper.NodeID, ServerKeySet: keys, Join: join, Invite: invite, Ingress: bootstrapauth.ActualIngress{Helper: helper.NodeID, InboundID: inbound, Service: enrollment.BootstrapService}, Authority: authority, AuthProvider: bootstrapFirstContactProvider{proof: proof, trust: trust, helper: helper}, Authenticator: authenticator, Revocation: revocation, Clock: func() time.Time { return time.Now().UTC() }, Limits: limits, EnrollmentLimits: enrollmentLimits()}
		cfg.AdmissionVerifier = proof.AdmissionVerifier()
		return nil
	})
	if err != nil {
		if private != nil {
			private.Destroy()
		}
		return bootstrapauth.ClientConfig{}, nil, err
	}
	return cfg, private.Destroy, nil
}

func proofWireDecode(encoded string) ([]byte, error) {
	return proofWire(encoded, MaxGovernanceTrustBytes)
}

func (p bootstrapStoreProvider) withEntry(ctx context.Context, fn func(bookEntry) error) error {
	return p.manager.locked(ctx, func() error {
		current, err := p.manager.loadLocked(true)
		if err != nil {
			return err
		}
		book, ok := current.Books[p.bookID]
		if !ok {
			return ErrUnknownBook
		}
		return fn(book)
	})
}

func (p bootstrapStoreProvider) Authorize(ctx context.Context, h enrollment.InviteHeader, phase enrollment.Phase, now time.Time) (enrollment.Approval, error) {
	var approval enrollment.Approval
	err := p.withEntry(ctx, func(book bookEntry) error {
		authority, err := issueInviteAuthority(book, p.inbound, now)
		if err != nil {
			return err
		}
		approval, err = authority.Authorize(ctx, h, phase, now)
		return err
	})
	return approval, err
}

func (p bootstrapStoreProvider) PrepareRecipe(ctx context.Context, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, now time.Time) (bootstrapauth.GrantRecipe, error) {
	var recipe bootstrapauth.GrantRecipe
	err := p.withEntry(ctx, func(book bookEntry) error {
		saved, ok := book.Invites[invite.Header().InviteID]
		if !ok || saved.Entry.State != enrollment.Pending || saved.Entry.InviteDigest != invite.Digest() || !bytes.Equal(saved.Entry.JoinWire, join.Bytes()) || !bytes.Equal(saved.Entry.InviteWire, invite.Bytes()) {
			return ErrUnknownInvite
		}
		authority, err := issueInviteAuthority(book, p.inbound, now)
		if err != nil {
			return err
		}
		if _, err = authority.Authorize(ctx, invite.Header(), enrollment.ConsumePhase, now); err != nil {
			return err
		}
		header, payload, err := inviteMembershipRecipe(book, saved, join)
		if err != nil {
			return err
		}
		recipe = bootstrapauth.GrantRecipe{Header: header, Payload: payload}
		return nil
	})
	return recipe, err
}

// NewBootstrapServer returns a bounded TLS/application owner, not a listener.
// The daemon must own listener configuration and call Invalidate on committed
// book changes before reporting their runtime effects complete.
func (manager *Manager) NewBootstrapServer(ctx context.Context, bookID, inbound string, revocation context.Context, limits bootstrapauth.Limits) (*bootstrapauth.ServerOwner, error) {
	if !validDigest(bookID) || inbound == "" || revocation == nil {
		return nil, ErrInvalid
	}
	p := bootstrapStoreProvider{manager: manager, bookID: bookID, inbound: inbound}
	var keys nodekeys.VerifiedKeySet
	var material *nodekeys.KeyMaterial
	var public bootstrapPublicSnapshot
	err := p.withEntry(ctx, func(book bookEntry) error {
		now := time.Now().UTC()
		if _, err := issueInviteAuthority(book, inbound, now); err != nil {
			return err
		}
		var err error
		keys, err = manager.verifiedKeys(book, now)
		if err != nil {
			return err
		}
		public, err = publicBootstrapSnapshot(book, keys, inbound, now)
		if err != nil {
			return err
		}
		material, err = nodekeys.ImportFromSecretStore(book.Material, keys)
		return err
	})
	if err != nil {
		return nil, err
	}
	p.baseline = public.proof
	return bootstrapauth.NewServerOwner(bootstrapauth.ServerConfig{BookID: addressbook.BookID(bookID), ServerNodeID: manager.root.NodeID(), ServerKeySet: keys, Material: material, Authority: public, AuthProvider: public, Recipes: p, Consumer: p, AdmissionVerifier: public.proof.AdmissionVerifier(), Revocation: revocation, Clock: func() time.Time { return time.Now().UTC() }, Limits: limits, EnrollmentLimits: enrollmentLimits()})
}

func (p bootstrapStoreProvider) Consume(ctx context.Context, call bootstrapauth.ConsumeCall) (bootstrapauth.Artifacts, error) {
	// Only a TLS-owned ConsumeCall can supply the verifier/evidence. No CLI or
	// network JSON can construct this object or substitute a static bearer.
	join, invite := call.Join(), call.Invite()
	store := &bootstrapConsumeStore{provider: p, call: call, clock: func() time.Time { return time.Now().UTC() }}
	_, err := enrollment.Consume(ctx, enrollment.Config{Sponsor: p.manager.root.NodeID(), Authority: p, Store: store, Clock: store.clock, Limits: enrollmentLimits()}, invite.Bytes(), join, call.Evidence())
	if err != nil {
		return bootstrapauth.Artifacts{}, err
	}
	if len(store.artifact) == 0 {
		return bootstrapauth.Artifacts{}, &enrollment.Error{Reason: enrollment.CommitUnknown}
	}
	return bootstrapauth.Artifacts{Membership: bytes.Clone(store.artifact), Checkpoint: bytes.Clone(store.proof)}, nil
}

type bootstrapConsumeStore struct {
	provider bootstrapStoreProvider
	call     bootstrapauth.ConsumeCall
	clock    func() time.Time
	artifact []byte
	proof    []byte
	used     bool
}
type bootstrapConsumeTransaction struct {
	store     *bootstrapConsumeStore
	ctx       context.Context
	book      bookEntry
	saved     inviteEntry
	state     membership.State
	authority enrollment.Authority
	prepared  addressbook.SignedRecord
	next      membership.State
	current   inventory
	admission *storedAdmissionResult
	committed bool
}

func (tx *bootstrapConsumeTransaction) Authority() enrollment.Authority { return tx.authority }
func (tx *bootstrapConsumeTransaction) Channel() enrollment.ChannelVerifier {
	return tx.store.call.ChannelVerifier()
}
func (tx *bootstrapConsumeTransaction) Issuer() enrollment.MembershipIssuer { return tx }
func (tx *bootstrapConsumeTransaction) Get(key enrollment.InviteKey) (enrollment.Entry, bool, error) {
	if key != tx.saved.Entry.Key {
		return enrollment.Entry{}, false, nil
	}
	return cloneInviteEntry(tx.saved.Entry), true, nil
}
func (tx *bootstrapConsumeTransaction) FindJoin(book addressbook.BookID, digest addressbook.Digest) (enrollment.InviteKey, bool, error) {
	if book == tx.saved.Entry.Key.BookID && digest == tx.saved.Entry.JoinDigest {
		return tx.saved.Entry.Key, true, nil
	}
	return enrollment.InviteKey{}, false, nil
}
func (tx *bootstrapConsumeTransaction) PendingCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	return tx.count(book, sponsor, true)
}
func (tx *bootstrapConsumeTransaction) StoredCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	return tx.count(book, sponsor, false)
}
func (tx *bootstrapConsumeTransaction) count(book addressbook.BookID, sponsor identity.NodeID, pending bool) (int, int, error) {
	if book != addressbook.BookID(tx.book.Genesis.Genesis.BookID) {
		return 0, 0, ErrInvalid
	}
	a, b := 0, 0
	for _, entry := range tx.book.Invites {
		if pending && entry.Entry.State != enrollment.Pending {
			continue
		}
		a++
		if entry.Entry.Sponsor == sponsor {
			b++
		}
	}
	return a, b, nil
}
func (*bootstrapConsumeTransaction) CreatePending(enrollment.Entry) error { return ErrInvalid }

func (tx *bootstrapConsumeTransaction) Prepare(ctx context.Context, invite enrollment.VerifiedInvite, channel enrollment.ChannelBinding, now time.Time) (addressbook.SignedRecord, error) {
	if ctx == nil || ctx.Err() != nil || invite.Digest() != tx.saved.Entry.InviteDigest || channel.BookID != invite.Header().BookID || channel.InviteID != invite.Header().InviteID {
		return addressbook.SignedRecord{}, ErrInvalid
	}
	recipe := tx.store.call.Recipe()
	header, payload, err := inviteMembershipRecipe(tx.book, tx.saved, tx.store.call.Join())
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	got, _ := canonicalPublic(recipe.Payload)
	expected, _ := canonicalPublic(payload)
	if header != recipe.Header || !bytes.Equal(got, expected) {
		return addressbook.SignedRecord{}, ErrInvalid
	}
	signer, err := addressbook.NewIdentitySigner(tx.store.provider.manager.root)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	record, err := membership.Sign(header, payload, signer, tx.book.Governance.Parameters)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	next, _, err := membership.Apply(ctx, tx.state, record.Bytes(), now)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	tx.prepared, tx.next = record, next
	if tx.store.call.Join().Version() == enrollment.OperationalJoinVersion {
		if err := tx.prepareAdmission(ctx, invite, channel, now); err != nil {
			return addressbook.SignedRecord{}, err
		}
	}
	return record, nil
}

func (tx *bootstrapConsumeTransaction) CommitConsumed(entry enrollment.Entry) error {
	if tx.committed || entry.State != enrollment.Consumed || entry.Key != tx.saved.Entry.Key || entry.InviteDigest != tx.saved.Entry.InviteDigest || entry.JoinDigest != tx.saved.Entry.JoinDigest || !bytes.Equal(entry.InviteWire, tx.saved.Entry.InviteWire) || !bytes.Equal(entry.JoinWire, tx.saved.Entry.JoinWire) || !bytes.Equal(entry.Membership, tx.prepared.Bytes()) || len(entry.Membership) == 0 || !validDigest(string(entry.ChannelBinding)) {
		return ErrIntegrity
	}
	if err := saveGovernance(&tx.book, tx.next); err != nil {
		return err
	}
	tx.saved.Entry = cloneInviteEntry(entry)
	tx.saved.Admission = tx.admission
	tx.book.Invites = cloneInviteEntries(tx.book.Invites)
	tx.book.Invites[entry.Key.InviteID] = tx.saved
	tx.committed = true
	return nil
}

func (s *bootstrapConsumeStore) Transact(ctx context.Context, change func(enrollment.Transaction) error) error {
	if s.used || change == nil {
		return ErrInvalid
	}
	s.used = true
	return s.provider.manager.locked(ctx, func() error {
		current, err := s.provider.manager.loadLocked(true)
		if err != nil {
			return err
		}
		if err = checkRevision(current, current.Revision); err != nil {
			return err
		}
		book, ok := current.Books[s.provider.bookID]
		if !ok {
			return ErrUnknownBook
		}
		invite := s.call.Invite()
		saved, ok := book.Invites[invite.Header().InviteID]
		if !ok {
			return ErrUnknownInvite
		}
		state, err := restoreGovernance(book)
		if err != nil {
			return err
		}
		authority, err := issueInviteAuthority(book, s.provider.inbound, s.clock())
		if err != nil {
			return err
		}
		tx := &bootstrapConsumeTransaction{store: s, ctx: ctx, book: book, saved: saved, state: state, authority: authority, current: current}
		if err = change(tx); err != nil {
			return err
		}
		if !tx.committed {
			return ErrIntegrity
		}
		next := advancedInventory(current)
		next.Books[s.provider.bookID] = tx.book
		// Claim already linearized under the owner lock. A later cancellation
		// cannot convert a committed record to pending; commit outcome decides.
		if err = s.provider.manager.commitLocked(current, next); err != nil {
			if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				return errors.Join(err, &enrollment.Error{Reason: enrollment.CommitUnknown})
			}
			return err
		}
		s.artifact = append([]byte(nil), tx.saved.Entry.Membership...)
		if tx.saved.Admission != nil {
			s.proof = bytes.Clone(tx.saved.Admission.Proof)
		}
		return nil
	})
}
