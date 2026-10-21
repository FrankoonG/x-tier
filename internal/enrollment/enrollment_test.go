package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type authorityFixture struct {
	state      membership.State
	sponsor    identity.NodeID
	helpers    []Helper
	public     ed25519.PublicKey
	keyID      string
	epoch      uint64
	grantID    string
	parent     membership.GrantRef
	start, end uint64
	deny       atomic.Bool
}

func (a *authorityFixture) Authorize(ctx context.Context, h InviteHeader, _ Phase, now time.Time) (Approval, error) {
	if ctx.Err() != nil || a.deny.Load() || h.Sponsor != a.sponsor || !slices.Equal(h.Helpers, a.helpers) {
		return Approval{}, fail(Unauthorized)
	}
	permit, d := membership.Authorize(a.state, membership.Request{Subject: h.Sponsor, Target: h.IntendedNode, Action: membership.Admit, Group: h.Group}, now)
	if d.State != membership.Ready {
		return Approval{}, fail(Unauthorized)
	}
	binding, _ := BindingDigest(h)
	result := Approval{TrustBindingDigest: addressbook.Digest(strings.Repeat("d", 64)), Binding: binding, Sponsor: permit, PublicKey: a.public, KeyID: a.keyID, KeyEpoch: a.epoch, MembershipGrantID: a.grantID, MembershipParent: a.parent, MembershipPolicyEpoch: d.PolicyEpoch, MembershipNotBefore: a.start, MembershipExpiresAt: a.end}
	for _, helper := range h.Helpers {
		p, d := membership.Authorize(a.state, membership.Request{Subject: helper.NodeID, Target: h.Sponsor, Action: membership.BootstrapAction, Resource: helper.InboundID}, now)
		if d.State != membership.Ready {
			return Approval{}, fail(Unauthorized)
		}
		result.Helpers = append(result.Helpers, p)
	}
	return result, nil
}

type memoryStore struct {
	mu                     sync.Mutex
	entries                map[InviteKey]Entry
	uncertain              bool
	failCommit             bool
	authority              Authority
	channel                ChannelVerifier
	issuer                 MembershipIssuer
	beforeCommit           func()
	uncertainBeforePublish bool
}
type memoryTx struct {
	entries      map[InviteKey]Entry
	failCommit   bool
	authority    Authority
	channel      ChannelVerifier
	issuer       MembershipIssuer
	beforeCommit func()
}

func (tx *memoryTx) Authority() Authority     { return tx.authority }
func (tx *memoryTx) Channel() ChannelVerifier { return tx.channel }
func (tx *memoryTx) Issuer() MembershipIssuer { return tx.issuer }

func (s *memoryStore) Transact(ctx context.Context, fn func(Transaction) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := map[InviteKey]Entry{}
	for k, v := range s.entries {
		v.Membership = append([]byte(nil), v.Membership...)
		v.InviteWire = bytes.Clone(v.InviteWire)
		v.JoinWire = bytes.Clone(v.JoinWire)
		copy[k] = v
	}
	tx := &memoryTx{entries: copy, failCommit: s.failCommit, authority: s.authority, channel: s.channel, issuer: s.issuer, beforeCommit: s.beforeCommit}
	if err := fn(tx); err != nil {
		return err
	}
	if s.uncertainBeforePublish {
		return fail(CommitUnknown)
	}
	s.entries = copy
	if s.uncertain {
		return fail(CommitUnknown)
	}
	return nil
}
func (tx *memoryTx) Get(k InviteKey) (Entry, bool, error) {
	v, ok := tx.entries[k]
	v.Membership = append([]byte(nil), v.Membership...)
	v.InviteWire = bytes.Clone(v.InviteWire)
	v.JoinWire = bytes.Clone(v.JoinWire)
	return v, ok, nil
}
func (tx *memoryTx) FindJoin(book addressbook.BookID, join addressbook.Digest) (InviteKey, bool, error) {
	for k, v := range tx.entries {
		if k.BookID == book && v.JoinDigest == join {
			return k, true, nil
		}
	}
	return InviteKey{}, false, nil
}
func (tx *memoryTx) PendingCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	b, s := 0, 0
	for k, v := range tx.entries {
		if k.BookID == book && v.State == Pending {
			b++
			if v.Sponsor == sponsor {
				s++
			}
		}
	}
	return b, s, nil
}
func (tx *memoryTx) StoredCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	b, s := 0, 0
	for k, v := range tx.entries {
		if k.BookID == book {
			b++
			if v.Sponsor == sponsor {
				s++
			}
		}
	}
	return b, s, nil
}
func (tx *memoryTx) CreatePending(e Entry) error {
	if _, exists := tx.entries[e.Key]; exists {
		return fail(Replay)
	}
	tx.entries[e.Key] = e
	return nil
}
func (tx *memoryTx) CommitConsumed(e Entry) error {
	if tx.beforeCommit != nil {
		tx.beforeCommit()
	}
	if tx.failCommit {
		return errors.New("synthetic protected commit failure")
	}
	if current, ok := tx.entries[e.Key]; !ok || current.State != Pending {
		return fail(Replay)
	}
	tx.entries[e.Key] = e
	return nil
}

type channelFixture struct {
	authority                 Authority
	helper                    Helper
	mutate                    func(*ChannelBinding)
	fail                      bool
	calls                     atomic.Int64
	mu                        sync.Mutex
	generation                uint64
	revoked, claimed, settled bool
	outcome                   ConsumeOutcome
	claims                    int
	settleHook                func(ConsumeOutcome)
}

func (c *channelFixture) Verify(_ context.Context, v VerifiedInvite, evidence []byte, now time.Time) (ChannelBinding, ConsumeLease, error) {
	c.calls.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail || string(evidence) != "trusted-channel-test-evidence" {
		return ChannelBinding{}, nil, fail(ChannelRequired)
	}
	if c.revoked || c.claimed || c.settled {
		return ChannelBinding{}, nil, fail(ChannelRequired)
	}
	h := v.header
	approval, err := c.authority.Authorize(context.Background(), h, ConsumePhase, now)
	if err != nil {
		return ChannelBinding{}, nil, err
	}
	b := ChannelBinding{TrustBindingDigest: approval.TrustBindingDigest, SponsorCapabilityDigest: approval.Sponsor.Decision().CapabilityDigest, HelperCapabilityDigest: approval.Helpers[0].Decision().CapabilityDigest, BookID: h.BookID, InviteID: h.InviteID, IntendedNode: h.IntendedNode, EnrollmentKey: h.EnrollmentKey, Sponsor: h.Sponsor, Helper: c.helper, Service: BootstrapService, Binding: addressbook.Digest(strings.Repeat("c", 64)), ValidUntil: now.Add(time.Minute)}
	if c.mutate != nil {
		c.mutate(&b)
	}
	return b, &channelFixtureLease{owner: c, binding: b, generation: c.generation}, nil
}

type channelFixtureLease struct {
	owner      *channelFixture
	binding    ChannelBinding
	generation uint64
	once       sync.Once
}

func (l *channelFixtureLease) Claim(ctx context.Context, expected ChannelBinding, _ addressbook.SignedRecord, now time.Time) error {
	c := l.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claims++
	if ctx.Err() != nil || expected != l.binding || !now.Before(l.binding.ValidUntil) || c.generation != l.generation || c.revoked || c.claimed || c.settled {
		return fail(ChannelRequired)
	}
	c.claimed = true
	return nil
}
func (l *channelFixtureLease) Settle(outcome ConsumeOutcome) {
	l.once.Do(func() {
		c := l.owner
		c.mu.Lock()
		c.settled = true
		c.outcome = outcome
		hook := c.settleHook
		c.mu.Unlock()
		if hook != nil {
			hook(outcome)
		}
	})
}

type issuerFixture struct {
	record       addressbook.SignedRecord
	calls        atomic.Int64
	fail         bool
	beforeReturn func()
}

func (i *issuerFixture) Prepare(context.Context, VerifiedInvite, ChannelBinding, time.Time) (addressbook.SignedRecord, error) {
	i.calls.Add(1)
	if i.beforeReturn != nil {
		i.beforeReturn()
	}
	if i.fail {
		return addressbook.SignedRecord{}, fail(Unauthorized)
	}
	return i.record, nil
}

type enrollmentFixture struct {
	t                     *testing.T
	now                   time.Time
	cfg                   Config
	join                  VerifiedJoin
	private               *PrivateKey
	root, sponsor, helper *identity.Identity
	auth                  *authorityFixture
	store                 *memoryStore
	channel               *channelFixture
	issuer                *issuerFixture
	secret                *Secret
	book                  addressbook.BookID
	limits                Limits
}

func testRoot(t *testing.T, n byte) *identity.Identity {
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func testLimits() Limits {
	return Limits{MaxJoinBytes: 4096, MaxInviteBytes: 32 << 10, MaxBootstrapBytes: 4096, MaxProofBytes: 4096, MaxHelpers: 4, MaxPendingPerBook: 8, MaxPendingPerSponsor: 4, MaxRecordsPerBook: 32, MaxRecordsPerSponsor: 16, MaxJoinLifetime: 10 * time.Minute, MaxInviteLifetime: 5 * time.Minute}
}
func fixture(t *testing.T) *enrollmentFixture {
	t.Helper()
	f := &enrollmentFixture{t: t, now: time.Date(2026, 9, 19, 1, 0, 0, 0, time.UTC), root: testRoot(t, 21), sponsor: testRoot(t, 22), helper: testRoot(t, 23), limits: testLimits(), store: &memoryStore{entries: map[InviteKey]Entry{}}}
	admin := testRoot(t, 24)
	sum := sha256.Sum256([]byte("enrollment-governance-fixture"))
	f.book = addressbook.BookID(hex.EncodeToString(sum[:]))
	authority := membership.Authority{Identity: admin.Public(), KeyID: "governance", Generation: 1, NotBefore: uint64(f.now.Add(-time.Hour).Unix()), ExpiresAt: uint64(f.now.Add(time.Hour).Unix())}
	rules := membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}
	policy := membership.Policy{Version: 1, BookID: f.book, Epoch: 1, Admin: authority, Rules: rules}
	commit, _ := membership.PolicyCommitment(policy)
	l := addressbook.DefaultLimits()
	l.MaxSequenceAdvance = 1
	parameters := membership.Parameters{Records: l, MaxCheckpointAge: 10 * time.Minute, MaxCheckpointLifetime: 10 * time.Minute, MaxGrantLifetime: time.Hour, MaxSessionLifetime: 5 * time.Minute, MaxControlHeads: 64, MaxRevocations: 64, MaxDependencies: 128, RevocationSLA: map[membership.Action]membership.SLA{}, ExpirySLA: map[membership.Action]membership.SLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		parameters.RevocationSLA[action] = membership.SLA{Immediate: true}
		parameters.ExpirySLA[action] = membership.SLA{Immediate: true}
	}
	state, err := membership.New(membership.GenesisAnchor{BookID: f.book, Admin: authority, PolicyCommitment: commit}, parameters)
	if err != nil {
		t.Fatal(err)
	}
	adminSigner, _ := addressbook.NewIdentitySigner(admin)
	sign := func(kind addressbook.Kind, owner, resource string, payload membership.Payload, signer addressbook.RecordSigner, node identity.NodeID, key string) addressbook.SignedRecord {
		t.Helper()
		stream, _ := addressbook.StreamID(f.book, kind, owner, resource)
		h := addressbook.Header{Version: 1, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: f.book, Kind: kind, LogicalOwner: owner, SignerNodeID: string(node), SignerKeyID: key, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(10 * time.Minute).Unix())}
		r, err := membership.Sign(h, payload, signer, parameters)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	put := func(record addressbook.SignedRecord) {
		t.Helper()
		next, _, err := membership.Apply(context.Background(), state, record.Bytes(), f.now)
		if err != nil {
			t.Fatal(err)
		}
		state = next
	}
	put(sign(addressbook.BookPolicy, string(f.book), "", policy, adminSigner, admin.NodeID(), authority.KeyID))
	baseScope := func() membership.Scope {
		return membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
	}
	for i, node := range []*identity.Identity{f.sponsor, f.helper} {
		scope := baseScope()
		scope.AdmitSubjects = []identity.NodeID{node.NodeID()}
		scope.Groups = []string{"group-a"}
		id := fmt.Sprintf("member-%d", i)
		p := membership.MembershipGrant{Version: 1, BookID: f.book, ResourceID: id, ID: id, Issuer: admin.NodeID(), Subject: node.Public(), Action: membership.Admit, Scope: scope, NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
		put(sign(addressbook.MembershipGrant, string(admin.NodeID()), id, p, adminSigner, admin.NodeID(), authority.KeyID))
	}
	var sponsorSigner addressbook.RecordSigner
	var sponsorKeyID string
	for _, node := range []*identity.Identity{admin, f.sponsor, f.helper} {
		material, set, err := nodekeys.Generate(node, nodekeys.GenerationOptions{BookID: string(f.book), Epoch: 1, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := membership.NewKeySetPayload(set.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		rootSigner, _ := addressbook.NewIdentitySigner(node)
		put(sign(addressbook.NodeKeySet, string(node.NodeID()), "", payload, rootSigner, node.NodeID(), "identity-root"))
		if node == f.sponsor {
			verified, _ := state.KeySet(node.NodeID())
			key, _ := verified.Key(nodekeys.PurposeRecordSigning)
			sponsorKeyID = key.KeyID
			private, _ := material.Signer(nodekeys.PurposeRecordSigning, verified, f.now)
			sponsorSigner, _ = addressbook.NewOperationalSigner(private)
		}
	}
	admit := baseScope()
	admit.AnyAdmitSubject = true
	admit.Groups = []string{"group-a"}
	cap := membership.CapabilityGrant{Version: 1, BookID: f.book, ResourceID: "sponsor-admit", ID: "sponsor-admit", Issuer: admin.NodeID(), Subject: f.sponsor.NodeID(), Action: membership.Admit, Scope: admit, NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
	put(sign(addressbook.CapabilityGrant, string(admin.NodeID()), cap.ID, cap, adminSigner, admin.NodeID(), authority.KeyID))
	bootstrap := baseScope()
	bootstrap.Targets = []identity.NodeID{f.sponsor.NodeID()}
	bootstrap.Resources = []string{"bootstrap-entry"}
	cap.Subject = f.helper.NodeID()
	cap.Action = membership.BootstrapAction
	cap.Scope = bootstrap
	cap.ResourceID = "helper-bootstrap"
	cap.ID = cap.ResourceID
	put(sign(addressbook.CapabilityGrant, string(admin.NodeID()), cap.ID, cap, adminSigner, admin.NodeID(), authority.KeyID))
	cp, err := membership.CheckpointCandidate(state)
	if err != nil {
		t.Fatal(err)
	}
	put(sign(addressbook.BookCheckpoint, string(f.book), "", cp, adminSigner, admin.NodeID(), authority.KeyID))
	f.auth = &authorityFixture{state: state, sponsor: f.sponsor.NodeID(), helpers: []Helper{{f.helper.NodeID(), "bootstrap-entry"}}, public: sponsorSigner.PublicKey(), keyID: sponsorKeyID, epoch: 1}
	join, private, err := NewJoin(f.root, f.book, "group-a", f.now, f.now.Add(10*time.Minute), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	f.private = private
	f.join, err = VerifyJoin(join.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	memberScope := baseScope()
	memberScope.AdmitSubjects = []identity.NodeID{f.root.NodeID()}
	memberScope.Groups = []string{"group-a"}
	member := membership.MembershipGrant{Version: 1, BookID: f.book, ResourceID: "invited-member", ID: "invited-member", Parent: membership.GrantRef{Issuer: admin.NodeID(), ID: "sponsor-admit"}, Issuer: f.sponsor.NodeID(), Subject: f.root.Public(), Action: membership.Admit, Scope: memberScope, NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
	f.issuer = &issuerFixture{record: sign(addressbook.MembershipGrant, string(f.sponsor.NodeID()), member.ID, member, sponsorSigner, f.sponsor.NodeID(), sponsorKeyID)}
	f.channel = &channelFixture{helper: f.auth.helpers[0], authority: f.auth}
	f.auth.parent = member.Parent
	f.auth.grantID = member.ID
	f.auth.start = member.NotBefore
	f.auth.end = member.ExpiresAt
	f.store.authority = f.auth
	f.store.channel = f.channel
	f.store.issuer = f.issuer
	f.secret, _ = NewBootstrapSecret([]byte("synthetic-sensitive-bootstrap-leaf"), f.limits)
	f.cfg = Config{Sponsor: f.sponsor.NodeID(), KeyID: sponsorKeyID, KeyEpoch: 1, Signer: sponsorSigner, Authority: f.auth, Store: f.store, Clock: func() time.Time { return f.now }, Limits: f.limits}
	t.Cleanup(private.Destroy)
	t.Cleanup(f.secret.Destroy)
	return f
}
func (f *enrollmentFixture) issue() Invite {
	f.t.Helper()
	invite, err := Issue(context.Background(), f.cfg, f.join, f.auth.helpers, f.now.Add(3*time.Minute), f.secret)
	if err != nil {
		f.t.Fatal(err)
	}
	return invite
}
func (f *enrollmentFixture) verify(invite Invite) VerifiedInvite {
	f.t.Helper()
	v, err := VerifyInvite(context.Background(), invite.Bytes(), f.join, f.sponsor.NodeID(), f.auth, f.now, f.limits)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func TestDirectedInviteEncryptsOnlyForEnrollmentRecipient(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	if bytes.Contains(invite.Bytes(), []byte("synthetic-sensitive")) {
		t.Fatal("plaintext leaked into helper artifact")
	}
	verified := f.verify(invite)
	secret, err := OpenBootstrap(context.Background(), verified, f.private, f.auth, f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	plain, _ := secret.CopyForBootstrap()
	defer clear(plain)
	if string(plain) != "synthetic-sensitive-bootstrap-leaf" {
		t.Fatal("bootstrap round trip")
	}
	otherJoin, other, err := NewJoin(f.root, f.book, "group-a", f.now, f.now.Add(10*time.Minute), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if _, err := OpenBootstrap(context.Background(), verified, other, f.auth, f.now, f.limits); !errors.Is(err, &Error{Reason: WrongRecipient}) {
		t.Fatal("other enrollment key decrypted", err)
	}
	_ = otherJoin
}

func TestJoinTamperingWrongBookAndPurposeAreRejected(t *testing.T) {
	f := fixture(t)
	var value joinWire
	_ = json.Unmarshal(f.join.Bytes(), &value)
	for _, mutate := range []func(*JoinBody){func(b *JoinBody) { b.BookID = addressbook.BookID(strings.Repeat("a", 64)) }, func(b *JoinBody) { b.Identity = f.helper.Public() }, func(b *JoinBody) { b.EnrollmentKey = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }, func(b *JoinBody) { b.Group = "group-b" }, func(b *JoinBody) { b.Suite.Mode = 1 }} {
		copy := value
		mutate(&copy.Join)
		raw, _ := canonical(copy)
		if _, err := VerifyJoin(raw, f.book, f.root.NodeID(), f.now, f.limits); err == nil {
			t.Fatal("tampered join accepted")
		}
	}
	body, _ := canonical(value.Join)
	sig, _ := f.root.Sign(identity.SignaturePurposeIdentityProof, body)
	value.Signature = base64.RawURLEncoding.EncodeToString(sig)
	raw, _ := canonical(value)
	if _, err := VerifyJoin(raw, f.book, f.root.NodeID(), f.now, f.limits); err == nil {
		t.Fatal("identity proof signature reused as join")
	}
}

func TestInviteEveryBindingAndCiphertextAreSigned(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	var original inviteWire
	_ = json.Unmarshal(invite.Bytes(), &original)
	for _, name := range []string{"book", "recipient", "key", "sponsor", "helper", "inbound", "service", "expiry", "nonce", "id", "suite", "ciphertext", "enc"} {
		t.Run(name, func(t *testing.T) {
			value := original
			value.Header = cloneHeader(original.Header)
			switch name {
			case "book":
				value.Header.BookID = addressbook.BookID(strings.Repeat("a", 64))
			case "recipient":
				value.Header.IntendedNode = f.helper.NodeID()
			case "key":
				value.Header.EnrollmentKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			case "sponsor":
				value.Header.Sponsor = f.helper.NodeID()
			case "helper":
				value.Header.Helpers[0].NodeID = f.sponsor.NodeID()
			case "inbound":
				value.Header.Helpers[0].InboundID = "admin"
			case "service":
				value.Header.Services = []string{"rendr"}
			case "expiry":
				value.Header.ExpiresAt++
			case "nonce":
				value.Header.Nonce = strings.Repeat("a", 64)
			case "id":
				value.Header.InviteID = strings.Repeat("b", 32)
			case "suite":
				value.Header.Suite.AEAD = 3
			case "ciphertext":
				raw, _ := base64.RawURLEncoding.DecodeString(value.Ciphertext)
				raw[0] ^= 1
				value.Ciphertext = base64.RawURLEncoding.EncodeToString(raw)
			case "enc":
				raw, _ := base64.RawURLEncoding.DecodeString(value.Encapsulated)
				raw[0] ^= 1
				value.Encapsulated = base64.RawURLEncoding.EncodeToString(raw)
			}
			raw, _ := canonical(value)
			if _, err := VerifyInvite(context.Background(), raw, f.join, f.sponsor.NodeID(), f.auth, f.now, f.limits); err == nil {
				t.Fatal("modified invite accepted")
			}
		})
	}

}

func TestAuthorityExpiryAndPlainSecretBoundaries(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	verified := f.verify(invite)
	f.auth.deny.Store(true)
	if _, err := OpenBootstrap(context.Background(), verified, f.private, f.auth, f.now, f.limits); err == nil {
		t.Fatal("stale verified artifact bypassed current sponsor authority")
	}
	f.auth.deny.Store(false)
	if _, err := VerifyInvite(context.Background(), invite.Bytes(), f.join, f.sponsor.NodeID(), f.auth, f.now.Add(4*time.Minute), f.limits); err == nil {
		t.Fatal("expired invite verified")
	}
	for _, value := range []any{f.private, f.secret} {
		if raw, err := json.Marshal(value); err == nil || bytes.Contains(raw, []byte("synthetic-sensitive")) {
			t.Fatal("secret encoded through ordinary JSON")
		}
		if !strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), "REDACTED") {
			t.Fatal("secret formatting bypass")
		}
	}
	raw, err := f.private.ExportForSecretStore()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	restored, err := ImportFromSecretStore(raw, f.join)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Destroy()
	if _, err := OpenBootstrap(context.Background(), verified, restored, f.auth, f.now, f.limits); err != nil {
		t.Fatal(err)
	}
	f.private.Destroy()
	if _, err := f.private.ExportForSecretStore(); err == nil {
		t.Fatal("destroyed key exported")
	}
}

func TestProtectedAtomicConsumptionHasOneWinner(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	var success atomic.Int64
	var group sync.WaitGroup
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			receipt, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence"))
			if err == nil {
				if receipt.State != "consumed-membership-prepared" {
					t.Error("wrong state")
				}
				success.Add(1)
			} else if !errors.Is(err, &Error{Reason: Replay}) {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if success.Load() != 1 || f.issuer.calls.Load() != 1 || f.channel.calls.Load() != 1 {
		t.Fatal("concurrent replay had multiple grant issuers")
	}
	if f.channel.claims != 1 || !f.channel.claimed || f.channel.outcome != ConsumeCommitted {
		t.Fatal("concurrent consume did not perform exactly one final claim/settlement")
	}
	entry := f.store.entries[inviteKey(invite.header)]
	if entry.State != Consumed || len(entry.Membership) == 0 || entry.ChannelBinding == "" {
		t.Fatal("grant/replay state did not commit together")
	}
	if _, err := Issue(context.Background(), f.cfg, f.join, f.auth.helpers, f.now.Add(time.Minute), f.secret); !errors.Is(err, &Error{Reason: Replay}) {
		t.Fatal("consumed join reissued an invite")
	}
}

func TestConsumeRejectsHelperImpersonationAndMismatchedChannel(t *testing.T) {
	for _, mode := range []string{"helper-sponsor", "missing-channel", "bad-evidence", "recipient", "enrollment-key", "helper", "service", "book", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			cfg := f.cfg
			evidence := []byte("trusted-channel-test-evidence")
			switch mode {
			case "helper-sponsor":
				cfg.Sponsor = f.helper.NodeID()
			case "missing-channel":
				f.store.channel = nil
			case "bad-evidence":
				evidence = []byte("possession=true")
			default:
				f.channel.mutate = func(c *ChannelBinding) {
					switch mode {
					case "recipient":
						c.IntendedNode = f.helper.NodeID()
					case "enrollment-key":
						c.EnrollmentKey = "other"
					case "helper":
						c.Helper.InboundID = "other"
					case "service":
						c.Service = "admin"
					case "book":
						c.BookID = addressbook.BookID(strings.Repeat("a", 64))
					case "expiry":
						c.ValidUntil = f.now
					}
				}
			}
			if _, err := Consume(context.Background(), cfg, invite.Bytes(), f.join, evidence); err == nil {
				t.Fatal("channel bypass accepted")
			}
			if f.store.entries[inviteKey(invite.header)].State != Pending || f.issuer.calls.Load() != 0 {
				t.Fatal("failed channel consumed or issued membership")
			}
		})
	}
}

func TestTransactionRollbackUnknownOutcomeAndLimits(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	f.store.failCommit = true
	if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); err == nil {
		t.Fatal("commit failure reported success")
	}
	if f.store.entries[inviteKey(invite.header)].State != Pending {
		t.Fatal("failed transaction consumed invite")
	}
	f.store.failCommit = false
	// A failed transaction permanently retires that channel receipt. Recovery
	// requires a fresh proven channel even though durable invite state is pending.
	f.channel = &channelFixture{helper: f.auth.helpers[0], authority: f.auth}
	f.store.channel = f.channel
	f.store.uncertain = true
	if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); !errors.Is(err, &Error{Reason: CommitUnknown}) {
		t.Fatal("uncertain commit reported settled outcome")
	}
	f.store.uncertain = false
	if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); !errors.Is(err, &Error{Reason: Replay}) {
		t.Fatal("unknown-outcome retry issued duplicate membership")
	}
	g := fixture(t)
	g.cfg.Limits.MaxPendingPerSponsor = 1
	g.issue()
	join, key, err := NewJoin(g.root, g.book, "group-a", g.now, g.now.Add(10*time.Minute), g.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	verified, err := VerifyJoin(join.Bytes(), g.book, g.root.NodeID(), g.now, g.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Issue(context.Background(), g.cfg, verified, g.auth.helpers, g.now.Add(time.Minute), g.secret); !errors.Is(err, &Error{Reason: LimitExceeded}) {
		t.Fatal("pending quota not enforced")
	}
	if _, err := VerifyJoin(bytes.Repeat([]byte("x"), g.limits.MaxJoinBytes+1), g.book, g.root.NodeID(), g.now, g.limits); err == nil {
		t.Fatal("oversize join accepted")
	}
}
