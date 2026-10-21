package bootstrapauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type authorityFixture struct {
	state      membership.State
	sponsor    identity.NodeID
	helpers    []enrollment.Helper
	public     ed25519.PublicKey
	keyID      string
	epoch      uint64
	grantID    string
	parent     membership.GrantRef
	start, end uint64
	deny       atomic.Bool
}

func (a *authorityFixture) Authorize(ctx context.Context, h enrollment.InviteHeader, _ enrollment.Phase, now time.Time) (enrollment.Approval, error) {
	if ctx.Err() != nil || a.deny.Load() || h.Sponsor != a.sponsor || !slices.Equal(h.Helpers, a.helpers) {
		return enrollment.Approval{}, fixtureError(enrollment.Unauthorized)
	}
	permit, d := membership.Authorize(a.state, membership.Request{Subject: h.Sponsor, Target: h.IntendedNode, Action: membership.Admit, Group: h.Group}, now)
	if d.State != membership.Ready {
		return enrollment.Approval{}, fixtureError(enrollment.Unauthorized)
	}
	binding, _ := enrollment.BindingDigest(h)
	result := enrollment.Approval{Binding: binding, Sponsor: permit, PublicKey: a.public, KeyID: a.keyID, KeyEpoch: a.epoch, MembershipGrantID: a.grantID, MembershipParent: a.parent, MembershipPolicyEpoch: d.PolicyEpoch, MembershipNotBefore: a.start, MembershipExpiresAt: a.end, TrustBindingDigest: addressbook.Digest(strings.Repeat("d", 64))}
	for _, helper := range h.Helpers {
		p, d := membership.Authorize(a.state, membership.Request{Subject: helper.NodeID, Target: h.Sponsor, Action: membership.BootstrapAction, Resource: helper.InboundID}, now)
		if d.State != membership.Ready {
			return enrollment.Approval{}, fixtureError(enrollment.Unauthorized)
		}
		result.Helpers = append(result.Helpers, p)
	}
	return result, nil
}

type memoryStore struct {
	mu                     sync.Mutex
	entries                map[enrollment.InviteKey]enrollment.Entry
	uncertain              bool
	failCommit             bool
	authority              enrollment.Authority
	channel                enrollment.ChannelVerifier
	issuer                 enrollment.MembershipIssuer
	beforeCommit           func()
	uncertainBeforePublish bool
}
type memoryTx struct {
	entries      map[enrollment.InviteKey]enrollment.Entry
	failCommit   bool
	authority    enrollment.Authority
	channel      enrollment.ChannelVerifier
	issuer       enrollment.MembershipIssuer
	beforeCommit func()
}

func (tx *memoryTx) Authority() enrollment.Authority     { return tx.authority }
func (tx *memoryTx) Channel() enrollment.ChannelVerifier { return tx.channel }
func (tx *memoryTx) Issuer() enrollment.MembershipIssuer { return tx.issuer }

func (s *memoryStore) Transact(ctx context.Context, fn func(enrollment.Transaction) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := map[enrollment.InviteKey]enrollment.Entry{}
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
		return fixtureError(enrollment.CommitUnknown)
	}
	s.entries = copy
	if s.uncertain {
		return fixtureError(enrollment.CommitUnknown)
	}
	return nil
}
func (tx *memoryTx) Get(k enrollment.InviteKey) (enrollment.Entry, bool, error) {
	v, ok := tx.entries[k]
	v.Membership = append([]byte(nil), v.Membership...)
	v.InviteWire = bytes.Clone(v.InviteWire)
	v.JoinWire = bytes.Clone(v.JoinWire)
	return v, ok, nil
}
func (tx *memoryTx) FindJoin(book addressbook.BookID, join addressbook.Digest) (enrollment.InviteKey, bool, error) {
	for k, v := range tx.entries {
		if k.BookID == book && v.JoinDigest == join {
			return k, true, nil
		}
	}
	return enrollment.InviteKey{}, false, nil
}
func (tx *memoryTx) PendingCount(book addressbook.BookID, sponsor identity.NodeID) (int, int, error) {
	b, s := 0, 0
	for k, v := range tx.entries {
		if k.BookID == book && v.State == enrollment.Pending {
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
func (tx *memoryTx) CreatePending(e enrollment.Entry) error {
	if _, exists := tx.entries[e.Key]; exists {
		return fixtureError(enrollment.Replay)
	}
	tx.entries[e.Key] = e
	return nil
}
func (tx *memoryTx) CommitConsumed(e enrollment.Entry) error {
	if tx.beforeCommit != nil {
		tx.beforeCommit()
	}
	if tx.failCommit {
		return errors.New("synthetic protected commit failure")
	}
	if current, ok := tx.entries[e.Key]; !ok || current.State != enrollment.Pending {
		return fixtureError(enrollment.Replay)
	}
	tx.entries[e.Key] = e
	return nil
}

type issuerFixture struct {
	record       addressbook.SignedRecord
	calls        atomic.Int64
	fail         bool
	beforeReturn func()
}

func (i *issuerFixture) Prepare(context.Context, enrollment.VerifiedInvite, enrollment.ChannelBinding, time.Time) (addressbook.SignedRecord, error) {
	i.calls.Add(1)
	if i.beforeReturn != nil {
		i.beforeReturn()
	}
	if i.fail {
		return addressbook.SignedRecord{}, fixtureError(enrollment.Unauthorized)
	}
	return i.record, nil
}

type enrollmentFixture struct {
	t                     *testing.T
	now                   time.Time
	cfg                   enrollment.Config
	join                  enrollment.VerifiedJoin
	private               *enrollment.PrivateKey
	root, sponsor, helper *identity.Identity
	auth                  *authorityFixture
	store                 *memoryStore
	serverMaterial        *nodekeys.KeyMaterial
	issuer                *issuerFixture
	secret                *enrollment.Secret
	book                  addressbook.BookID
	limits                enrollment.Limits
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
func testLimits() enrollment.Limits {
	return enrollment.Limits{MaxJoinBytes: 4096, MaxInviteBytes: 32 << 10, MaxBootstrapBytes: 4096, MaxProofBytes: 4096, MaxHelpers: 4, MaxPendingPerBook: 8, MaxPendingPerSponsor: 4, MaxRecordsPerBook: 32, MaxRecordsPerSponsor: 16, MaxJoinLifetime: 10 * time.Minute, MaxInviteLifetime: 5 * time.Minute}
}
func fixture(t *testing.T) *enrollmentFixture {
	t.Helper()
	f := &enrollmentFixture{t: t, now: time.Now().UTC().Truncate(time.Second), root: testRoot(t, 21), sponsor: testRoot(t, 22), helper: testRoot(t, 23), limits: testLimits(), store: &memoryStore{entries: map[enrollment.InviteKey]enrollment.Entry{}}}
	f.helper = f.sponsor
	admin := f.sponsor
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
	for _, node := range []*identity.Identity{f.sponsor} {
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
			f.serverMaterial = material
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
	f.auth = &authorityFixture{state: state, sponsor: f.sponsor.NodeID(), helpers: []enrollment.Helper{{NodeID: f.helper.NodeID(), InboundID: "bootstrap-entry"}}, public: sponsorSigner.PublicKey(), keyID: sponsorKeyID, epoch: 1}
	join, private, err := enrollment.NewJoin(f.root, f.book, "group-a", f.now, f.now.Add(10*time.Minute), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	f.private = private
	f.join, err = enrollment.VerifyJoin(join.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	memberScope := baseScope()
	memberScope.AdmitSubjects = []identity.NodeID{f.root.NodeID()}
	memberScope.Groups = []string{"group-a"}
	member := membership.MembershipGrant{Version: 1, BookID: f.book, ResourceID: "invited-member", ID: "invited-member", Parent: membership.GrantRef{Issuer: admin.NodeID(), ID: "sponsor-admit"}, Issuer: f.sponsor.NodeID(), Subject: f.root.Public(), Action: membership.Admit, Scope: memberScope, NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
	f.issuer = &issuerFixture{record: sign(addressbook.MembershipGrant, string(f.sponsor.NodeID()), member.ID, member, sponsorSigner, f.sponsor.NodeID(), sponsorKeyID)}

	f.auth.parent = member.Parent
	f.auth.grantID = member.ID
	f.auth.start = member.NotBefore
	f.auth.end = member.ExpiresAt
	f.store.authority = f.auth

	f.store.issuer = f.issuer
	f.secret, _ = enrollment.NewBootstrapSecret([]byte("synthetic-sensitive-bootstrap-leaf"), f.limits)
	f.cfg = enrollment.Config{Sponsor: f.sponsor.NodeID(), KeyID: sponsorKeyID, KeyEpoch: 1, Signer: sponsorSigner, Authority: f.auth, Store: f.store, Clock: func() time.Time { return f.now }, Limits: f.limits}
	t.Cleanup(private.Destroy)
	t.Cleanup(f.secret.Destroy)
	return f
}
func (f *enrollmentFixture) issue() enrollment.Invite {
	f.t.Helper()
	invite, err := enrollment.Issue(context.Background(), f.cfg, f.join, f.auth.helpers, f.now.Add(3*time.Minute), f.secret)
	if err != nil {
		f.t.Fatal(err)
	}
	return invite
}
func (f *enrollmentFixture) verify(invite enrollment.Invite) enrollment.VerifiedInvite {
	f.t.Helper()
	v, err := enrollment.VerifyInvite(context.Background(), invite.Bytes(), f.join, f.sponsor.NodeID(), f.auth, f.now, f.limits)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func fixtureError(reason enrollment.Reason) error { return &enrollment.Error{Reason: reason} }
