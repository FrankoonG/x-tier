package membership

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type signingFixture struct {
	node   identity.NodeID
	key    string
	epoch  uint64
	signer addressbook.RecordSigner
}

func keyPayload(t *testing.T, raw []byte) KeySet {
	t.Helper()
	p, err := NewKeySetPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type fixture struct {
	t                              *testing.T
	now                            time.Time
	params                         Parameters
	anchor                         GenesisAnchor
	state                          State
	admin, sponsor, member, target *identity.Identity
	adminSigner                    signingFixture
	operational                    map[identity.NodeID]signingFixture
	historical                     []nodekeys.VerifiedKeySet
}

func rootFixture(t *testing.T, n byte) *identity.Identity {
	t.Helper()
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
func rootSigner(t *testing.T, root *identity.Identity, key string, epoch uint64) signingFixture {
	t.Helper()
	signer, err := addressbook.NewIdentitySigner(root)
	if err != nil {
		t.Fatal(err)
	}
	return signingFixture{root.NodeID(), key, epoch, signer}
}
func emptyScope() Scope {
	return Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []Operation{}}
}
func admissionScope(node identity.NodeID) Scope {
	s := emptyScope()
	s.Groups = []string{"group-a"}
	s.AdmitSubjects = []identity.NodeID{node}
	return s
}
func operationScope(target identity.NodeID, resource string) Scope {
	s := emptyScope()
	s.Targets = []identity.NodeID{target}
	s.Resources = []string{resource}
	return s
}
func newFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Date(2026, 9, 19, 0, 0, 0, 0, time.UTC)
	r := addressbook.DefaultLimits()
	r.MaxStreamsPerOwner = 256
	r.MaxStreamsPerSigner = 256
	r.MaxSequenceAdvance = 1
	p := Parameters{Records: r, MaxCheckpointAge: 10 * time.Minute, MaxCheckpointLifetime: 30 * time.Minute, MaxGrantLifetime: 2 * time.Hour, MaxSessionLifetime: 5 * time.Minute, MaxControlHeads: 128, MaxRevocations: 128, MaxDependencies: 512, RevocationSLA: map[Action]SLA{}, ExpirySLA: map[Action]SLA{}}
	for _, action := range actions {
		p.RevocationSLA[action] = SLA{Immediate: true}
		p.ExpirySLA[action] = SLA{Immediate: true}
	}
	p.RevocationSLA[Relay] = SLA{Drain: 5 * time.Second}
	p.ExpirySLA[Relay] = SLA{Drain: 5 * time.Second}
	f := &fixture{t: t, now: now, params: p, admin: rootFixture(t, 1), sponsor: rootFixture(t, 2), member: rootFixture(t, 3), target: rootFixture(t, 4), operational: map[identity.NodeID]signingFixture{}}
	sum := sha256.Sum256([]byte("synthetic trusted membership fixture book"))
	book := addressbook.BookID(hex.EncodeToString(sum[:]))
	admin := Authority{Identity: f.admin.Public(), KeyID: "governance-root", Generation: 1, NotBefore: uint64(now.Add(-time.Hour).Unix()), ExpiresAt: uint64(now.Add(24 * time.Hour).Unix())}
	policy := Policy{Version: Version, BookID: book, Epoch: 1, Admin: admin, Rules: Rules{Governance: Governance, GrantCompatibility: InvalidatePrevious, ControlVisibility: FullBook, CommonSettings: []string{"log_level", "max_response_bytes"}}}
	commit, err := PolicyCommitment(policy)
	if err != nil {
		t.Fatal(err)
	}
	f.anchor = GenesisAnchor{BookID: book, Admin: admin, PolicyCommitment: commit}
	f.state, err = New(f.anchor, p)
	if err != nil {
		t.Fatal(err)
	}
	f.adminSigner = rootSigner(t, f.admin, admin.KeyID, 1)
	f.put(policy, f.adminSigner)
	f.installKeys(f.admin, 1, "")
	return f
}
func (f *fixture) record(payload Payload, sig signingFixture) addressbook.SignedRecord {
	f.t.Helper()
	kind := payload.recordKind()
	owner := string(sig.node)
	resource := ""
	expires := f.now.Add(time.Hour)
	switch p := payload.(type) {
	case Policy:
		owner = string(f.anchor.BookID)
		expires = f.now.Add(6 * time.Hour)
	case *Policy:
		owner = string(f.anchor.BookID)
		expires = f.now.Add(6 * time.Hour)
	case Checkpoint:
		owner = string(f.anchor.BookID)
		expires = f.now.Add(10 * time.Minute)
	case *Checkpoint:
		owner = string(f.anchor.BookID)
		expires = f.now.Add(10 * time.Minute)
	case CapabilityGrant:
		resource = p.ID
		expires = time.Unix(int64(p.ExpiresAt), 0)
	case *CapabilityGrant:
		resource = p.ID
		expires = time.Unix(int64(p.ExpiresAt), 0)
	case MembershipGrant:
		resource = p.ID
		expires = time.Unix(int64(p.ExpiresAt), 0)
	case *MembershipGrant:
		resource = p.ID
		expires = time.Unix(int64(p.ExpiresAt), 0)
	case Revocation:
		resource = p.ResourceID
	case *Revocation:
		resource = p.ResourceID
	}
	stream, err := addressbook.StreamID(f.anchor.BookID, kind, owner, resource)
	if err != nil {
		f.t.Fatal(err)
	}
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: f.anchor.BookID, Kind: kind, LogicalOwner: owner, SignerNodeID: string(sig.node), SignerKeyID: sig.key, KeyEpoch: sig.epoch, StreamID: stream, Sequence: 1, IssuedAt: uint64(f.now.Unix()), ValidUntil: uint64(expires.Unix())}
	if previous, exists := f.state.Head(kind, owner, resource); exists {
		h.PreviousDigest = previous.Digest
		if previous.KeyEpoch == sig.epoch {
			h.Sequence = previous.Sequence + 1
		}
	}
	raw, err := canonical(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	// The shared signer intentionally permits signed invalid business payloads
	// so negative tests exercise verification, not only the local constructor.
	record, err := addressbook.Sign(h, raw, sig.signer, f.params.Records)
	if err != nil {
		f.t.Fatal(err)
	}
	return record
}
func (f *fixture) put(payload Payload, sig signingFixture) Change {
	f.t.Helper()
	return f.putRecord(f.record(payload, sig))
}
func (f *fixture) putRecord(record addressbook.SignedRecord) Change {
	f.t.Helper()
	next, change, err := Apply(context.Background(), f.state, record.Bytes(), f.now)
	if err != nil {
		f.t.Fatalf("apply %s: %v", record.Header().Kind, err)
	}
	f.state = next
	return change
}
func (f *fixture) memberGrant(root *identity.Identity, id string, issuer signingFixture, parent GrantRef) MembershipGrant {
	policy, _ := f.state.policy()
	return MembershipGrant{Version: Version, BookID: f.anchor.BookID, ResourceID: id, ID: id, Issuer: issuer.node, Parent: parent, Subject: root.Public(), Action: Admit, Scope: admissionScope(root.NodeID()), NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(time.Hour).Unix()), PolicyEpoch: policy.Epoch}
}
func (f *fixture) addMember(root *identity.Identity, id string) {
	f.put(f.memberGrant(root, id, f.adminSigner, GrantRef{}), f.adminSigner)
	f.installKeys(root, 1, "")
}
func (f *fixture) installKeys(root *identity.Identity, epoch uint64, previous string) {
	f.t.Helper()
	material, signed, err := nodekeys.Generate(root, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: epoch, PreviousDigest: previous, NotBefore: f.now.Add(-10 * time.Minute), NotAfter: f.now.Add(2 * time.Hour)})
	if err != nil {
		f.t.Fatal(err)
	}
	f.put(keyPayload(f.t, signed.Bytes()), rootSigner(f.t, root, "identity-root", epoch))
	verified, _ := f.state.KeySet(root.NodeID())
	f.historical = append(f.historical, verified)
	key, _ := verified.Key(nodekeys.PurposeRecordSigning)
	signer, err := material.Signer(nodekeys.PurposeRecordSigning, verified, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	recordSigner, err := addressbook.NewOperationalSigner(signer)
	if err != nil {
		f.t.Fatal(err)
	}
	f.operational[root.NodeID()] = signingFixture{root.NodeID(), key.KeyID, epoch, recordSigner}
}
func (f *fixture) capability(subject identity.NodeID, id string, action Action, scope Scope) CapabilityGrant {
	policy, _ := f.state.policy()
	return CapabilityGrant{Version: Version, BookID: f.anchor.BookID, ResourceID: id, ID: id, Issuer: f.adminSigner.node, Subject: subject, Action: action, Scope: scope, NotBefore: uint64(f.now.Unix()), ExpiresAt: uint64(f.now.Add(50 * time.Minute).Unix()), PolicyEpoch: policy.Epoch}
}
func (f *fixture) checkpoint() addressbook.SignedRecord {
	f.t.Helper()
	candidate, err := CheckpointCandidate(f.state)
	if err != nil {
		f.t.Fatal(err)
	}
	record := f.record(candidate, f.adminSigner)
	f.putRecord(record)
	return record
}
func (f *fixture) hierarchy() GrantRef {
	f.addMember(f.sponsor, "sponsor-member")
	scope := emptyScope()
	scope.AnyAdmitSubject = true
	scope.Groups = []string{"group-a"}
	cap := f.capability(f.sponsor.NodeID(), "sponsor-admit", Admit, scope)
	f.put(cap, f.adminSigner)
	parent := GrantRef{cap.Issuer, cap.ID}
	grant := f.memberGrant(f.member, "child", f.operational[f.sponsor.NodeID()], parent)
	grant.ExpiresAt = cap.ExpiresAt
	f.put(grant, f.operational[f.sponsor.NodeID()])
	f.installKeys(f.member, 1, "")
	f.addMember(f.target, "target-member")
	return parent
}
func (f *fixture) revocation(issuer signingFixture, targets ...RevocationTarget) Revocation {
	policy, _ := f.state.policy()
	slices.SortFunc(targets, func(a, b RevocationTarget) int { return stringsCompare(revocationID(a), revocationID(b)) })
	role := SponsorRevocations
	if issuer.key == f.adminSigner.key && issuer.node == f.adminSigner.node && issuer.epoch == f.adminSigner.epoch {
		role = GovernanceRevocations
	}
	return Revocation{ResourceID: role, Version: Version, BookID: f.anchor.BookID, Issuer: issuer.node, PolicyEpoch: policy.Epoch, Targets: targets}
}
func stringsCompare(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
func (f *fixture) assertDenied(record addressbook.SignedRecord, reason Reason) {
	f.t.Helper()
	next, _, err := Apply(context.Background(), f.state, record.Bytes(), f.now)
	if !errors.Is(err, &Error{Reason: reason}) {
		f.t.Fatalf("got %v, want %s", err, reason)
	}
	if next.Revision() != f.state.Revision() {
		f.t.Fatal("denied record mutated state/watermark")
	}
}
func (f *fixture) bundle() (BootstrapAnchor, [][]byte) {
	f.t.Helper()
	policy := f.state.facts[f.state.policyDigest]
	checkpoint := f.state.facts[f.state.checkpointDigest]
	cp := checkpoint.payload.(*Checkpoint)
	anchor := BootstrapAnchor{Genesis: f.anchor, PolicyHead: policy.head, PolicySigner: f.state.policySigner, CurrentAdmin: f.state.admin(), CheckpointHead: checkpoint.head, ControlRoot: cp.ControlRoot, OperationalKeys: append([]nodekeys.VerifiedKeySet(nil), f.historical...)}
	for epoch, authority := range f.state.authorities {
		anchor.PolicyAuthorities = append(anchor.PolicyAuthorities, PolicyAuthority{Epoch: epoch, Authority: authority})
	}
	slices.SortFunc(anchor.PolicyAuthorities, func(a, b PolicyAuthority) int {
		if a.Epoch < b.Epoch {
			return -1
		}
		return 1
	})
	wires := [][]byte{append([]byte(nil), policy.wire...), append([]byte(nil), checkpoint.wire...)}
	for _, head := range cp.Heads {
		if head.Kind == addressbook.BookPolicy {
			continue
		}
		wire, ok := f.state.Record(head)
		if !ok {
			f.t.Fatal("missing fixture leaf")
		}
		wires = append(wires, wire)
	}
	return anchor, wires
}

func TestActionAxesAndExactTargetsRemainIndependent(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	if d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State != Ready {
		t.Fatalf("membership: %+v", d)
	}
	for _, action := range []Action{Sync, Relay, Forward, Admin, UserEgress, CredentialDelivery, BootstrapAction} {
		r := Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: action, Resource: "node/control", Operation: NodeInboundOperation, PrincipalClass: "node", LocalAdminResources: []string{"node/control"}}
		if d := Evaluate(f.state, r, f.now); d.State == Ready {
			t.Fatalf("membership implied %s", action)
		}
	}
	grant := f.capability(f.member.NodeID(), "sync-only", Sync, operationScope(f.target.NodeID(), "control/public"))
	f.put(grant, f.adminSigner)
	r := Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}
	if d := Evaluate(f.state, r, f.now); d.Reason != InsufficientProof {
		t.Fatalf("uncommitted grant: %+v", d)
	}
	f.checkpoint()
	a, d := Authorize(f.state, r, f.now)
	if !a.Valid() || d.State != Ready || d.CapabilityDigest == "" || d.SubjectKeyEpoch != 1 {
		t.Fatalf("sync: %+v", d)
	}
	for _, action := range []Action{Relay, Forward, Admin, UserEgress} {
		changed := r
		changed.Action = action
		if Evaluate(f.state, changed, f.now).State == Ready {
			t.Fatalf("sync implied %s", action)
		}
	}
	changed := r
	changed.Target = f.admin.NodeID()
	if Evaluate(f.state, changed, f.now).State == Ready {
		t.Fatal("target wildcard expansion")
	}
	changed = r
	changed.Resource = "private/envelope"
	if Evaluate(f.state, changed, f.now).State == Ready {
		t.Fatal("resource wildcard expansion")
	}
	if d2 := Evaluate(f.state, r, f.now.Add(time.Second)); d2.CapabilityDigest != d.CapabilityDigest {
		t.Fatal("same authorization scope changed only because wall time advanced")
	}
}

func TestSponsorCannotChangeActionDelegateScopeOrLifetime(t *testing.T) {
	for _, attack := range []string{"delegate", "group", "subject", "lifetime", "policy", "depth"} {
		t.Run(attack, func(t *testing.T) {
			f := newFixture(t)
			parent := f.hierarchy()
			sig := f.operational[f.sponsor.NodeID()]
			switch attack {
			case "delegate":
				p := f.capability(f.target.NodeID(), "bad", Admit, admissionScope(f.target.NodeID()))
				p.Issuer = sig.node
				f.assertDenied(f.record(p, sig), UnknownAuthority)
			case "depth":
				p := f.capability(f.target.NodeID(), "bad", Admit, admissionScope(f.target.NodeID()))
				p.MaxDelegationDepth = 1
				f.assertDenied(f.record(p, f.adminSigner), ScopeDenied)
			case "policy":
				p, _ := f.state.policy()
				next := *p
				next.Epoch++
				next.Previous = f.state.policyDigest
				f.assertDenied(f.record(next, sig), UnknownAuthority)
			default:
				p := f.memberGrant(f.target, "bad-member", sig, parent)
				p.ExpiresAt = uint64(f.now.Add(45 * time.Minute).Unix())
				if attack == "group" {
					p.Scope.Groups = []string{"group-b"}
				}
				if attack == "lifetime" {
					p.ExpiresAt = uint64(f.now.Add(55 * time.Minute).Unix())
				}
				if attack == "subject" {
					cap := f.state.facts[f.state.capabilities[parent]].payload.(*CapabilityGrant)
					limited := *cap
					limited.Scope = admissionScope(f.member.NodeID())
					f.put(limited, f.adminSigner)
				}
				f.assertDenied(f.record(p, sig), ScopeDenied)
			}
		})
	}
}

func TestRevocationAuthorityDominanceAndAffectedClosure(t *testing.T) {
	f := newFixture(t)
	parent := f.hierarchy()
	f.checkpoint()
	child := GrantRef{f.sponsor.NodeID(), "child"}
	wrong := f.operational[f.target.NodeID()]
	f.assertDenied(f.record(f.revocation(wrong, RevocationTarget{Kind: RevokeGrant, Grant: child}), wrong), ScopeDenied)
	change := f.put(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeGrant, Grant: parent, Emergency: true}), f.adminSigner)
	if d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.Reason != Revoked || d.State != Denied {
		t.Fatalf("revocation lost to old checkpoint: %+v", d)
	}
	if !slices.Contains(change.Subjects, f.member.NodeID()) || !slices.Contains(change.Grants, child) {
		t.Fatal("sponsor revocation did not include dependent child")
	}
	for _, effect := range change.Runtime {
		if !effect.Immediate || !effect.Deadline.Equal(f.now) {
			t.Fatal("emergency revocation was given a drain window")
		}
	}
	cap := *f.state.facts[f.state.capabilities[parent]].payload.(*CapabilityGrant)
	f.assertDenied(f.record(cap, f.adminSigner), Revoked)
	rollback := f.revocation(f.adminSigner)
	rollback.Targets = []RevocationTarget{}
	f.assertDenied(f.record(rollback, f.adminSigner), InvalidTransition)
}

func TestSponsorMayRevokeOnlyOwnMembership(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	sig := f.operational[f.sponsor.NodeID()]
	child := GrantRef{sig.node, "child"}
	f.put(f.revocation(sig, RevocationTarget{Kind: RevokeGrant, Grant: child}), sig)
	if Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now).Reason != Revoked {
		t.Fatal("own signed revocation did not dominate")
	}
	bad := f.revocation(sig, RevocationTarget{Kind: RevokeGrant, Grant: child}, RevocationTarget{Kind: RevokeNode, Node: f.admin.NodeID()})
	f.assertDenied(f.record(bad, sig), ScopeDenied)
}

func TestPeerAdminOperationClassesAndLocalConsent(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	scope := operationScope(f.target.NodeID(), "log_level")
	scope.Operations = []Operation{CommonSettingOperation}
	f.put(f.capability(f.member.NodeID(), "admin-setting", Admin, scope), f.adminSigner)
	f.checkpoint()
	r := Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Admin, Resource: "log_level", Operation: CommonSettingOperation, PrincipalClass: "common", LocalAdminResources: []string{"log_level"}}
	if Evaluate(f.state, r, f.now).State != Ready {
		t.Fatal("explicit common setting consent denied")
	}
	for _, operation := range []Operation{UserOperation, UserVPNOperation, LandingOperation, WebOperation, SecretOperation, NodeInboundOperation, NodeOutboundOperation} {
		changed := r
		changed.Operation = operation
		changed.PrincipalClass = "node"
		if Evaluate(f.state, changed, f.now).State == Ready {
			t.Fatalf("common-setting grant authorized %s", operation)
		}
	}
	changed := r
	changed.LocalAdminResources = nil
	if Evaluate(f.state, changed, f.now).State == Ready {
		t.Fatal("book admin bypassed target-local consent")
	}
	changed = r
	changed.Resource = "data_dir"
	changed.LocalAdminResources = []string{"data_dir"}
	if Evaluate(f.state, changed, f.now).State == Ready {
		t.Fatal("remote admin gained filesystem path control")
	}
}

func TestLatestCheckpointWithheldRevocationCannotAuthorize(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	receiver := f.state
	rev := f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
	f.putRecord(rev)
	checkpoint := f.checkpoint()
	partial, _, err := Apply(context.Background(), receiver, checkpoint.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	d := Evaluate(partial, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	if d.State == Ready || d.Reason != InsufficientProof {
		t.Fatalf("withheld revocation interpreted as no revocation: %+v", d)
	}
	complete, _, err := Apply(context.Background(), partial, rev.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	if Evaluate(complete, Request{Subject: f.member.NodeID(), Action: Membership}, f.now).Reason != Revoked {
		t.Fatal("delivered revocation did not dominate")
	}
}

func TestUntrustedHighVersionDoesNotPoisonAcceptedState(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	p, _ := f.state.policy()
	next := *p
	next.Epoch++
	next.Previous = f.state.policyDigest
	record := f.record(next, f.adminSigner)
	h := record.Header()
	h.Sequence = maxInteger
	raw, _ := canonical(next)
	attacker := rootSigner(t, f.target, h.SignerKeyID, h.KeyEpoch)
	forged, err := addressbook.Sign(h, raw, attacker.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	f.assertDenied(forged, InvalidSignature)
	f.putRecord(record)
	if f.state.policyDigest != record.Digest() {
		t.Fatal("forged version blocked legitimate successor")
	}
}

func TestStrictSchemaAndExplicitParameters(t *testing.T) {
	f := newFixture(t)
	for _, mutate := range []func(*Parameters){func(p *Parameters) { p.MaxCheckpointAge = 0 }, func(p *Parameters) { p.RevocationSLA = nil }, func(p *Parameters) { p.ExpirySLA = cloneMap(p.ExpirySLA); p.ExpirySLA[Admin] = SLA{Drain: time.Second} }} {
		p := f.params
		mutate(&p)
		if _, err := New(f.anchor, p); err == nil {
			t.Fatal("missing/unsafe parameter accepted")
		}
	}
	p, _ := f.state.policy()
	unsupported := *p
	unsupported.Epoch++
	unsupported.Previous = f.state.policyDigest
	unsupported.Rules.Governance = "k-of-n"
	f.assertDenied(f.record(unsupported, f.adminSigner), Unsupported)
	record := f.record(*p, f.adminSigner)
	var wire map[string]any
	_ = json.Unmarshal(record.Bytes(), &wire)
	wire["unknown"] = true
	raw, _ := canonical(wire)
	if next, _, err := Apply(context.Background(), f.state, raw, f.now); err == nil || next.Revision() != f.state.Revision() {
		t.Fatal("unknown envelope field accepted")
	}
}
