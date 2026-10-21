package membership

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func TestTrustedBootstrapAcceptsExactHighHeadsWithoutWholeHistory(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	old, _ := f.state.KeySet(f.member.NodeID())
	f.installKeys(f.member, 2, old.Digest())
	policy, _ := f.state.policy()
	updated := *policy
	updated.Epoch++
	updated.Previous = f.state.policyDigest
	updated.Admin = Authority{Identity: f.target.Public(), KeyID: "successor-governance", Generation: 2, NotBefore: f.anchor.Admin.NotBefore, ExpiresAt: f.anchor.Admin.ExpiresAt}
	f.put(updated, f.adminSigner)
	f.adminSigner = rootSigner(t, f.target, updated.Admin.KeyID, 2)
	f.put(f.memberGrant(f.member, "renewed-current-member", f.adminSigner, GrantRef{}), f.adminSigner)
	for range 6 {
		f.checkpoint()
	}
	anchor, wires := f.bundle()
	if anchor.CheckpointHead.Sequence < 5 || anchor.CheckpointHead.KeyEpoch != 2 {
		t.Fatal("fixture did not require current epoch/high sequence bootstrap")
	}
	joined, err := Bootstrap(context.Background(), anchor, f.params, wires, f.now)
	if err != nil {
		t.Fatal(err)
	}
	d := Evaluate(joined, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	if d.State != Ready || d.PolicyEpoch != 2 || d.SubjectKeyEpoch != 2 || d.CheckpointDigest != anchor.CheckpointHead.Digest {
		t.Fatalf("late join: %+v", d)
	}
	plain, err := New(f.anchor, f.params)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), plain, wires[0], f.now); err == nil {
		t.Fatal("ordinary Apply silently bootstrapped high policy")
	}
	for _, variant := range []string{"wrong-policy-root", "wrong-checkpoint-root", "old-checkpoint", "missing-leaf", "unknown-leaf"} {
		t.Run(variant, func(t *testing.T) {
			bad := anchor
			input := append([][]byte(nil), wires...)
			switch variant {
			case "wrong-policy-root":
				bad.PolicySigner.Identity = f.sponsor.Public()
			case "wrong-checkpoint-root":
				bad.ControlRoot = addressbook.Digest(string(f.anchor.BookID))
			case "old-checkpoint":
				bad.CheckpointHead.Sequence++
			case "missing-leaf":
				input = input[:len(input)-1]
			case "unknown-leaf":
				input = append(input, wires[len(wires)-1])
			}
			if _, err := Bootstrap(context.Background(), bad, f.params, input, f.now); err == nil {
				t.Fatal("untrusted/incomplete bootstrap accepted")
			}
		})
	}
}

func TestBootstrapExpiredKeyLeafCannotAuthorizeItsSubject(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	old, _ := f.state.KeySet(f.target.NodeID())
	_, signed, err := nodekeys.Generate(f.target, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: 2, PreviousDigest: old.Digest(), NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(15 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	f.put(keyPayload(t, signed.Bytes()), rootSigner(t, f.target, "identity-root", 2))
	verified, _ := f.state.KeySet(f.target.NodeID())
	f.historical = append(f.historical, verified)
	f.now = f.now.Add(2 * time.Minute)
	f.checkpoint()
	anchor, wires := f.bundle()
	joined, err := Bootstrap(context.Background(), anchor, f.params, wires, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(joined, Request{Subject: f.target.NodeID(), Action: Membership}, f.now); d.State == Ready || d.Reason != Expired {
		t.Fatalf("historical key validation became present authorization: %+v", d)
	}
	if d := Evaluate(joined, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State != Ready {
		t.Fatalf("unrelated complete authorization lost: %+v", d)
	}
}

func TestBootstrapExpiredCommittedRevocationRemainsEffective(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	p := f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()})
	r := f.record(p, f.adminSigner)
	h := r.Header()
	h.ValidUntil = uint64(f.now.Add(time.Minute).Unix())
	raw, _ := canonical(p)
	expired, err := addressbook.Sign(h, raw, f.adminSigner.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	f.putRecord(expired)
	f.now = f.now.Add(2 * time.Minute)
	f.checkpoint()
	anchor, wires := f.bundle()
	joined, err := Bootstrap(context.Background(), anchor, f.params, wires, f.now)
	if err != nil {
		t.Fatal("historical committed revocation could not be verified", err)
	}
	if d := Evaluate(joined, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State != Denied || d.Reason != Revoked {
		t.Fatalf("expired revocation was forgotten: %+v", d)
	}
	if d := Evaluate(joined, Request{Subject: f.target.NodeID(), Action: Membership}, f.now); d.State != Ready {
		t.Fatalf("historical revocation spoiled unrelated closure: %+v", d)
	}
	missing := make([][]byte, 0, len(wires))
	for _, wire := range wires {
		var h previewEnvelope
		_ = json.Unmarshal(wire, &h)
		if h.Kind != addressbook.Revocation {
			missing = append(missing, wire)
		}
	}
	if _, err := Bootstrap(context.Background(), anchor, f.params, missing, f.now); !errors.Is(err, &Error{Reason: InsufficientProof}) {
		t.Fatalf("withheld historical revocation: %v", err)
	}
	// Historical validation is a narrow trusted-head path, not a clock bypass
	// available to ordinary untrusted incremental ingestion.
	plain := newFixture(t)
	plain.hierarchy()
	plain.now = f.now
	plain.assertDenied(expired, Expired)
}

func TestCheckpointRollbackOmissionAndForkAreFailClosed(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	first := f.checkpoint()
	f.checkpoint()
	f.assertDenied(first, InvalidTransition)
	p, err := CheckpointCandidate(f.state)
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range p.Heads {
		if h.Kind == addressbook.MembershipGrant {
			p.Heads = append(p.Heads[:i:i], p.Heads[i+1:]...)
			break
		}
	}
	p.ControlRoot, _ = ControlRoot(p.Heads)
	f.assertDenied(f.record(p, f.adminSigner), InsufficientProof)
	current := f.state.facts[f.state.checkpointDigest]
	fork := *current.payload.(*Checkpoint)
	fork.Heads = append([]Head(nil), fork.Heads...)
	for i, h := range fork.Heads {
		if h.Kind == addressbook.MembershipGrant {
			fork.Heads[i].Digest = addressbook.Digest(string(f.anchor.BookID))
			break
		}
	}
	fork.ControlRoot, _ = ControlRoot(fork.Heads)
	raw, _ := canonical(fork)
	record, err := addressbook.Sign(current.header, raw, f.adminSigner.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	change := f.putRecord(record)
	if change.Outcome != addressbook.ForkDetected || !change.BookWide {
		t.Fatal("valid checkpoint equivocation was not isolated")
	}
	if d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State == Ready || d.Reason != Quarantined {
		t.Fatalf("fork authorized: %+v", d)
	}
	if _, _, err := Apply(context.Background(), f.state, first.Bytes(), f.now); !errors.Is(err, &Error{Reason: Quarantined}) {
		t.Fatal("ordinary record cleared book quarantine")
	}
}

func TestCheckpointFreshnessAndFutureRecordsCannotExtendOfflineBudget(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	request := Request{Subject: f.member.NodeID(), Action: Membership}
	if d := Evaluate(f.state, request, f.now.Add(f.params.MaxCheckpointAge+time.Second)); d.State == Ready || d.Reason != CheckpointStale {
		t.Fatalf("stale checkpoint authorized: %+v", d)
	}
	cp, _ := CheckpointCandidate(f.state)
	future := f.record(cp, f.adminSigner)
	h := future.Header()
	h.IssuedAt += 30
	h.ValidUntil += 30
	raw, _ := canonical(cp)
	future, err := addressbook.Sign(h, raw, f.adminSigner.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	f.putRecord(future)
	if d := Evaluate(f.state, request, f.now); d.State == Ready || d.Reason != CheckpointStale {
		t.Fatal("future checkpoint extended present authorization")
	}
}

func TestPolicySwitchInvalidatesOldGrantsWithoutRemovingRevocation(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.put(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
	f.checkpoint()
	p, _ := f.state.policy()
	next := *p
	next.Epoch++
	next.Previous = f.state.policyDigest
	change := f.put(next, f.adminSigner)
	if !change.BookWide || !slices.Contains(change.Subjects, f.target.NodeID()) {
		t.Fatal("policy switch did not announce affected authorization")
	}
	f.checkpoint()
	if d := Evaluate(f.state, Request{Subject: f.target.NodeID(), Action: Membership}, f.now); d.State == Ready {
		t.Fatal("old-policy membership survived explicit invalidation policy")
	}
	if d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.Reason != Revoked {
		t.Fatal("policy replacement forgot known revocation")
	}
}

func TestReturnedViewsAndParametersCannotMutateState(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	request := Request{Subject: f.member.NodeID(), Action: Membership}
	before := Evaluate(f.state, request, f.now)
	head, _ := f.state.Head(addressbook.BookPolicy, string(f.anchor.BookID), "")
	wire, _ := f.state.Record(head)
	clear(wire)
	heads := f.state.ControlHeads()
	heads[0].Digest = "bad"
	f.params.RevocationSLA[Admin] = SLA{Drain: time.Hour}
	a, d := Authorize(f.state, request, f.now)
	d.Grants[0] = GrantRef{}
	copy := a.Decision()
	copy.Grants[0] = GrantRef{}
	after := Evaluate(f.state, request, f.now)
	if after.State != Ready || after.CapabilityDigest != before.CapabilityDigest || a.Decision().Grants[0] == (GrantRef{}) || !f.state.parameters.RevocationSLA[Admin].Immediate {
		t.Fatal("caller mutated an immutable state/decision")
	}
}

func TestBootstrapRetainsInertOldGrantsAfterPrerequisiteRenewal(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	p, _ := f.state.policy()
	next := *p
	next.Epoch++
	next.Previous = f.state.policyDigest
	f.put(next, f.adminSigner)
	// Renewal replaces the same membership stream; its old envelope is not
	// part of the current complete map and must not force an infinite log.
	f.put(f.memberGrant(f.sponsor, "sponsor-member", f.adminSigner, GrantRef{}), f.adminSigner)
	f.checkpoint()
	anchor, wires := f.bundle()
	joined, err := Bootstrap(context.Background(), anchor, f.params, wires, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(joined, Request{Subject: f.sponsor.NodeID(), Action: Membership}, f.now); d.State != Ready {
		t.Fatalf("renewed current membership unavailable: %+v", d)
	}
	if d := Evaluate(joined, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State == Ready {
		t.Fatal("historical sponsor grant became current authority")
	}
	if d := Evaluate(joined, Request{Subject: f.sponsor.NodeID(), Action: Admit, Target: f.member.NodeID(), Group: "group-a"}, f.now); d.State == Ready {
		t.Fatal("inert prior-policy admission grant was revived")
	}
}
