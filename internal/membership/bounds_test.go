package membership

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func TestGrantReferencesCannotCollideAcrossKinds(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	// Without a common per-issuer grant namespace, this uncommitted capability
	// could borrow a same-name membership's already committed checkpoint leaf.
	cap := f.capability(f.sponsor.NodeID(), "sponsor-member", Sync, operationScope(f.target.NodeID(), "control/public"))
	f.assertDenied(f.record(cap, f.adminSigner), ScopeDenied)
	if d := Evaluate(f.state, Request{Subject: f.sponsor.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}, f.now); d.State == Ready {
		t.Fatal("membership leaf stood in for a capability proof")
	}
	cap.ID = "unique-cap"
	cap.ResourceID = cap.ID
	f.put(cap, f.adminSigner)
	member := f.memberGrant(f.target, cap.ID, f.adminSigner, GrantRef{})
	f.assertDenied(f.record(member, f.adminSigner), ScopeDenied)
}

func TestKeyAndParentLeaseIntersectionsAndExpiryClosure(t *testing.T) {
	f := newFixture(t)
	parent := f.hierarchy()
	old, _ := f.state.KeySet(f.target.NodeID())
	_, signed, err := nodekeys.Generate(f.target, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: 2, PreviousDigest: old.Digest(), NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(15 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	f.put(keyPayload(f.t, signed.Bytes()), rootSigner(t, f.target, "identity-root", 2))
	f.put(f.capability(f.member.NodeID(), "sync-key-window", Sync, operationScope(f.target.NodeID(), "control/public")), f.adminSigner)
	cap := *f.state.facts[f.state.capabilities[parent]].payload.(*CapabilityGrant)
	cap.ExpiresAt = uint64(f.now.Add(5 * time.Minute).Unix())
	f.put(cap, f.adminSigner)
	f.checkpoint()
	d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}, f.now)
	if d.State != Ready || !d.ValidUntil.Equal(f.now.Add(15*time.Second)) || d.TargetKeyEpoch != 2 {
		t.Fatalf("target key lifetime was not intersected: %+v", d)
	}
	m := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	if m.State != Ready || !m.ValidUntil.Equal(f.now.Add(5*time.Minute)) {
		t.Fatalf("sponsor lease was not intersected: %+v", m)
	}
	keyChange := ExpiryEffects(f.state, f.now.Add(14*time.Second), f.now.Add(16*time.Second))
	if !slices.Contains(keyChange.Subjects, f.target.NodeID()) || !slices.Contains(keyChange.Subjects, f.member.NodeID()) || len(keyChange.Keys) == 0 {
		t.Fatal("key expiry missed dependent target/source permissions")
	}
	expires := f.now.Add(5*time.Minute + time.Second)
	change := ExpiryEffects(f.state, f.now.Add(4*time.Minute), expires)
	if change.BookWide || !slices.Contains(change.Subjects, f.member.NodeID()) || !slices.Contains(change.Grants, GrantRef{f.sponsor.NodeID(), "child"}) {
		t.Fatal("parent lease expiry did not include child whose declared expiry is later")
	}
	for _, effect := range change.Runtime {
		if effect.Action == Admin && !effect.Immediate {
			t.Fatal("admin expiry was permitted to drain")
		}
		if effect.Action == Relay && (effect.Immediate || !effect.Deadline.Equal(expires.Add(5*time.Second))) {
			t.Fatal("explicit relay expiry SLA was lost")
		}
	}
	if Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, expires).State == Ready {
		t.Fatal("expired parent still admitted child")
	}
}

func TestKeyAuthorityIsVerifiedBeforeEpochAndSequence(t *testing.T) {
	f := newFixture(t)
	parent := f.hierarchy()
	oldSigner := f.operational[f.sponsor.NodeID()]
	old, _ := f.state.KeySet(f.sponsor.NodeID())
	f.installKeys(f.sponsor, 2, old.Digest())
	child := f.memberGrant(f.member, "stale-key-child", oldSigner, parent)
	child.ExpiresAt = uint64(f.now.Add(40 * time.Minute).Unix())
	f.assertDenied(f.record(child, oldSigner), UnknownAuthority)
	current, _ := f.state.KeySet(f.sponsor.NodeID())
	_, signed, err := nodekeys.Generate(f.sponsor, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: 3, PreviousDigest: current.Digest(), NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	value := keyPayload(f.t, signed.Bytes())
	f.assertDenied(f.record(value, rootSigner(t, f.sponsor, "identity-root", maxInteger)), InvalidTransition)
	f.put(value, rootSigner(t, f.sponsor, "identity-root", 3))
	latest, _ := f.state.KeySet(f.sponsor.NodeID())
	if latest.Public().Epoch != 3 {
		t.Fatal("invalid huge epoch poisoned legitimate transition")
	}
}

func TestBootstrapRejectsContradictoryTrustedDependencies(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	anchor, wires := f.bundle()
	wrong := anchor
	wrong.PolicyAuthorities = append([]PolicyAuthority(nil), anchor.PolicyAuthorities...)
	wrong.PolicyAuthorities[0].Authority.Identity = f.target.Public()
	if _, err := Bootstrap(context.Background(), wrong, f.params, wires, f.now); !errors.Is(err, &Error{Reason: UntrustedGenesis}) {
		t.Fatalf("contradictory genesis/authority anchor: %v", err)
	}
	_, fork, err := nodekeys.Generate(f.sponsor, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: 1, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := nodekeys.Verify(fork.Bytes(), nodekeys.VerificationContext{TrustedRoot: f.sponsor.Public(), ExpectedBookID: string(f.anchor.BookID), ExpectedNodeID: f.sponsor.NodeID(), Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	wrong = anchor
	wrong.OperationalKeys = append(append([]nodekeys.VerifiedKeySet(nil), anchor.OperationalKeys...), verified)
	if _, err := Bootstrap(context.Background(), wrong, f.params, wires, f.now); !errors.Is(err, &Error{Reason: UntrustedGenesis}) {
		t.Fatalf("contradictory same-epoch dependency accepted: %v", err)
	}
}

func TestControlLimitsRejectWithoutChangingAcceptedFacts(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	base := f.state
	p := f.revocation(f.adminSigner)
	p.Targets = make([]RevocationTarget, f.params.MaxRevocations+1)
	for i := range p.Targets {
		p.Targets[i] = RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}
	}
	f.assertDenied(f.record(p, f.adminSigner), Invalid)
	if f.state.Revision() != base.Revision() {
		t.Fatal("invalid frontier changed revision")
	}
	var nilPolicy *Policy
	if _, err := Sign(addressbook.Header{Kind: addressbook.BookPolicy}, nilPolicy, f.adminSigner.signer, f.params); err == nil {
		t.Fatal("typed nil payload accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cp, _ := CheckpointCandidate(f.state)
	record := f.record(cp, f.adminSigner)
	if next, _, err := Apply(ctx, f.state, record.Bytes(), f.now); !errors.Is(err, context.Canceled) || next.Revision() != f.state.Revision() {
		t.Fatal("canceled transition changed accepted facts")
	}
}

func TestDelegationTraversalHasGlobalWorkBudget(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	budget := 1
	_, reason := f.state.memberWindowBound(f.member.NodeID(), 1, uint64(f.now.Unix()), map[GrantRef]bool{}, false, &budget)
	if reason != LimitExceeded {
		t.Fatal("dependency traversal did not enforce global work budget")
	}
	if _, reason := f.state.memberWindow(f.member.NodeID(), 1, uint64(f.now.Unix()), map[GrantRef]bool{}, false); reason != Allowed {
		t.Fatal("bounded normal dependency chain failed")
	}
}
