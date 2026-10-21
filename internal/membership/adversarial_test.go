package membership

import (
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// Regression cases supplied by the independent membership review.
func TestRegressionRootSignedKeySetForkMustTaintAcceptedNode(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.put(f.capability(f.member.NodeID(), "review-sync", Sync, operationScope(f.target.NodeID(), "control/public")), f.adminSigner)
	f.checkpoint()
	request := Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}
	if before := Evaluate(f.state, request, f.now); before.State != Ready {
		t.Fatal("fixture was not ready before equivocation", before.Reason)
	}
	_, fork, err := nodekeys.Generate(f.member, nodekeys.GenerationOptions{
		BookID: string(f.anchor.BookID), Epoch: 1,
		NotBefore: f.now.Add(-10 * time.Minute), NotAfter: f.now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodekeys.Verify(fork.Bytes(), nodekeys.VerificationContext{
		TrustedRoot: f.member.Public(), ExpectedBookID: string(f.anchor.BookID), ExpectedNodeID: f.member.NodeID(), Now: f.now,
	}); err != nil {
		t.Fatal("contradictory keyset did not carry a valid root signature", err)
	}
	head, _ := f.state.Head(addressbook.NodeKeySet, string(f.member.NodeID()), "")
	original := f.state.facts[head.Digest]
	raw, err := canonical(keyPayload(t, fork.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	signer := rootSigner(t, f.member, "identity-root", 1)
	conflict, err := addressbook.Sign(original.header, raw, signer.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	next, change, applyErr := Apply(context.Background(), f.state, conflict.Bytes(), f.now)
	after := Evaluate(next, request, f.now)
	if change.Outcome != addressbook.ForkDetected || after.State == Ready {
		t.Fatalf("root-signed same-stream/epoch/sequence equivocation was discarded without quarantine: Apply=%v outcome=%q beforeRevision=%d afterRevision=%d Evaluate=%s/%s", applyErr, change.Outcome, f.state.Revision(), next.Revision(), after.State, after.Reason)
	}
}

func TestRegressionSponsorSigningKeyMustBelongToAuthorizationCheckpoint(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.put(f.capability(f.member.NodeID(), "review-sync", Sync, operationScope(f.target.NodeID(), "control/public")), f.adminSigner)
	checkpoint, err := CheckpointCandidate(f.state)
	if err != nil {
		t.Fatal(err)
	}
	for index, head := range checkpoint.Heads {
		if head.Kind == addressbook.NodeKeySet && head.Owner == string(f.sponsor.NodeID()) {
			checkpoint.Heads = append(checkpoint.Heads[:index:index], checkpoint.Heads[index+1:]...)
			break
		}
	}
	checkpoint.ControlRoot, err = ControlRoot(checkpoint.Heads)
	if err != nil {
		t.Fatal(err)
	}
	f.put(checkpoint, f.adminSigner)
	decision := Evaluate(f.state, Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}, f.now)
	if decision.State == Ready {
		t.Fatalf("membership relied on sponsor operational signing key omitted from the checkpoint: state=%s reason=%s grants=%v", decision.State, decision.Reason, decision.Grants)
	}
}

func TestRegressionConflictingRevocationMustQuarantineBook(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	left := f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
	right := f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.target.NodeID()}), f.adminSigner)
	f.putRecord(left)
	request := Request{Subject: f.target.NodeID(), Action: Membership}
	if before := Evaluate(f.state, request, f.now); before.State != Ready {
		t.Fatal("unrelated target was not ready before seeing the second branch", before.Reason)
	}
	next, change, err := Apply(context.Background(), f.state, right.Bytes(), f.now)
	decision := Evaluate(next, request, f.now)
	if change.Outcome != addressbook.ForkDetected || !change.BookWide || decision.State == Ready {
		t.Fatalf("two independently valid admin revocations at the same stream/epoch/sequence did not quarantine: Apply=%v outcome=%q bookWide=%v Evaluate=%s/%s", err, change.Outcome, change.BookWide, decision.State, decision.Reason)
	}
}
