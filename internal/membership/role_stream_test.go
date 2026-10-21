package membership

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

func TestRegressionScopedRevokerCannotQuarantineWholeBookWithUnauthorizedBranch(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	signer := f.operational[f.sponsor.NodeID()]
	child := RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: signer.node, ID: "child"}}
	valid := f.record(f.revocation(signer, child), signer)
	unauthorized := f.record(f.revocation(signer, RevocationTarget{Kind: RevokeNode, Node: f.admin.NodeID()}), signer)
	if _, _, err := Apply(context.Background(), f.state, unauthorized.Bytes(), f.now); err == nil {
		t.Fatal("fixture's global revocation was not independently unauthorized")
	}
	f.putRecord(valid)
	next, change, err := Apply(context.Background(), f.state, unauthorized.Bytes(), f.now)
	decision := Evaluate(next, Request{Subject: f.target.NodeID(), Action: Membership}, f.now)
	if change.BookWide || next.quarantined || decision.Reason == Quarantined {
		t.Fatalf("sponsor-only signing key quarantined unrelated members using a globally unauthorized fork branch: err=%v outcome=%s bookWide=%v target=%s/%s", err, change.Outcome, change.BookWide, decision.State, decision.Reason)
	}
}

func TestRegressionLocalSnapshotRejectsLegacyOperationalRevocationOfRootGrant(t *testing.T) {
	f := newFixture(t)
	f.addMember(f.member, "member")
	f.addMember(f.target, "target")
	cap := f.capability(f.member.NodeID(), "root-sync", Sync, operationScope(f.target.NodeID(), "control/public"))
	f.put(cap, f.adminSigner)
	f.checkpoint()
	operational := f.operational[f.admin.NodeID()]
	payload := f.revocation(operational, RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: f.admin.NodeID(), ID: cap.ID}})
	record := f.record(payload, operational)
	if _, _, err := Apply(context.Background(), f.state, record.Bytes(), f.now); err == nil {
		t.Fatal("current Apply did not reject the fixture's legacy role-confused revocation")
	}
	// Construct precisely the legacy accepted state using the real outer
	// signature verifier and its operational-key witness. Only the business
	// role check is omitted, matching the old admin-NodeID-only verifier.
	var witness addressbook.AuthorizedKey
	records, result, err := addressbook.Apply(context.Background(), f.state.records, record.Bytes(), addressbook.AuthorizerFunc(func(ctx context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		key, err := f.state.recordAuthority(request, &payload, f.now, nil)
		witness = key
		return key, err
	}), addressbook.PayloadValidatorFunc(func(context.Context, addressbook.SigningScope, json.RawMessage, bool) error {
		return validateStatic(record.Header(), &payload, f.params)
	}), f.now, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.state.clone()
	legacy.records = records
	legacy.revision++
	h := record.Header()
	head := Head{StreamID: h.StreamID, Kind: h.Kind, Owner: h.LogicalOwner, ResourceID: payload.ResourceID, KeyEpoch: h.KeyEpoch, Sequence: h.Sequence, Digest: result.Digest}
	legacy.facts[result.Digest] = fact{head: head, header: h, payload: &payload, wire: record.Bytes(), witness: witness, verifiedAt: uint64(f.now.Unix())}
	legacy.heads[h.StreamID] = result.Digest
	legacy.frontiers[h.StreamID] = &payload
	for _, target := range payload.Targets {
		legacy.revocations[revocationID(target)] = target
	}
	raw, fence, err := EncodeLocalSnapshot(legacy)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreLocalSnapshot(raw, fence, f.anchor, f.params)
	if err == nil {
		decision := Evaluate(restored, Request{Subject: f.member.NodeID(), Target: f.target.NodeID(), Action: Sync, Resource: "control/public"}, f.now)
		t.Fatalf("legacy admin-operational revocation of a root-issued capability survived restore: decision=%s/%s", decision.State, decision.Reason)
	}
}

func TestRegressionOperationalSponsorEpochCannotBlockAdminRevocation(t *testing.T) {
	f := newFixture(t)
	old, _ := f.state.KeySet(f.admin.NodeID())
	f.installKeys(f.admin, 2, old.Digest())
	operational := f.operational[f.admin.NodeID()]
	grant := f.capability(f.admin.NodeID(), "scoped-admit", Admit, admissionScope(f.member.NodeID()))
	f.put(grant, f.adminSigner)
	child := f.memberGrant(f.member, "scoped-child", operational, GrantRef{Issuer: f.admin.NodeID(), ID: grant.ID})
	child.ExpiresAt = grant.ExpiresAt
	f.put(child, operational)
	f.installKeys(f.member, 1, "")
	f.addMember(f.target, "target")
	f.checkpoint()
	childTarget := RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: f.admin.NodeID(), ID: child.ID}}
	f.put(f.revocation(operational, childTarget), operational)
	// Global governance preserves the prior sponsor revocation and adds a node
	// revocation. Its root authority generation is 1; the unrelated operational
	// keyset epoch is 2. Those counters must not share a singleton watermark.
	rootRecord := f.record(f.revocation(f.adminSigner, childTarget, RevocationTarget{Kind: RevokeNode, Node: f.target.NodeID()}), f.adminSigner)
	next, change, err := Apply(context.Background(), f.state, rootRecord.Bytes(), f.now)
	decision := Evaluate(next, Request{Subject: f.target.NodeID(), Action: Membership}, f.now)
	if err != nil || change.Outcome != addressbook.Applied || decision.Reason != Revoked {
		t.Fatalf("operational sponsor generation poisoned governance revocation stream: err=%v outcome=%s admin-generation=%d operational-epoch=%d target=%s/%s", err, change.Outcome, f.adminSigner.epoch, operational.epoch, decision.State, decision.Reason)
	}
}

func TestSponsorRevocationForkQuarantinesOnlyIssuerClosureAtCurrentCheckpoint(t *testing.T) {
	f := newFixture(t)
	parent := f.hierarchy()
	signer := f.operational[f.sponsor.NodeID()]
	other := rootFixture(t, 7)
	child := f.memberGrant(other, "second-child", signer, parent)
	child.ExpiresAt = f.state.facts[f.state.capabilities[parent]].payload.(*CapabilityGrant).ExpiresAt
	f.put(child, signer)
	f.installKeys(other, 1, "")
	f.checkpoint()
	left := f.record(f.revocation(signer, RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: signer.node, ID: "child"}}), signer)
	right := f.record(f.revocation(signer, RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: signer.node, ID: "second-child"}}), signer)
	f.putRecord(left)
	next, change, err := Apply(context.Background(), f.state, right.Bytes(), f.now)
	if err != nil || change.Outcome != addressbook.ForkDetected || change.BookWide || next.quarantined || !next.taintedNodes[signer.node] {
		t.Fatal("scoped equivocation broadened quarantine", change, err)
	}
	for _, state := range []State{next, roundTripLocal(t, f, next)} {
		if d := Evaluate(state, Request{Subject: f.target.NodeID(), Action: Membership}, f.now); d.State != Ready {
			t.Fatal("unrelated root-admitted node denied", d)
		}
		if d := Evaluate(state, Request{Subject: other.NodeID(), Action: Membership}, f.now); d.State == Ready {
			t.Fatal("tainted sponsor child authorized", d)
		}
	}
}
