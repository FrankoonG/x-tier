package membership

import (
	"testing"
	"time"
)

func TestAdditionalEvidenceLeaseCannotWidenOrRefreshAuthorization(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	request := Request{Subject: f.member.NodeID(), Action: Membership}
	base, decision := Authorize(f.state, request, f.now)
	if !base.Valid() {
		t.Fatal(decision)
	}
	deadline := f.now.Add(2 * time.Second)
	narrow, short := AuthorizeUntil(f.state, request, f.now, deadline)
	if !narrow.Valid() || short.State != Ready || !short.ValidUntil.Equal(deadline) || short.MaxSessionLifetime != 2*time.Second || short.CapabilityDigest == decision.CapabilityDigest {
		t.Fatal("evidence deadline not bound", short)
	}
	if short.SubjectKeySetDigest != decision.SubjectKeySetDigest || short.CheckpointDigest != decision.CheckpointDigest || short.PolicyDigest != decision.PolicyDigest {
		t.Fatal("narrowing changed authority facts")
	}
	short.Grants[0].ID = "caller-mutated"
	if narrow.Decision().Grants[0].ID == "caller-mutated" {
		t.Fatal("decision aliases live permit")
	}
	for _, at := range []time.Time{deadline, deadline.Add(time.Second)} {
		permit, d := AuthorizeUntil(f.state, request, at, deadline)
		if permit.Valid() || d.State != Denied || d.Reason != Expired {
			t.Fatal("expired temporary view authorized", d)
		}
	}
	wider, d := AuthorizeUntil(f.state, request, f.now, decision.ValidUntil.Add(time.Hour))
	if !wider.Valid() || d.ValidUntil != decision.ValidUntil || d.CapabilityDigest != decision.CapabilityDigest {
		t.Fatal("external evidence widened grant", d)
	}
	if permit, _ := AuthorizeUntil(f.state, request, f.now, time.Time{}); permit.Valid() {
		t.Fatal("zero evidence deadline authorized")
	}
	f.put(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
	permit, d := AuthorizeUntil(f.state, request, f.now, deadline)
	if permit.Valid() || d.Reason != Revoked {
		t.Fatal("additional evidence overrode revocation", d)
	}
}
