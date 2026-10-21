package membership

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

func TestOperationalKeyOfAdminCannotIssueGovernanceMembership(t *testing.T) {
	f := newFixture(t)
	operational := f.operational[f.admin.NodeID()]
	record := f.record(f.memberGrant(f.member, "root-only-admission", operational, GrantRef{}), operational)
	next, _, err := Apply(context.Background(), f.state, record.Bytes(), f.now)
	if err == nil || next.Revision() != f.state.Revision() {
		t.Fatal("admin's operational key acquired governance admission authority")
	}
}

func TestOperationalKeyOfAdminCannotIssueGlobalRevocation(t *testing.T) {
	f := newFixture(t)
	f.addMember(f.member, "member")
	operational := f.operational[f.admin.NodeID()]
	record := f.record(f.revocation(operational, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), operational)
	next, _, err := Apply(context.Background(), f.state, record.Bytes(), f.now)
	if err == nil || next.Revision() != f.state.Revision() {
		t.Fatal("admin's operational key acquired global revocation authority")
	}
}

func TestAdminOperationalKeyNeedsAndUsesSeparateSponsorGrant(t *testing.T) {
	f := newFixture(t)
	operational := f.operational[f.admin.NodeID()]
	grant := f.capability(f.admin.NodeID(), "scoped-admit", Admit, admissionScope(f.member.NodeID()))
	f.put(grant, f.adminSigner)
	child := f.memberGrant(f.member, "scoped-child", operational, GrantRef{Issuer: f.admin.NodeID(), ID: grant.ID})
	child.ExpiresAt = grant.ExpiresAt
	record := f.record(child, operational)
	next, _, err := Apply(context.Background(), f.state, record.Bytes(), f.now)
	if err != nil {
		t.Fatal("separately delegated sponsor capability refused", err)
	}
	f.state = next
	f.installKeys(f.member, 1, "")
	f.checkpoint()
	if d := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now); d.State != Ready {
		t.Fatal("scoped member denied", d)
	}
	revoke := f.revocation(operational, RevocationTarget{Kind: RevokeGrant, Grant: GrantRef{Issuer: f.admin.NodeID(), ID: child.ID}})
	if next, change, err := Apply(context.Background(), f.state, f.record(revoke, operational).Bytes(), f.now); err != nil || change.Outcome != addressbook.Applied || Evaluate(next, Request{Subject: f.member.NodeID(), Action: Membership}, f.now).State == Ready {
		t.Fatal("sponsor could not revoke its own delegated child", err)
	}
}
