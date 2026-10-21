package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func TestFirstContactAuthorityRequiresExactAdmitAndHelperCapabilities(t *testing.T) {
	m, _ := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	now := bookTestNow
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{93}, 32))
	applicant, _ := identity.FromSeed(seed)
	join, private, err := enrollment.NewJoin(applicant, addressbook.BookID(created.BookID), "members", now, now.Add(5*time.Minute), enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer private.Destroy()
	body := join.Body()
	helper := enrollment.Helper{NodeID: m.root.NodeID(), InboundID: "bootstrap-main"}
	header := enrollment.InviteHeader{Version: enrollment.Version, Suite: body.Suite, BookID: body.BookID, InviteID: strings.Repeat("a", 32), Nonce: strings.Repeat("b", 64), JoinDigest: join.Digest(), RequestID: body.RequestID, IntendedNode: applicant.NodeID(), EnrollmentKey: body.EnrollmentKey, Sponsor: m.root.NodeID(), SignerKeyID: "governance-root", SignerEpoch: 1, Group: "members", Helpers: []enrollment.Helper{helper}, Services: []string{enrollment.BootstrapService}, IssuedAt: uint64(now.Unix()), ExpiresAt: uint64(now.Add(time.Minute).Unix())}
	getAuthority := func() enrollment.Authority {
		t.Helper()
		p, e := m.ExportInitialCheckpointProof(ctx, created.BookID, now)
		if e != nil {
			t.Fatal(e)
		}
		wire, e := p.Bytes()
		if e != nil {
			t.Fatal(e)
		}
		verified, e := VerifyInitialCheckpointProof(ctx, created.BookID, wire, now)
		if e != nil {
			t.Fatal(e)
		}
		a, e := verified.EnrollmentAuthority(helper)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	if _, err = getAuthority().Authorize(ctx, header, enrollment.IssuePhase, now); err == nil {
		t.Fatal("admin/member role implicitly granted admission and bootstrap")
	}
	for _, action := range []membership.Action{membership.Admit, membership.BootstrapAction} {
		scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
		if action == membership.Admit {
			scope.AdmitSubjects = []identity.NodeID{applicant.NodeID()}
			scope.Groups = []string{"members"}
		} else {
			scope.Targets = []identity.NodeID{m.root.NodeID()}
			scope.Resources = []string{helper.InboundID}
		}
		id := "first-contact-" + string(action)
		grant := membership.CapabilityGrant{Version: membership.Version, BookID: body.BookID, ID: id, ResourceID: id, Issuer: m.root.NodeID(), Subject: m.root.NodeID(), Action: action, Scope: scope, PolicyEpoch: 1}
		raw, _ := json.Marshal(grant)
		result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.CapabilityGrant, raw, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
		result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
		if action == membership.Admit {
			if _, err = getAuthority().Authorize(ctx, header, enrollment.IssuePhase, now); err == nil {
				t.Fatal("Admit silently granted helper rights")
			}
		}
	}
	authority := getAuthority()
	approval, err := authority.Authorize(ctx, header, enrollment.IssuePhase, now)
	if err != nil || !approval.Sponsor.Valid() || len(approval.Helpers) != 1 || !approval.Helpers[0].Valid() || approval.MembershipGrantID != "enroll-"+header.InviteID || approval.MembershipNotBefore != header.IssuedAt || approval.MembershipExpiresAt != header.ExpiresAt {
		t.Fatal("exact temporary authority not constructed", approval, err)
	}
	for _, variant := range []string{"group", "target", "inbound", "service", "signer-key", "signer-epoch", "expiry"} {
		t.Run(variant, func(t *testing.T) {
			bad := header
			bad.Helpers = append([]enrollment.Helper(nil), header.Helpers...)
			bad.Services = append([]string(nil), header.Services...)
			switch variant {
			case "group":
				bad.Group = "other"
			case "target":
				bad.IntendedNode = m.root.NodeID()
			case "inbound":
				bad.Helpers[0].InboundID = "other"
			case "service":
				bad.Services[0] = "admin"
			case "signer-key":
				bad.SignerKeyID = "ordinary-record-key"
			case "signer-epoch":
				bad.SignerEpoch++
			case "expiry":
				bad.ExpiresAt += 3600
			}
			if _, err = authority.Authorize(ctx, bad, enrollment.ConsumePhase, now); err == nil {
				t.Fatal("wrong scope authorized", variant)
			}
		})
	}
	if _, err = authority.Authorize(ctx, header, enrollment.ConsumePhase, now.Add(2*time.Hour)); err == nil {
		t.Fatal("cached first-contact authority refreshed expired proof")
	}
}
