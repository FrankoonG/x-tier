package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func newOperationalBootstrapFixture(t *testing.T) *durableBootstrapFixture {
	t.Helper()
	f := newDurableBootstrapFixture(t)
	ctx, now := context.Background(), time.Now().UTC()
	if _, err := f.b.CancelJoin(ctx, 1, f.request, now, false); err != nil {
		t.Fatal(err)
	}
	revoked, err := f.a.RevokeInvite(ctx, f.issued.AfterRevision, f.book, f.issued.View.InviteID, now, false)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.b.PrepareOperationalJoin(ctx, 2, f.book, "members", f.proof, Profile{DisplayName: "Applicant"}, 120, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.request = prepared.Request.RequestID
	join, _ := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	f.issued, err = f.a.IssueInvite(ctx, revoked.AfterRevision, f.book, InviteIssueOptions{JoinWire: join, IntendedNode: f.b.root.NodeID(), HelperInbound: f.inbound, ExpiresAt: now.Add(time.Minute), Bootstrap: []byte("synthetic operational admission")}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.invite, _ = base64.RawURLEncoding.DecodeString(f.issued.View.InviteWireBase64URL)
	return f
}

func TestOperationalBootstrapAtomicallyCommitsCheckpointAndExactReadback(t *testing.T) {
	f := newOperationalBootstrapFixture(t)
	client, clientErr, server, serverErr := f.exchange(t, f.owner(t))
	if clientErr != nil || serverErr != nil || client.State != "membership-prepared" || !bytes.Equal(client.Checkpoint, server.Checkpoint) || len(client.Checkpoint) == 0 {
		t.Fatal("operational TLS result", client, clientErr, server, serverErr)
	}
	restarted, err := NewManager(f.a.store, f.a.root)
	if err != nil {
		t.Fatal(err)
	}
	readback, err := restarted.ReadAdmissionResult(context.Background(), f.book, f.issued.View.InviteID)
	if err != nil {
		t.Fatal("restart/readback", err)
	}
	member, _ := base64.RawURLEncoding.DecodeString(readback.MembershipWireBase64URL)
	proof, _ := base64.RawURLEncoding.DecodeString(readback.ProofWireBase64URL)
	if !bytes.Equal(member, client.Membership) || !bytes.Equal(proof, client.Checkpoint) {
		t.Fatal("readback replaced exact artifacts")
	}
	checked, err := VerifyInitialCheckpointProof(context.Background(), f.book, proof, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	decision := checked.Evaluate(membership.Request{Subject: f.b.root.NodeID(), Action: membership.Membership}, time.Now().UTC())
	if decision.State != membership.Ready {
		t.Fatal("checkpoint lacks admitted member", decision)
	}
	if _, ok := checked.KeySet(f.b.root.NodeID()); !ok {
		t.Fatal("checkpoint lacks bound keys")
	}
	before, err := restarted.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || before.State != enrollment.Consumed || before.InventoryRevision != f.issued.AfterRevision+1 {
		t.Fatal(before, err)
	}
	if _, err = restarted.ReadAdmissionResult(context.Background(), f.book, f.issued.View.InviteID); err != nil {
		t.Fatal(err)
	}
	after, _ := restarted.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if after.InventoryRevision != before.InventoryRevision {
		t.Fatal("readback caused a write")
	}
}

func TestOperationalBootstrapUnknownCommitRetainsExactAdmission(t *testing.T) {
	f := newOperationalBootstrapFixture(t)
	owner := f.owner(t)
	f.a.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("synthetic interruption")
		}
		return nil
	}
	client, _, _, serverErr := f.exchange(t, owner)
	if client.State != "commit-unknown" || serverErr == nil {
		t.Fatal(client, serverErr)
	}
	f.a.fault = nil
	readback, err := f.a.ReadAdmissionResult(context.Background(), f.book, f.issued.View.InviteID)
	if err != nil || readback.ProofWireBase64URL == "" {
		t.Fatal(readback, err)
	}
	_, _, _, err = f.exchange(t, owner)
	if err == nil {
		t.Fatal("uncertain consumption replayed")
	}
	after, err := f.a.ReadAdmissionResult(context.Background(), f.book, f.issued.View.InviteID)
	if err != nil || after != readback {
		t.Fatal("readback changed after replay", err)
	}
}

func TestOperationalBootstrapRefusesUnclosedControlMapBeforeConsumption(t *testing.T) {
	f := newOperationalBootstrapFixture(t)
	now := time.Now().UTC()
	// A valid but unpublished local control leaf must not be swept into the
	// automatically signed admission checkpoint.
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: "queued", ID: "queued", Issuer: f.a.root.NodeID(), Subject: f.a.root.NodeID(), Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{f.a.root.NodeID()}, Resources: []string{"book"}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	raw, _ := json.Marshal(grant)
	if _, err := f.a.PublishGovernance(context.Background(), f.issued.AfterRevision, f.book, addressbook.CapabilityGrant, raw, 30, now, false); err != nil {
		t.Fatal(err)
	}
	client, _, _, err := f.exchange(t, f.owner(t))
	if err == nil || client.State == "membership-prepared" {
		t.Fatal("unclosed map consumed invite")
	}
	view, err := f.a.ShowInvite(context.Background(), f.book, f.issued.View.InviteID, time.Now().UTC())
	if err != nil || view.State != enrollment.Pending {
		t.Fatal(view, err)
	}
}
