package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

type authPairFixture struct {
	a, b                 *Manager
	book, grantID        string
	now                  time.Time
	revisionA, revisionB int64
	admission            *acceptanceFixture
}

func newAuthPairFixture(t *testing.T) *authPairFixture {
	t.Helper()
	ctx := context.Background()
	admission := newAcceptanceFixture(t)
	accepted := admission.accept(t)
	f := &authPairFixture{a: admission.f.base.a, b: admission.f.base.b, book: admission.f.base.book, now: time.Now().UTC(), revisionB: accepted.AfterRevision, admission: admission}
	view, err := f.a.List(ctx, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = view.Revision
	cp, err := base64.RawURLEncoding.DecodeString(admission.f.proof.CheckpointWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{admission.member, admission.f.records.KeySet, cp} {
		result, err := f.a.ApplyGovernance(ctx, f.revisionA, f.book, wire, f.now, false)
		if err != nil {
			t.Fatal("commit accepted fixture facts", err)
		}
		f.revisionA = result.AfterRevision
	}
	var member struct {
		Payload membership.MembershipGrant `json:"canonical_payload"`
	}
	if json.Unmarshal(admission.member, &member) != nil {
		t.Fatal("membership fixture missing")
	}
	f.grantID = member.Payload.ID
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: "auth-egress", ID: "auth-egress", Issuer: f.a.root.NodeID(), Subject: f.b.root.NodeID(), Action: membership.UserEgress, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{f.a.root.NodeID()}, Resources: []string{"node-main", "node-other"}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	raw, _ := json.Marshal(grant)
	result, err := f.a.PublishGovernance(ctx, f.revisionA, f.book, addressbook.CapabilityGrant, raw, 30, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err = f.a.PublishGovernance(ctx, result.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 120, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = result.AfterRevision
	f.syncControl(t, f.now)
	return f
}
func (f *authPairFixture) syncControl(t *testing.T, now time.Time) {
	t.Helper()
	bundle, err := f.a.ExportGovernance(context.Background(), f.book)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.b.ApplyControlBundle(context.Background(), f.revisionB, f.book, bundle, now, false)
	if err != nil {
		t.Fatal("signed control history sync failed", err)
	}
	f.revisionB = result.AfterRevision
}
func (f *authPairFixture) publish(t *testing.T, id string, rotate bool) DirectoryResult {
	t.Helper()
	result, err := f.a.PublishInbound(context.Background(), f.revisionA, f.book, InboundPublication{Inbound: PresenceInbound{ID: id, Protocol: "vless", Locator: "127.0.0.1:22443", Services: []string{"rendr"}, Stream: true, Packet: true}, Security: "trusted-private", Enabled: true, RotateAuth: rotate}, 30, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = result.AfterRevision
	bundle, err := f.a.ExportDirectory(context.Background(), f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	applied, err := f.b.ApplyDirectory(context.Background(), f.revisionB, f.book, bundle, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionB = applied.AfterRevision
	return result
}
func materializedUUID(t *testing.T, credential *CarrierCredential) string {
	t.Helper()
	value := ""
	if err := credential.WithVLESSUUID(func(uuid string) error { value = uuid; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(value) != 36 {
		t.Fatal("protocol credential is not a VLESS UUID")
	}
	return value
}

func TestPairwiseCarrierMaterializationMatchesEndpointsAndRotatesByAuthEpoch(t *testing.T) {
	f := newAuthPairFixture(t)
	first := f.publish(t, "node-main", false)
	ctx := context.Background()
	left, err := f.a.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-main", "rendr", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	right, err := f.b.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-main", "rendr", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	uuid := materializedUUID(t, left)
	if uuid != materializedUUID(t, right) {
		t.Fatal("pairwise credential differed at source and target")
	}
	if left.Info().DescriptorDigest != first.Published.Digest || left.Info().Assurance != "xray_bearer" {
		t.Fatal("credential lost signed descriptor or falsely claimed node proof")
	}
	for _, value := range []any{left, right} {
		if _, err := json.Marshal(value); !errors.Is(err, ErrSecretExport) {
			t.Fatal("private credential serialized", err)
		}
		if strings.Contains(fmt.Sprintf("%+v %#v", value, value), uuid) {
			t.Fatal("credential leaked to formatted output")
		}
	}
	f.publish(t, "node-other", false)
	other, err := f.a.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-other", "rendr", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if uuid == materializedUUID(t, other) {
		t.Fatal("distinct inbound reused directional leaf")
	}
	f.publish(t, "node-main", true)
	if err := left.WithVLESSUUID(func(string) error { t.Fatal("retained credential invoked compiler after rotation"); return nil }); !errors.Is(err, ErrCarrierCredential) {
		t.Fatal("retained credential survived auth epoch rotation", err)
	}
	renewed, err := f.b.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-main", "rendr", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if materializedUUID(t, renewed) == uuid || renewed.Info().Binding.TargetAuthEpoch != 2 {
		t.Fatal("auth rotation did not change carrier leaf")
	}
}

func TestCarrierMaterializationRequiresExactServiceAndCurrentAuthorization(t *testing.T) {
	f := newAuthPairFixture(t)
	f.publish(t, "node-main", false)
	ctx := context.Background()
	for _, service := range []string{"relay", "address-sync", "credentials", "unknown"} {
		if _, err := f.b.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-main", service, time.Now().UTC()); err == nil {
			t.Fatal("UserEgress grant expanded to another service", service)
		}
	}
	credential, err := f.b.MaterializeCarrier(ctx, f.book, f.b.root.NodeID(), f.a.root.NodeID(), "node-main", "rendr", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	revoke := membership.Revocation{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: membership.GovernanceRevocations, Issuer: f.a.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: f.a.root.NodeID(), ID: "auth-egress"}, Emergency: true}}}
	raw, _ := json.Marshal(revoke)
	result, err := f.a.PublishGovernance(ctx, f.revisionA, f.book, addressbook.Revocation, raw, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = result.AfterRevision
	result, err = f.a.PublishGovernance(ctx, f.revisionA, f.book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = result.AfterRevision
	f.syncControl(t, time.Now().UTC())
	if err := credential.WithVLESSUUID(func(string) error { t.Fatal("revoked credential consumed"); return nil }); !errors.Is(err, ErrCarrierCredential) {
		t.Fatal("cached credential bypassed current revocation", err)
	}
}

func TestInboundPublicSchemaCannotDowngradePairwiseOrExportSecretFields(t *testing.T) {
	f := newAuthPairFixture(t)
	published := f.publish(t, "node-main", false)
	wire, _ := base64.RawURLEncoding.DecodeString(published.Published.WireBase64URL)
	var envelope struct {
		addressbook.Header
		Payload InboundAdvertisement `json:"canonical_payload"`
	}
	if json.Unmarshal(wire, &envelope) != nil {
		t.Fatal("bad published advertisement")
	}
	for name, change := range map[string]func(*InboundAdvertisement){"model": func(v *InboundAdvertisement) { v.Auth.Model = "shared" }, "suite": func(v *InboundAdvertisement) { v.Auth.Suite = "unknown" }, "epoch": func(v *InboundAdvertisement) { v.Auth.Epoch = 0 }, "target": func(v *InboundAdvertisement) { v.NodeID = f.b.root.NodeID() }, "private-url": func(v *InboundAdvertisement) { v.Inbound.Locator = "vless://secret@host:443" }} {
		t.Run(name, func(t *testing.T) {
			value := envelope.Payload
			change(&value)
			scope := addressbook.SigningScope{BookID: addressbook.BookID(f.book), Kind: addressbook.InboundAdvertisement, LogicalOwner: f.a.root.NodeID().String(), SignerNodeID: f.a.root.NodeID().String(), ResourceID: "node-main"}
			if err := validateInboundAdvertisement(value, scope); err == nil {
				t.Fatal("invalid descriptor accepted")
			}
		})
	}
	for _, forbidden := range []string{"uuid", "password", "private_key", "material", "xray_profile_id"} {
		if bytes.Contains(wire, []byte(`"`+forbidden+`"`)) {
			t.Fatal("public advertisement contains private field", forbidden)
		}
	}
}
