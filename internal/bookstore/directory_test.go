package bookstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type directoryFixture struct {
	m        *Manager
	store    *statestore.Store
	book     string
	revision int64
	now      time.Time
	foreign  *identity.Identity
	keys     nodekeys.VerifiedKeySet
	material *nodekeys.KeyMaterial
}

func newDirectoryFixture(t *testing.T) *directoryFixture {
	t.Helper()
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx, now := context.Background(), bookTestNow.Add(time.Second)
	result, err := m.InitGovernance(ctx, created.AfterRevision, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	foreign := initialProofOtherRoot(t)
	grant := membership.MembershipGrant{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ResourceID: "directory-member", ID: "directory-member", Issuer: m.root.NodeID(), Subject: foreign.Public(), Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{foreign.NodeID()}, Groups: []string{"test"}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	draft, _ := json.Marshal(grant)
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.MembershipGrant, draft, 200, now, false)
	if err != nil {
		t.Fatal(err)
	}
	material, signed, err := nodekeys.Generate(foreign, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: now, NotAfter: now.Add(600 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: foreign.Public(), ExpectedBookID: created.BookID, ExpectedNodeID: foreign.NodeID(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(addressbook.BookID(created.BookID), addressbook.NodeKeySet, foreign.NodeID().String(), "")
	signer, _ := addressbook.NewIdentitySigner(foreign)
	record, err := addressbook.Sign(addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: addressbook.BookID(created.BookID), Kind: addressbook.NodeKeySet, LogicalOwner: foreign.NodeID().String(), SignerNodeID: foreign.NodeID().String(), SignerKeyID: rootRecordKeyID, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(600 * time.Second).Unix())}, signed.Bytes(), signer, limitsFor(created.Book.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.ApplyGovernance(ctx, result.AfterRevision, created.BookID, record.Bytes(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	return &directoryFixture{m: m, store: store, book: created.BookID, revision: result.AfterRevision, now: now, foreign: foreign, keys: keys, material: material}
}

func fixturePresence(node identity.NodeID) Presence {
	return Presence{Version: 1, NodeID: node, RuntimeInstanceID: strings.Repeat("a", 32), Inbounds: []PresenceInbound{{ID: "sync-main", Protocol: "tls", Locator: "127.0.0.1:8443", Services: []string{"address-sync"}, Stream: true}}}
}

func directoryEntryForTest(t *testing.T, f *directoryFixture) bookEntry {
	t.Helper()
	var entry bookEntry
	if err := f.m.locked(context.Background(), func() error {
		inventory, err := f.m.loadLocked(true)
		if err == nil {
			entry = inventory.Books[f.book]
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return entry
}

func directoryRecordInputsForTest(t *testing.T, f *directoryFixture, kind addressbook.Kind, seq uint64, previous addressbook.Digest, value any, mutate func(*addressbook.Header)) (addressbook.Header, json.RawMessage, addressbook.RecordSigner) {
	t.Helper()
	key, _ := f.keys.Key(nodekeys.PurposeRecordSigning)
	stream, _ := addressbook.StreamID(addressbook.BookID(f.book), kind, f.foreign.NodeID().String(), "")
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: addressbook.BookID(f.book), Kind: kind, LogicalOwner: f.foreign.NodeID().String(), SignerNodeID: f.foreign.NodeID().String(), SignerKeyID: key.KeyID, KeyEpoch: f.keys.Public().Epoch, StreamID: stream, Sequence: seq, PreviousDigest: previous, IssuedAt: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(60 * time.Second).Unix())}
	if mutate != nil {
		mutate(&h)
	}
	operational, err := f.material.Signer(nodekeys.PurposeRecordSigning, f.keys, f.now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := addressbook.NewOperationalSigner(operational)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := canonicalPublic(value)
	if err != nil {
		t.Fatal(err)
	}
	return h, raw, signer
}

func directorySignedForTest(t *testing.T, f *directoryFixture, kind addressbook.Kind, seq uint64, previous addressbook.Digest, value any, mutate func(*addressbook.Header)) PublicRecordExport {
	t.Helper()
	h, raw, signer := directoryRecordInputsForTest(t, f, kind, seq, previous, value, mutate)
	record, err := addressbook.Sign(h, raw, signer, directoryLimits(directoryEntryForTest(t, f)))
	if err != nil {
		t.Fatal(err)
	}
	return PublicRecordExport{Kind: kind, Digest: record.Digest(), WireBase64URL: base64.RawURLEncoding.EncodeToString(record.Bytes())}
}

// directoryForgedForTest signs the v1 envelope directly with the foreign
// node's real operational key. addressbook.Sign refuses schema-invalid headers,
// so a hostile peer, not the honest signing API, is the only source of such a
// record; ingest must reject it on schema even though the signature is valid.
func directoryForgedForTest(t *testing.T, f *directoryFixture, kind addressbook.Kind, seq uint64, previous addressbook.Digest, value any, mutate func(*addressbook.Header)) PublicRecordExport {
	t.Helper()
	h, raw, signer := directoryRecordInputsForTest(t, f, kind, seq, previous, value, mutate)
	body, err := canonicalPublic(struct {
		addressbook.Header
		Payload json.RawMessage `json:"canonical_payload"`
	}{h, raw})
	if err != nil {
		t.Fatal(err)
	}
	frame := append([]byte("xtier/addressbook/signed-envelope/v1\x00"), body...)
	signature, err := signer.SignRecord(frame)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := canonicalPublic(struct {
		addressbook.Header
		Payload   json.RawMessage `json:"canonical_payload"`
		Signature string          `json:"signature"`
	}{h, raw, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	return PublicRecordExport{Kind: kind, Digest: addressbook.Digest(hex.EncodeToString(digest[:])), WireBase64URL: base64.RawURLEncoding.EncodeToString(wire)}
}

func directoryBundleForTest(f *directoryFixture, records ...PublicRecordExport) DirectoryBundle {
	return DirectoryBundle{Format: DirectoryFormat, BookID: f.book, Records: records}
}

func directoryRecordForTest(t *testing.T, view DirectoryView, node identity.NodeID, kind addressbook.Kind) DirectoryRecordView {
	t.Helper()
	for _, record := range view.Records {
		if record.NodeID == node && record.Head.Kind == kind {
			return record
		}
	}
	t.Fatal("directory record missing", node, kind)
	return DirectoryRecordView{}
}

func TestDirectoryPresencePublishesAtomicallyAndKeepsOwnSnapshotSeparate(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	payload := fixturePresence(f.m.root.NodeID())
	before, err := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := f.m.PublishPresence(ctx, f.revision, f.book, payload, 120, f.now, true)
	if err != nil || !preview.DryRun || !preview.Changed || preview.Published == nil || preview.AfterRevision != f.revision+1 {
		t.Fatal("presence dry-run", preview, err)
	}
	after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("dry-run persisted presence")
	}
	result, err := f.m.PublishPresence(ctx, f.revision, f.book, payload, 120, f.now, false)
	if err != nil || result.Published == nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
	entry := directoryEntryForTest(t, f)
	local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil || local.Len() != 2 || entry.Directory == nil {
		t.Fatal("presence invaded two-record own snapshot", err)
	}
	restarted, err := NewManager(f.store, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := restarted.Directory(ctx, f.book, f.now)
	if err != nil {
		t.Fatal(err)
	}
	presence := directoryRecordForTest(t, view, f.m.root.NodeID(), addressbook.NodePresence)
	if presence.State != "current" || presence.Presence == nil || presence.Presence.RuntimeInstanceID != payload.RuntimeInstanceID || presence.Record != *result.Published || presence.Head.ValidUntil != uint64(f.now.Add(120*time.Second).Unix()) {
		t.Fatal("signed readback diverged", presence)
	}
	if _, err := f.m.PublishPresence(ctx, f.revision-1, f.book, payload, 120, f.now, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("stale books CAS accepted", err)
	}
	payload.RuntimeInstanceID = strings.Repeat("b", 32)
	updated, err := f.m.PublishPresence(ctx, f.revision, f.book, payload, 120, f.now.Add(time.Second), false)
	if err != nil {
		t.Fatal(err)
	}
	current := directoryRecordForTest(t, *updated.Directory, f.m.root.NodeID(), addressbook.NodePresence)
	if current.Head.Sequence != 2 || current.Head.Digest == presence.Head.Digest || current.Presence.RuntimeInstanceID == presence.Presence.RuntimeInstanceID {
		t.Fatal("restart did not advance signed presence")
	}
	view, err = f.m.Directory(ctx, f.book, f.now.Add(122*time.Second))
	if err != nil || directoryRecordForTest(t, view, f.m.root.NodeID(), addressbook.NodePresence).State != "stale" {
		t.Fatal("expired presence remained current", err)
	}
}

func TestDirectoryPresenceSchemaRejectsCredentialsUnknownsAndUnusableLocators(t *testing.T) {
	f := newDirectoryFixture(t)
	valid := fixturePresence(f.m.root.NodeID())
	raw, _ := json.Marshal(valid)
	for name, mutate := range map[string]func(*Presence){
		"node":              func(p *Presence) { p.NodeID = f.foreign.NodeID() },
		"runtime":           func(p *Presence) { p.RuntimeInstanceID = "inst-" + p.NodeID.String() },
		"uppercase":         func(p *Presence) { p.RuntimeInstanceID = strings.Repeat("A", 32) },
		"zero-instance":     func(p *Presence) { p.RuntimeInstanceID = strings.Repeat("0", 32) },
		"missing-inbounds":  func(p *Presence) { p.Inbounds = nil },
		"duplicate-inbound": func(p *Presence) { p.Inbounds = append(p.Inbounds, p.Inbounds[0]) },
		"hostname":          func(p *Presence) { p.Inbounds[0].Locator = "localhost:443" },
		"wildcard":          func(p *Presence) { p.Inbounds[0].Locator = "0.0.0.0:443" },
		"mapped-wildcard":   func(p *Presence) { p.Inbounds[0].Locator = "[::ffff:0.0.0.0]:443" },
		"multicast":         func(p *Presence) { p.Inbounds[0].Locator = "224.0.0.1:443" },
		"zero-port":         func(p *Presence) { p.Inbounds[0].Locator = "127.0.0.1:0" },
		"zone":              func(p *Presence) { p.Inbounds[0].Locator = "[fe80::1%1]:443" },
		"auth-url":          func(p *Presence) { p.Inbounds[0].Locator = "tls://user:secret@127.0.0.1:443" },
		"empty-capability":  func(p *Presence) { p.Inbounds[0].Stream = false },
		"unknown-service":   func(p *Presence) { p.Inbounds[0].Services = []string{"egress-all"} },
		"duplicate-service": func(p *Presence) { p.Inbounds[0].Services = []string{"rendr", "rendr"} },
		"tls-name":          func(p *Presence) { p.Inbounds[0].TLSName = "https://secret@example.test" },
		"fingerprint":       func(p *Presence) { p.Inbounds[0].PublicTLSFingerprint = "password" },
	} {
		t.Run(name, func(t *testing.T) {
			var p Presence
			_ = json.Unmarshal(raw, &p)
			mutate(&p)
			if _, err := f.m.PublishPresence(context.Background(), f.revision, f.book, p, 60, f.now, false); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid public presence accepted", err)
			}
		})
	}
	for _, lifetime := range []int64{0, 301} {
		if _, err := f.m.PublishPresence(context.Background(), f.revision, f.book, valid, lifetime, f.now, false); !errors.Is(err, ErrInvalid) {
			t.Fatal("presence lifetime cap ignored", err)
		}
	}
	foreign := fixturePresence(f.foreign.NodeID())
	bytes, _ := json.Marshal(foreign)
	var fields map[string]any
	_ = json.Unmarshal(bytes, &fields)
	fields["password"] = "must never enter public presence"
	malformed := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fields, nil)
	if _, err := f.m.ApplyDirectory(context.Background(), f.revision, f.book, directoryBundleForTest(f, malformed), f.now, false); !errors.Is(err, addressbook.ErrSchema) {
		t.Fatal("unknown sensitive field accepted", err)
	}
}

func TestDirectoryAcceptedForeignOwnerSnapshotCatchupAndWatermarks(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	first := directorySignedForTest(t, f, addressbook.NodePresence, 40, addressbook.Digest(strings.Repeat("a", 64)), fixturePresence(f.foreign.NodeID()), nil)
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, first), f.now, false)
	if err != nil || !result.Changed {
		t.Fatal("late reader could not accept bounded signed owner snapshot", err)
	}
	f.revision = result.AfterRevision
	duplicate, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, first), f.now, false)
	if err != nil || duplicate.Changed || duplicate.AfterRevision != f.revision {
		t.Fatal("duplicate advanced book CAS", err)
	}
	nextPayload := fixturePresence(f.foreign.NodeID())
	nextPayload.RuntimeInstanceID = strings.Repeat("b", 32)
	next := directorySignedForTest(t, f, addressbook.NodePresence, 50, addressbook.Digest(strings.Repeat("b", 64)), nextPayload, nil)
	result, err = f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, next), f.now, false)
	if err != nil {
		t.Fatal("bounded update gap rejected", err)
	}
	f.revision = result.AfterRevision
	if result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, first), f.now, false); err != nil || result.Changed || result.SkippedCount != 1 || result.Skipped[0].Reason != "older_version" {
		t.Fatal("older signed runtime replayed", err)
	}
	tooFar := directorySignedForTest(t, f, addressbook.NodePresence, 50+OwnerSnapshotMaxAdvance+1, next.Digest, nextPayload, nil)
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, tooFar), f.now, false); !errors.Is(err, addressbook.ErrSequenceJump) {
		t.Fatal("unbounded owner jump accepted", err)
	}
	wrongAdjacent := directorySignedForTest(t, f, addressbook.NodePresence, 51, first.Digest, nextPayload, nil)
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, wrongAdjacent), f.now, false); !errors.Is(err, addressbook.ErrPredecessor) {
		t.Fatal("adjacent update ignored known predecessor", err)
	}
	firstTooHigh := directorySignedForTest(t, f, addressbook.NodeProfile, OwnerSnapshotMaxAdvance+1, addressbook.Digest(strings.Repeat("c", 64)), Profile{DisplayName: "Too large initial snapshot"}, nil)
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, firstTooHigh), f.now, false); !errors.Is(err, addressbook.ErrSequenceJump) {
		t.Fatal("unbounded first owner head accepted", err)
	}
	view, err := f.m.Directory(ctx, f.book, f.now)
	if err != nil || directoryRecordForTest(t, view, f.foreign.NodeID(), addressbook.NodePresence).Head.Digest != next.Digest {
		t.Fatal("failed apply moved watermark", err)
	}
	// Directory possession does not grant the caller any Sync capability.
	d, err := f.m.EvaluateGovernance(ctx, f.book, membership.Request{Subject: f.foreign.NodeID(), Action: membership.Sync, Target: f.m.root.NodeID(), Resource: "sync-main", PrincipalClass: "node"}, f.now)
	if err != nil || d.State == membership.Ready {
		t.Fatal("directory fact invented Sync authority", err)
	}
}

func TestDirectoryForkEvidencePersistsExportsAndCannotBeErased(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	one := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Foreign one"}, nil)
	two := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Foreign contradictory"}, nil)
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, one, two), f.now, false)
	if err != nil || !result.Changed {
		t.Fatal("valid equivocation was not durably applied", err)
	}
	f.revision = result.AfterRevision
	fork := directoryRecordForTest(t, *result.Directory, f.foreign.NodeID(), addressbook.NodeProfile)
	if fork.State != "forked" || !fork.Head.Quarantined || len(fork.ForkEvidence) != 2 {
		t.Fatal("fork not exposed", fork)
	}
	restarted, err := NewManager(f.store, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := restarted.ExportDirectory(ctx, f.book, f.now)
	if err != nil {
		t.Fatal(err)
	}
	found := map[addressbook.Digest]bool{}
	for _, record := range bundle.Records {
		found[record.Digest] = true
	}
	if !found[one.Digest] || !found[two.Digest] {
		t.Fatal("export hid a side of equivocation")
	}
	copy, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, one, two), f.now, false)
	if err != nil || copy.Changed {
		t.Fatal("known evidence replay changed quarantine", err)
	}
	newer := directorySignedForTest(t, f, addressbook.NodeProfile, 2, one.Digest, Profile{DisplayName: "Overwrite fork"}, nil)
	if result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, newer), f.now, false); err != nil || result.Changed || result.SkippedCount != 1 || result.Skipped[0].Reason != "quarantined" {
		t.Fatal("new owner version cleared quarantine", err)
	}
	view, err := restarted.Directory(ctx, f.book, f.now.Add(61*time.Second))
	if err != nil || directoryRecordForTest(t, view, f.foreign.NodeID(), addressbook.NodeProfile).State != "forked" {
		t.Fatal("expiry erased durable fork", err)
	}
}

func TestDirectoryTombstoneCannotResurrectAndExpiredHeadsRemainReadOnly(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	first := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), nil)
	tombstone := directorySignedForTest(t, f, addressbook.NodePresence, 2, first.Digest, map[string]bool{"tombstone": true}, nil)
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, first, tombstone), f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
	revive := directorySignedForTest(t, f, addressbook.NodePresence, 3, tombstone.Digest, fixturePresence(f.foreign.NodeID()), nil)
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, revive), f.now, false); !errors.Is(err, addressbook.ErrTombstoned) {
		t.Fatal("signed successor resurrected tombstone", err)
	}
	late := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Expired before first ingestion"}, nil)
	if result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, late), f.now.Add(61*time.Second), false); err != nil || result.Changed || result.SkippedCount != 1 || result.Skipped[0].Reason != "expired" {
		t.Fatal("first ingestion revived expired signed head", err)
	}
	view, err := f.m.Directory(ctx, f.book, f.now.Add(61*time.Second))
	if err != nil || directoryRecordForTest(t, view, f.foreign.NodeID(), addressbook.NodePresence).State != "tombstone" {
		t.Fatal("tombstone disappeared at expiry", err)
	}
}

func TestDirectoryRequiresAcceptedCurrentKeysAndReadyMembership(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	presence := fixturePresence(f.foreign.NodeID())
	if directoryForgedForTest(t, f, addressbook.NodePresence, 1, "", presence, nil) != directorySignedForTest(t, f, addressbook.NodePresence, 1, "", presence, nil) {
		t.Fatal("direct envelope signer diverged from addressbook.Sign")
	}
	for name, mutate := range map[string]func(*addressbook.Header){
		"unaccepted-epoch": func(h *addressbook.Header) { h.KeyEpoch++ },
		"wrong-key-purpose": func(h *addressbook.Header) {
			key, _ := f.keys.Key(nodekeys.PurposeNodeSession)
			h.SignerKeyID = key.KeyID
		},
		"wrong-owner": func(h *addressbook.Header) {
			h.LogicalOwner = f.m.root.NodeID().String()
			h.StreamID, _ = addressbook.StreamID(h.BookID, h.Kind, h.LogicalOwner, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			sign := directorySignedForTest
			if name == "wrong-owner" {
				sign = directoryForgedForTest
			}
			record := sign(t, f, addressbook.NodePresence, 1, "", presence, mutate)
			result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, record), f.now, false)
			if name == "wrong-owner" {
				if !errors.Is(err, addressbook.ErrSchema) {
					t.Fatal("mismatched owner schema accepted", err)
				}
				return
			}
			if err != nil || result.Changed || result.SkippedCount != 1 || result.Skipped[0].Reason != "unverified_unauthorized" {
				t.Fatal("unaccepted key/scope accepted", err)
			}
		})
	}
	record := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", presence, nil)
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, record), f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
	revoke := membership.Revocation{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: membership.GovernanceRevocations, Issuer: f.m.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeNode, Node: f.foreign.NodeID()}}}
	raw, _ := json.Marshal(revoke)
	revoked, err := f.m.PublishGovernance(ctx, f.revision, f.book, addressbook.Revocation, raw, 200, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = revoked.AfterRevision
	view, err := f.m.Directory(ctx, f.book, f.now)
	if err != nil || directoryRecordForTest(t, view, f.foreign.NodeID(), addressbook.NodePresence).State != "unauthorized" {
		t.Fatal("revoked directory entry remained current", err)
	}
	update := directorySignedForTest(t, f, addressbook.NodePresence, 2, record.Digest, presence, nil)
	if result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, update), f.now, false); err != nil || result.Changed || result.SkippedCount != 1 || result.Skipped[0].Reason != "unverified_unauthorized" {
		t.Fatal("revoked member published directory update", err)
	}
}

func TestDirectorySkippedStaleAndUnknownKeysDoNotBlockFreshRecords(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	stale := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Expired contact"}, nil)
	unknownKey := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Unknown key generation"}, func(h *addressbook.Header) { h.KeyEpoch = 2 })
	fresh := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), func(h *addressbook.Header) { h.IssuedAt += 61; h.ValidUntil += 61 })
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, stale, unknownKey, fresh), f.now.Add(61*time.Second), false)
	if err != nil || !result.Changed || result.SkippedCount != 2 || result.Skipped[0].Reason != "expired" || result.Skipped[1].Reason != "unverified_unauthorized" {
		t.Fatal("obsolete contacts blocked current update", result, err)
	}
	if record := directoryRecordForTest(t, *result.Directory, f.foreign.NodeID(), addressbook.NodePresence); record.State != "current" || record.Head.Digest != fresh.Digest {
		t.Fatal("skipped contacts contaminated fresh record", record)
	}
	exported, err := f.m.ExportDirectory(ctx, f.book, f.now.Add(122*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range exported.Records {
		if record.Kind == addressbook.NodePresence {
			t.Fatal("expired positive presence exported as sync candidate")
		}
	}
}

func TestDirectoryKnownCurrentKeyBadSignatureRejectsBatchAtomically(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	profile := directorySignedForTest(t, f, addressbook.NodeProfile, 1, "", Profile{DisplayName: "Would be accepted"}, nil)
	presence := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), nil)
	wire, _ := base64.RawURLEncoding.DecodeString(presence.WireBase64URL)
	var envelope directoryEnvelope
	if err := json.Unmarshal(wire, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	wire, err := canonicalPublic(envelope)
	if err != nil {
		t.Fatal(err)
	}
	presence.WireBase64URL = base64.RawURLEncoding.EncodeToString(wire)
	before, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, profile, presence), f.now, false); !errors.Is(err, addressbook.ErrSignature) {
		t.Fatal("invalid current-key signature accepted or skipped", err)
	}
	after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("bad signature committed accepted prefix")
	}
}

func TestDirectoryOwnProfileReadbackAndHistoricalForkUseLocalSnapshot(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	bundle, err := f.m.ExportDirectory(ctx, f.book, f.now)
	if err != nil || len(bundle.Records) != 1 {
		t.Fatal(err)
	}
	original := bundle.Records[0]
	returned, err := f.m.ApplyDirectory(ctx, f.revision, f.book, bundle, f.now, false)
	if err != nil || returned.Changed {
		t.Fatal("own exact profile return made a directory cache", err)
	}
	updated, err := f.m.PublishProfile(ctx, f.revision, f.book, Profile{DisplayName: "Authoritative local update"}, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = updated.AfterRevision
	returned, err = f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, original), f.now, false)
	if err != nil || returned.Changed || returned.SkippedCount != 1 {
		t.Fatal("remote old own profile was accepted", err)
	}
	current := directoryRecordForTest(t, *returned.Directory, f.m.root.NodeID(), addressbook.NodeProfile)
	if current.Profile.DisplayName != "Authoritative local update" || current.Head.Sequence != 2 {
		t.Fatal("old directory profile hid newer local profile", current)
	}
	// Publish a valid, short-lived own profile into the existing local fenced
	// snapshot. This isolates the expired-own-head evidence path without
	// changing any clock during network record verification.
	var localRecord PublicRecordExport
	if err := f.m.locked(ctx, func() error {
		inventory, err := f.m.loadLocked(true)
		if err != nil {
			return err
		}
		entry := inventory.Books[f.book]
		keys, err := f.m.verifiedKeys(entry, f.now)
		if err != nil {
			return err
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, keys)
		if err != nil {
			return err
		}
		operational, err := material.Signer(nodekeys.PurposeRecordSigning, keys, f.now)
		if err != nil {
			return err
		}
		signer, err := addressbook.NewOperationalSigner(operational)
		if err != nil {
			return err
		}
		state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		stream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeProfile, f.m.root.NodeID().String(), "")
		old, _ := state.Lookup(stream, f.now)
		h := old.Header
		h.Sequence++
		h.PreviousDigest = old.Digest
		h.IssuedAt = uint64(f.now.Unix())
		h.ValidUntil = h.IssuedAt + 5
		raw, _ := canonicalPublic(entry.Profile)
		record, err := addressbook.Sign(h, raw, signer, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		state, _, err = addressbook.Apply(ctx, state, record.Bytes(), f.m.recordAuthority(entry, keys, addressbook.NodeProfile), recordValidator(entry), f.now, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		entry.Snapshot, err = addressbook.EncodeSnapshot(state, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		next := advancedInventory(inventory)
		next.Books[f.book] = entry
		if err := f.m.commitLocked(inventory, next); err != nil {
			return err
		}
		f.revision = next.Revision
		localRecord = PublicRecordExport{Kind: addressbook.NodeProfile, Digest: record.Digest(), WireBase64URL: base64.RawURLEncoding.EncodeToString(record.Bytes())}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	entry := directoryEntryForTest(t, f)
	own := *f
	own.foreign = f.m.root
	own.keys, err = f.m.verifiedKeys(entry, f.now)
	if err != nil {
		t.Fatal(err)
	}
	own.material, err = nodekeys.ImportFromSecretStore(entry.Material, own.keys)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := base64.RawURLEncoding.DecodeString(localRecord.WireBase64URL)
	var localEnvelope directoryEnvelope
	_ = json.Unmarshal(wire, &localEnvelope)
	contradiction := directorySignedForTest(t, &own, addressbook.NodeProfile, localEnvelope.Sequence, localEnvelope.PreviousDigest, Profile{DisplayName: "Cloned own signer contradiction"}, func(h *addressbook.Header) { h.ValidUntil = localEnvelope.ValidUntil })
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, contradiction), f.now.Add(6*time.Second), false)
	if err != nil || !result.Changed {
		t.Fatal("expired local accepted head lost valid fork evidence", err)
	}
	view := directoryRecordForTest(t, *result.Directory, f.m.root.NodeID(), addressbook.NodeProfile)
	if view.State != "forked" || view.Record != localRecord || len(view.ForkEvidence) != 2 || view.Profile.DisplayName != "Authoritative local update" || !view.Head.Stale {
		t.Fatal("local projection changed current record or erased evidence", view)
	}
}

func TestDirectoryExportIsBoundedStrictAndContainsNoProtectedState(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	result, err := f.m.PublishPresence(ctx, f.revision, f.book, fixturePresence(f.m.root.NodeID()), 60, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
	bundle, err := f.m.ExportDirectory(ctx, f.book, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDirectoryBundle(raw)
	if err != nil || len(decoded.Records) != 2 {
		t.Fatal("exact wire bundle did not round-trip", err)
	}
	for _, forbidden := range []string{"material", "snapshot", "record_seed", "exchange_private", "store_key", "StoreID", "private_key"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("protected field exported", forbidden)
		}
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), append(append([]byte(nil), raw...), []byte("{}")...), []byte(strings.Replace(string(raw), "{", "{\"unknown\":true,", 1)), []byte(strings.Replace(string(raw), "{", "{\"book_id\":\""+f.book+"\",", 1)), make([]byte, MaxDirectoryBundleBytes+1)} {
		if _, err := DecodeDirectoryBundle(bad); err == nil {
			t.Fatal("nonexact/oversized bundle accepted")
		}
	}
	mutated := bundle
	mutated.Records = append([]PublicRecordExport(nil), bundle.Records...)
	mutated.Records[0].Digest = addressbook.Digest(strings.Repeat("a", 64))
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, mutated, f.now, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("dishonest digest accepted", err)
	}
	mutated.Records = append(mutated.Records, bundle.Records[1])
	if _, err := f.m.ApplyDirectory(ctx, f.revision, f.book, mutated, f.now, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate bundle records accepted", err)
	}
}

func TestDirectoryCommitUnknownRecoversExactPresenceAndFence(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	f.m.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("simulated directory write interruption")
		}
		return nil
	}
	if _, err := f.m.PublishPresence(ctx, f.revision, f.book, fixturePresence(f.m.root.NodeID()), 60, f.now, false); !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("uncertain directory commit not reported", err)
	}
	restarted, err := NewManager(f.store, f.m.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := restarted.Directory(ctx, f.book, f.now)
	if err != nil || view.InventoryRevision != f.revision+1 {
		t.Fatal("fenced directory candidate not recovered", err)
	}
	if record := directoryRecordForTest(t, view, f.m.root.NodeID(), addressbook.NodePresence); record.Head.Sequence != 1 || record.State != "current" {
		t.Fatal("recovery altered signed presence", record)
	}
}

func TestDirectoryCandidateHelperDoesNotPublishStorage(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	entry := directoryEntryForTest(t, f)
	before, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	record := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), nil)
	result, err := f.m.applyDirectoryBundleState(ctx, &entry, directoryBundleForTest(f, record), f.now)
	if err != nil || !result.Changed || entry.Directory == nil {
		t.Fatal("candidate helper did not build directory", err)
	}
	if err := validateDirectoryEntry(entry); err != nil {
		t.Fatal("candidate directory failed integrity", err)
	}
	after, _ := f.store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) || directoryEntryForTest(t, f).Directory != nil {
		t.Fatal("pure candidate helper committed protected state")
	}
	view, err := f.m.Directory(ctx, f.book, f.now)
	if err != nil || view.InventoryRevision != f.revision || len(view.Records) != 1 {
		t.Fatal("uncommitted candidate leaked into public read", err)
	}
}

func TestDirectoryExpiredEvidencePropagatesWithoutRollingBackCurrentHead(t *testing.T) {
	for _, hasNewer := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "newer-head"}[hasNewer], func(t *testing.T) {
			f := newDirectoryFixture(t)
			ctx := context.Background()
			first := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", fixturePresence(f.foreign.NodeID()), nil)
			changed := fixturePresence(f.foreign.NodeID())
			changed.RuntimeInstanceID = strings.Repeat("b", 32)
			second := directorySignedForTest(t, f, addressbook.NodePresence, 1, "", changed, nil)
			var newer PublicRecordExport
			if hasNewer {
				newer = directorySignedForTest(t, f, addressbook.NodePresence, 8, addressbook.Digest(strings.Repeat("c", 64)), fixturePresence(f.foreign.NodeID()), func(h *addressbook.Header) { h.IssuedAt += 61; h.ValidUntil += 61 })
				result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, newer), f.now.Add(61*time.Second), false)
				if err != nil {
					t.Fatal(err)
				}
				f.revision = result.AfterRevision
			}
			result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, first, second), f.now.Add(61*time.Second), false)
			if err != nil || !result.Changed || result.SkippedCount != 0 {
				t.Fatal("expired fork pair not retained", result, err)
			}
			view := directoryRecordForTest(t, *result.Directory, f.foreign.NodeID(), addressbook.NodePresence)
			if view.State != "forked" || len(view.ForkEvidence) != 2 || hasNewer && view.Record != newer || !hasNewer && !view.Head.Stale {
				t.Fatal("negative evidence rewound/renewed head", view)
			}
			exported, err := f.m.ExportDirectory(ctx, f.book, f.now.Add(61*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			seen := map[addressbook.Digest]bool{}
			for _, record := range exported.Records {
				seen[record.Digest] = true
			}
			if !seen[first.Digest] || !seen[second.Digest] {
				t.Fatal("export hid historical pair")
			}
			entry := directoryEntryForTest(t, f)
			entry.Directory = nil
			propagated, err := f.m.applyDirectoryBundleState(ctx, &entry, exported, f.now.Add(61*time.Second))
			if err != nil || !propagated.Changed || entry.Directory == nil {
				t.Fatal("previously empty receiver did not preserve exported expired pair", err)
			}
			if err := validateDirectoryEntry(entry); err != nil {
				t.Fatal("propagated evidence failed protected integrity", err)
			}
		})
	}
}

func TestDirectoryExpiredTombstoneFirstReceiptBlocksLaterPositive(t *testing.T) {
	f := newDirectoryFixture(t)
	ctx := context.Background()
	tombstone := directorySignedForTest(t, f, addressbook.NodePresence, 4, addressbook.Digest(strings.Repeat("a", 64)), map[string]bool{"tombstone": true}, nil)
	result, err := f.m.ApplyDirectory(ctx, f.revision, f.book, directoryBundleForTest(f, tombstone), f.now.Add(61*time.Second), false)
	if err != nil || !result.Changed || result.SkippedCount != 0 {
		t.Fatal("first expired negative fact was discarded", err)
	}
	view := directoryRecordForTest(t, *result.Directory, f.foreign.NodeID(), addressbook.NodePresence)
	if !view.Tombstone || !view.Head.Stale || view.State != "tombstone" {
		t.Fatal("expired tombstone became positive presence", view)
	}
	revive := directorySignedForTest(t, f, addressbook.NodePresence, 5, tombstone.Digest, fixturePresence(f.foreign.NodeID()), func(h *addressbook.Header) { h.IssuedAt += 61; h.ValidUntil += 61 })
	if _, err := f.m.ApplyDirectory(ctx, result.AfterRevision, f.book, directoryBundleForTest(f, revive), f.now.Add(61*time.Second), false); !errors.Is(err, addressbook.ErrTombstoned) {
		t.Fatal("fresh successor revived historical deletion", err)
	}
}
