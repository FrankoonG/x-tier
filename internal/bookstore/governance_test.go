package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func governanceTestOptions() GovernanceOptions {
	o := GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 3600, PolicyLifetimeSeconds: 600, CheckpointLifetimeSeconds: 300, GrantLifetimeSeconds: 600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]GovernanceSLA{}, ExpirySLA: map[membership.Action]GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		o.RevocationSLA[action] = GovernanceSLA{Immediate: true}
		o.ExpirySLA[action] = GovernanceSLA{Immediate: true}
	}
	return o
}

func TestGovernanceDelayedInitializationAndRotatedBook(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		t.Run(map[bool]string{false: "original", true: "rotated"}[rotate], func(t *testing.T) {
			m, store := bookTestManager(t)
			created := createTestBook(t, m)
			revision := created.AfterRevision
			ctx := context.Background()
			if rotate {
				result, err := m.RotateKeys(ctx, revision, created.BookID, 3600, bookTestNow.Add(time.Second), false)
				if err != nil {
					t.Fatal(err)
				}
				revision = result.AfterRevision
			}
			before, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
			preview, err := m.InitGovernance(ctx, revision, created.BookID, governanceTestOptions(), bookTestNow.Add(2*time.Second), true)
			if err != nil || !preview.DryRun || preview.AfterRevision != revision+1 {
				t.Fatalf("preview: %+v %v", preview, err)
			}
			after, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
			if !bytes.Equal(before, after) {
				t.Fatal("dry run persisted governance")
			}
			result, err := m.InitGovernance(ctx, revision, created.BookID, governanceTestOptions(), bookTestNow.Add(2*time.Second), false)
			if err != nil {
				t.Fatal("delayed init", err)
			}
			restarted, err := NewManager(store, m.root)
			if err != nil {
				t.Fatal(err)
			}
			view, err := restarted.Governance(ctx, created.BookID)
			if err != nil || !view.Initialized || len(view.Heads) != 2 || view.Checkpoint == nil || view.InventoryRevision != result.AfterRevision {
				t.Fatalf("restart: %+v %v", view, err)
			}
			d, err := restarted.EvaluateGovernance(ctx, created.BookID, membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, bookTestNow.Add(3*time.Second))
			if err != nil || d.State != membership.Ready {
				t.Fatalf("membership: %+v %v", d, err)
			}
			if _, err = m.InitGovernance(ctx, result.AfterRevision, created.BookID, governanceTestOptions(), bookTestNow.Add(3*time.Second), false); !errors.Is(err, ErrGovernanceExists) {
				t.Fatal("reinitialization accepted", err)
			}
		})
	}
}

func TestGovernanceGrantCheckpointRevocationSurvivesRestartAndExpiry(t *testing.T) {
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	now := bookTestNow.Add(time.Second)
	result, err := m.InitGovernance(ctx, created.AfterRevision, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ID: "sync-self", ResourceID: "sync-self", Issuer: m.root.NodeID(), Subject: m.root.NodeID(), Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{m.root.NodeID()}, Resources: []string{"records"}, Operations: []membership.Operation{}}, NotBefore: uint64(now.Unix()), ExpiresAt: uint64(now.Add(200 * time.Second).Unix()), PolicyEpoch: 1}
	// Unsigned CLI drafts let the daemon choose publication time atomically.
	grant.NotBefore, grant.ExpiresAt = 0, 0
	raw, _ := json.Marshal(grant)
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.CapabilityGrant, raw, 200, now, false)
	if err != nil {
		t.Fatal(err)
	}
	request := membership.Request{Subject: m.root.NodeID(), Action: membership.Sync, Target: m.root.NodeID(), Resource: "records"}
	d, err := m.EvaluateGovernance(ctx, created.BookID, request, now)
	if err != nil || d.State == membership.Ready {
		t.Fatal("uncommitted grant authorized", d, err)
	}
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	d, err = m.EvaluateGovernance(ctx, created.BookID, request, now)
	if err != nil || d.State != membership.Ready {
		t.Fatal("committed grant denied", d, err)
	}
	revoke := membership.Revocation{ResourceID: membership.GovernanceRevocations, Version: membership.Version, BookID: grant.BookID, Issuer: m.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: m.root.NodeID(), ID: grant.ID}, Emergency: true}}}
	raw, _ = json.Marshal(revoke)
	m.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("simulated crash after durable governance fence")
		}
		return nil
	}
	_, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.Revocation, raw, 10, now, false)
	if !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("lost indeterminate commit marker", err)
	}
	restarted, err := NewManager(store, m.root)
	if err != nil {
		t.Fatal(err)
	}
	d, err = restarted.EvaluateGovernance(ctx, created.BookID, request, now.Add(20*time.Second))
	if err != nil || d.State != membership.Denied || d.Reason != membership.Revoked {
		t.Fatal("expired revocation forgotten at restart", d, err)
	}
	view, err := restarted.Governance(ctx, created.BookID)
	if err != nil || view.InventoryRevision != result.AfterRevision+1 {
		t.Fatal("recovery fence not applied", view, err)
	}
	if _, err = restarted.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now.Add(20*time.Second), false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("stale CAS accepted", err)
	}
}

func TestGovernanceOwnKeyRotationIsAtomicAndPublicImportCannotReplaceSecrets(t *testing.T) {
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	now := bookTestNow.Add(time.Second)
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := m.RotateKeys(ctx, result.AfterRevision, created.BookID, 3600, now.Add(time.Second), false)
	if err != nil {
		t.Fatal(err)
	}
	restarted, _ := NewManager(store, m.root)
	var state membership.State
	var entry bookEntry
	err = restarted.locked(ctx, func() error {
		inv, e := restarted.loadLocked(true)
		if e != nil {
			return e
		}
		entry = inv.Books[created.BookID]
		state, e = restoreGovernance(entry)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, ok := state.KeySet(m.root.NodeID())
	if !ok || keys.Public().Epoch != 2 || keys.Digest() != rotated.Book.KeySetDigest {
		t.Fatal("private/public/governance key heads diverged")
	}
	_, forged, err := nodekeys.Generate(m.root, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 3, PreviousDigest: entry.KeySetDigest, NotBefore: now.Add(2 * time.Second), NotAfter: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeKeySet, m.root.NodeID().String(), "")
	old, _ := state.Head(addressbook.NodeKeySet, m.root.NodeID().String(), "")
	signer, _ := addressbook.NewIdentitySigner(m.root)
	record, err := addressbook.Sign(addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: state.BookID(), Kind: addressbook.NodeKeySet, LogicalOwner: m.root.NodeID().String(), SignerNodeID: m.root.NodeID().String(), SignerKeyID: rootRecordKeyID, KeyEpoch: 3, StreamID: stream, Sequence: 1, PreviousDigest: old.Digest, IssuedAt: uint64(now.Add(2 * time.Second).Unix()), ValidUntil: uint64(now.Add(300 * time.Second).Unix())}, forged.Bytes(), signer, entry.Governance.Parameters.Records)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ApplyGovernance(ctx, rotated.AfterRevision, created.BookID, record.Bytes(), now.Add(2*time.Second), false); !errors.Is(err, ErrInvalid) {
		t.Fatal("public successor replaced unavailable private material", err)
	}
}

func TestGovernanceRejectsIncompleteExplicitPolicy(t *testing.T) {
	m, _ := bookTestManager(t)
	created := createTestBook(t, m)
	o := governanceTestOptions()
	delete(o.RevocationSLA, membership.Admin)
	if _, err := m.InitGovernance(context.Background(), 1, created.BookID, o, bookTestNow, false); err == nil {
		t.Fatal("omitted SLA accepted")
	}
	o = governanceTestOptions()
	o.Rules.ControlVisibility = "private"
	if _, err := m.InitGovernance(context.Background(), 1, created.BookID, o, bookTestNow, false); err == nil {
		t.Fatal("unsupported privacy silently exported")
	}
}

func TestGovernanceOwnSignedKeyForkPersistsAndBlocksOrdinaryExport(t *testing.T) {
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	ctx := context.Background()
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	var entry bookEntry
	err = m.locked(ctx, func() error { inv, e := m.loadLocked(true); entry = inv.Books[created.BookID]; return e })
	if err != nil {
		t.Fatal(err)
	}
	_, conflict, err := nodekeys.Generate(m.root, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: bookTestNow, NotAfter: bookTestNow.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(s.BookID(), addressbook.NodeKeySet, m.root.NodeID().String(), "")
	view, _ := s.Lookup(stream, bookTestNow)
	signer, _ := addressbook.NewIdentitySigner(m.root)
	record, err := addressbook.Sign(view.Header, conflict.Bytes(), signer, entry.Governance.Parameters.Records)
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.ApplyGovernance(ctx, result.AfterRevision, created.BookID, record.Bytes(), bookTestNow, false)
	if err != nil || result.Change == nil || result.Change.Outcome != addressbook.ForkDetected {
		t.Fatal("valid local-root fork discarded", result, err)
	}
	restarted, _ := NewManager(store, m.root)
	d, err := restarted.EvaluateGovernance(ctx, created.BookID, membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, bookTestNow)
	if err != nil || d.State == membership.Ready {
		t.Fatal("fork lost at restart", d, err)
	}
	if _, err = restarted.ExportGovernance(ctx, created.BookID); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("export concealed fork", err)
	}
	if _, err = restarted.ExportPublic(ctx, created.BookID, bookTestNow); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("ordinary book export concealed known governance fork", err)
	}
}
