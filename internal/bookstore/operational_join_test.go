package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func operationalPrepareFixture(t *testing.T) (*Manager, string, []byte, time.Time) {
	t.Helper()
	a, _, created, _, now := initialProofFixture(t)
	proof, err := a.ExportInitialCheckpointProof(context.Background(), created.BookID, now)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(filepath.Join(t.TempDir(), "applicant.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	b, err := NewManager(store, initialProofOtherRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	return b, created.BookID, wire, now
}

func TestPrepareOperationalJoinPersistsExactOwnKeysAndPublicRecords(t *testing.T) {
	b, book, proof, now := operationalPrepareFixture(t)
	ctx := context.Background()
	preview, err := b.PrepareOperationalJoin(ctx, 0, book, "members", proof, Profile{DisplayName: "Applicant node"}, 120, 600, now, true)
	if err != nil || preview.Request != nil || !preview.DryRun {
		t.Fatal("preview", preview, err)
	}
	if list, err := b.JoinRequests(ctx, now); err != nil || len(list.Requests) != 0 {
		t.Fatal("preview persisted public/private preparation")
	}
	prepared, err := b.PrepareOperationalJoin(ctx, 0, book, "members", proof, Profile{DisplayName: "Applicant node"}, 120, 600, now, false)
	if err != nil || prepared.Request == nil || prepared.Request.Version != enrollment.OperationalJoinVersion {
		t.Fatal(prepared, err)
	}
	wire, _ := base64.RawURLEncoding.DecodeString(prepared.Request.WireBase64URL)
	join, err := enrollment.VerifyJoin(wire, addressbook.BookID(book), b.root.NodeID(), now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	records, ok := join.OperationalRecords()
	if !ok {
		t.Fatal("v2 has no signed local records")
	}
	reopened, _ := NewManager(b.store, b.root)
	if err := reopened.locked(ctx, func() error {
		current, err := reopened.loadLocked(true)
		if err != nil {
			return err
		}
		pending := current.JoinRequests[prepared.Request.RequestID]
		if pending.Operational == nil {
			return ErrIntegrity
		}
		op := pending.Operational
		keys, err := nodekeys.Verify(op.KeySet, nodekeys.VerificationContext{TrustedRoot: b.root.Public(), ExpectedBookID: book, ExpectedNodeID: b.root.NodeID(), Now: now})
		if err != nil {
			return err
		}
		if _, err = nodekeys.ImportFromSecretStore(op.Material, keys); err != nil {
			return err
		}
		var envelope struct {
			Payload json.RawMessage `json:"canonical_payload"`
		}
		if json.Unmarshal(records.KeySet, &envelope) != nil || !bytes.Equal(envelope.Payload, op.KeySet) {
			return ErrIntegrity
		}
		if len(current.Books) != 0 {
			return ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal("restart didn't keep matching private/public records", err)
	}
	if _, err := b.CancelJoin(ctx, 1, prepared.Request.RequestID, now, false); err != nil {
		t.Fatal(err)
	}
	if err := reopened.locked(ctx, func() error {
		current, err := reopened.loadLocked(true)
		if err != nil {
			return err
		}
		pending := current.JoinRequests[prepared.Request.RequestID]
		if !pending.Canceled || len(pending.Material) != 0 || len(pending.Operational.Material) != 0 {
			return ErrIntegrity
		}
		return nil
	}); err != nil {
		t.Fatal("cancel retained either operational or enrollment private material", err)
	}
}

func TestOperationalPreparationChecksPolicyBookAndPrivateMaterial(t *testing.T) {
	b, book, proof, now := operationalPrepareFixture(t)
	ctx := context.Background()
	for _, durations := range [][2]int64{{120, 60}, {601, 1200}, {120, 3601}} {
		if _, err := b.PrepareOperationalJoin(ctx, 0, book, "members", proof, Profile{DisplayName: "Applicant"}, durations[0], durations[1], now, false); err == nil {
			t.Fatal("request exceeded validated book/key policy", durations)
		}
	}
	if _, err := b.PrepareOperationalJoin(ctx, 0, book, "members", proof, Profile{DisplayName: "Applicant"}, 120, 600, now.Add(time.Hour), false); err == nil {
		t.Fatal("stale first-contact proof accepted")
	}
	prepared, err := b.PrepareOperationalJoin(ctx, 0, book, "members", proof, Profile{DisplayName: "Applicant"}, 120, 600, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.locked(ctx, func() error {
		current, err := b.loadLocked(true)
		if err != nil {
			return err
		}
		pending := current.JoinRequests[prepared.Request.RequestID]
		copy := *pending.Operational
		copy.Material = []byte(`{}`)
		pending.Operational = &copy
		current.JoinRequests[prepared.Request.RequestID] = pending
		if b.validateInventory(current) == nil {
			return errors.New("mismatched operational material accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
