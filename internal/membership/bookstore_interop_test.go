package membership_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestBookstoreExportKeysetRecordAppliesWithoutReencoding(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1800000000, 0).UTC()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	created, err := manager.Create(ctx, 0, bookstore.CreateOptions{Name: "Membership interoperability", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Synthetic local node"}}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := manager.ExportPublic(ctx, created.BookID, now)
	if err != nil {
		t.Fatal(err)
	}
	book := addressbook.BookID(exported.BookID)
	// The existing protected local manager established Genesis/BookID. The
	// caller explicitly selects and pins the foundation policy; no competing
	// Genesis codec, network trust discovery or default policy is introduced.
	admin := membership.Authority{Identity: root.Public(), KeyID: "governance-root", Generation: 1, NotBefore: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix())}
	policy := membership.Policy{Version: membership.Version, BookID: book, Epoch: 1, Admin: admin, Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}}
	digest, err := membership.PolicyCommitment(policy)
	if err != nil {
		t.Fatal(err)
	}
	r := addressbook.DefaultLimits()
	r.MaxRecordLifetime = 10 * time.Minute
	r.MaxSequenceAdvance = 1
	parameters := membership.Parameters{Records: r, MaxCheckpointAge: 5 * time.Minute, MaxCheckpointLifetime: 5 * time.Minute, MaxGrantLifetime: 10 * time.Minute, MaxSessionLifetime: time.Minute, MaxControlHeads: 128, MaxRevocations: 128, MaxDependencies: 256, RevocationSLA: map[membership.Action]membership.SLA{}, ExpirySLA: map[membership.Action]membership.SLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		parameters.RevocationSLA[action] = membership.SLA{Immediate: true}
		parameters.ExpirySLA[action] = membership.SLA{Immediate: true}
	}
	state, err := membership.New(membership.GenesisAnchor{BookID: book, Admin: admin, PolicyCommitment: digest}, parameters)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := addressbook.NewIdentitySigner(root)
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(book, addressbook.BookPolicy, string(book), "")
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: book, Kind: addressbook.BookPolicy, LogicalOwner: string(book), SignerNodeID: root.NodeID().String(), SignerKeyID: admin.KeyID, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(10 * time.Minute).Unix())}
	policyRecord, err := membership.Sign(h, policy, signer, parameters)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = membership.Apply(ctx, state, policyRecord.Bytes(), now)
	if err != nil {
		t.Fatal(err)
	}
	applyExport := func(value bookstore.PublicExport, at time.Time, wantEpoch uint64) {
		t.Helper()
		rawKeyset, err := base64.RawURLEncoding.DecodeString(value.KeySetWireBase64URL)
		if err != nil {
			t.Fatal(err)
		}
		var record bookstore.PublicRecordExport
		for _, candidate := range value.Records {
			if candidate.Kind == addressbook.NodeKeySet {
				record = candidate
				break
			}
		}
		wire, err := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		if err != nil || len(wire) == 0 {
			t.Fatal("missing keyset record", err)
		}
		var envelope struct {
			addressbook.Header
			Payload json.RawMessage `json:"canonical_payload"`
		}
		if json.Unmarshal(wire, &envelope) != nil || !bytes.Equal(envelope.Payload, rawKeyset) {
			t.Fatal("bookstore payload changed shape")
		}
		payload, err := membership.NewKeySetPayload(rawKeyset)
		if err != nil {
			t.Fatal(err)
		}
		reproduced, err := membership.Sign(envelope.Header, payload, signer, parameters)
		if err != nil || !bytes.Equal(reproduced.Bytes(), wire) {
			t.Fatal("membership signer reencoded the existing keyset schema", err)
		}
		next, _, err := membership.Apply(ctx, state, wire, at)
		if err != nil {
			t.Fatal("bookstore exported keyset rejected by membership", err)
		}
		state = next
		keys, known := state.KeySet(root.NodeID())
		head, exists := state.Head(addressbook.NodeKeySet, root.NodeID().String(), "")
		if !known || !exists || keys.Public().Epoch != wantEpoch || head.Digest != record.Digest || !bytes.Equal(keys.Bytes(), rawKeyset) {
			t.Fatal("accepted keyset/record changed across packages")
		}
	}
	applyExport(exported, now, 1)
	rotated, err := manager.RotateKeys(ctx, created.AfterRevision, created.BookID, 3600, now.Add(time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	exported, err = manager.ExportPublic(ctx, rotated.BookID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	applyExport(exported, now.Add(time.Minute), 2)
}
