package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// This pending private state belongs only to the applicant. Its public records
// are root-bound into Join v2; no server can supply replacement private keys.
type operationalPreparation struct {
	Proof        []byte               `json:"initial_proof"`
	KeySet       json.RawMessage      `json:"key_set"`
	KeySetDigest string               `json:"key_set_digest"`
	Material     json.RawMessage      `json:"material,omitempty"`
	Snapshot     addressbook.Snapshot `json:"local_snapshot"`
	Profile      Profile              `json:"profile"`
}

func (operationalPreparation) String() string   { return "[REDACTED pending operational material]" }
func (operationalPreparation) GoString() string { return "[REDACTED pending operational material]" }

func (manager *Manager) validateOperationalPreparation(entry joinEntry, join enrollment.VerifiedJoin) error {
	if join.Version() == enrollment.Version {
		if entry.Operational != nil {
			return ErrIntegrity
		}
		return nil
	}
	p := entry.Operational
	if join.Version() != enrollment.OperationalJoinVersion || p == nil || len(p.Material) > 4096 || !validName(p.Profile.DisplayName) {
		return ErrIntegrity
	}
	records, ok := join.OperationalRecords()
	if !ok {
		return ErrIntegrity
	}
	verified, err := VerifyInitialCheckpointProof(context.Background(), entry.BookID, p.Proof, time.Unix(int64(entry.IssuedAt), 0))
	if err != nil {
		return ErrIntegrity
	}
	var proof InitialCheckpointProof
	if json.Unmarshal(p.Proof, &proof) != nil {
		return ErrIntegrity
	}
	keys, err := nodekeys.Verify(p.KeySet, nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: entry.BookID, ExpectedNodeID: manager.root.NodeID(), Now: time.Unix(int64(entry.IssuedAt), 0)})
	if err != nil || keys.Public().Epoch != 1 || keys.Digest() != p.KeySetDigest {
		return ErrIntegrity
	}
	state, err := addressbook.RestoreSnapshot(p.Snapshot, limitsFor(proof.Genesis.Genesis.Policy))
	if err != nil || state.BookID() != verified.BookID() || state.Len() != 2 {
		return ErrIntegrity
	}
	for _, item := range []struct {
		kind addressbook.Kind
		raw  []byte
	}{{addressbook.NodeKeySet, records.KeySet}, {addressbook.NodeProfile, records.Profile}} {
		stream, _ := addressbook.StreamID(state.BookID(), item.kind, manager.root.NodeID().String(), "")
		wire, ok := state.HeadWire(stream)
		if !ok || !bytes.Equal(wire, item.raw) {
			return ErrIntegrity
		}
		view, ok := state.Lookup(stream, time.Unix(int64(entry.IssuedAt), 0))
		if !ok || view.Quarantined || view.Tombstone {
			return ErrIntegrity
		}
		if item.kind == addressbook.NodeKeySet {
			if !bytes.Equal(view.Payload, p.KeySet) {
				return ErrIntegrity
			}
		} else {
			profile, _ := canonicalPublic(p.Profile)
			if !bytes.Equal(view.Payload, profile) {
				return ErrIntegrity
			}
		}
	}
	if entry.Canceled || entry.Completed != nil {
		if len(p.Material) != 0 {
			return ErrIntegrity
		}
		return nil
	}
	if _, err = nodekeys.ImportFromSecretStore(p.Material, keys); err != nil {
		return ErrIntegrity
	}
	return nil
}

// PrepareOperationalJoin requires the verified initial policy, explicit local
// profile and key lifetime. It does not guess remote limits from a bare BookID
// and does not install a trusted foreign book before its membership proof.
func (manager *Manager) PrepareOperationalJoin(ctx context.Context, expected int64, book, group string, proofWire []byte, profile Profile, lifetime, keyLifetime int64, now time.Time, dryRun bool) (JoinRequestResult, error) {
	started := time.Now()
	if !validTime(now) || !validDigest(book) || !validName(profile.DisplayName) || lifetime < 1 || lifetime > 86400 || keyLifetime < lifetime || keyLifetime > maxPolicySeconds {
		return JoinRequestResult{}, ErrInvalid
	}
	verifiedProof, err := VerifyInitialCheckpointProof(ctx, book, proofWire, now)
	if err != nil {
		return JoinRequestResult{}, err
	}
	if _, known := verifiedProof.KeySet(manager.root.NodeID()); known {
		return JoinRequestResult{}, ErrInvalid
	}
	var proof InitialCheckpointProof
	if json.Unmarshal(proofWire, &proof) != nil {
		return JoinRequestResult{}, ErrInvalid
	}
	policy := proof.Genesis.Genesis.Policy
	if keyLifetime > policy.KeyLifetimeSeconds || lifetime > policy.MaxRecordLifetimeSeconds {
		return JoinRequestResult{}, ErrInvalid
	}
	var result JoinRequestResult
	err = manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		if len(current.JoinRequests) >= MaxJoinRequests {
			return ErrLimit
		}
		if _, known := current.Books[book]; known {
			return ErrInvalid
		}
		material, signed, err := nodekeys.Generate(manager.root, nodekeys.GenerationOptions{BookID: book, Epoch: 1, NotBefore: now, NotAfter: now.Add(time.Duration(keyLifetime) * time.Second)})
		if err != nil {
			return err
		}
		keys, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: book, ExpectedNodeID: manager.root.NodeID(), Now: now})
		if err != nil {
			return err
		}
		secret, err := material.ExportForSecretStore()
		if err != nil {
			return err
		}
		defer clear(secret)
		local := bookEntry{Genesis: proof.Genesis, KeySet: signed.Bytes(), KeyEpoch: 1, KeySetDigest: signed.Digest(), Material: secret, Profile: profile}
		local.Snapshot, err = manager.initializeRecords(ctx, local, keys, material, nil, now)
		if err != nil {
			return err
		}
		state, err := addressbook.RestoreSnapshot(local.Snapshot, limitsFor(policy))
		if err != nil {
			return err
		}
		keyStream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeKeySet, manager.root.NodeID().String(), "")
		profileStream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeProfile, manager.root.NodeID().String(), "")
		keyWire, _ := state.HeadWire(keyStream)
		profileWire, _ := state.HeadWire(profileStream)
		join, private, err := enrollment.NewOperationalJoin(manager.root, addressbook.BookID(book), group, enrollment.OperationalRecords{KeySet: keyWire, Profile: profileWire}, now, now.Add(time.Duration(lifetime)*time.Second), enrollmentLimits())
		if err != nil {
			return err
		}
		defer private.Destroy()
		privateWire, err := private.ExportForSecretStore()
		if err != nil {
			return err
		}
		defer clear(privateWire)
		entry := joinEntry{BookID: book, IssuedAt: uint64(now.Unix()), Wire: join.Bytes(), Material: privateWire, Operational: &operationalPreparation{Proof: bytes.Clone(proofWire), KeySet: local.KeySet, KeySetDigest: local.KeySetDigest, Material: secret, Snapshot: local.Snapshot, Profile: profile}}
		id := join.Body().RequestID
		if _, exists := current.JoinRequests[id]; exists {
			return ErrIntegrity
		}
		next := advancedInventory(current)
		next.JoinRequests[id] = entry
		if err = manager.validateInventory(next); err != nil {
			return err
		}
		candidate, err := json.Marshal(next)
		if err != nil || len(candidate) > MaxInventoryBytes {
			return ErrLimit
		}
		result = JoinRequestResult{Action: "prepare-operational-join", BeforeRevision: current.Revision, AfterRevision: next.Revision, RevisionScope: RevisionScope, DryRun: dryRun, Changed: true, BookID: book, Group: group}
		if dryRun {
			return nil
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if _, err = VerifyInitialCheckpointProof(ctx, book, proofWire, now.Add(time.Since(started))); err != nil {
			return err
		}
		if err = manager.commitLocked(current, next); err != nil {
			return err
		}
		view, err := manager.joinView(entry, now)
		if err != nil {
			return commitUnknown(err)
		}
		result.Request = &view
		return nil
	})
	if err != nil {
		return JoinRequestResult{}, err
	}
	return result, nil
}
