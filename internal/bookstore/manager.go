package bookstore

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

var _ API = (*Manager)(nil)

func (manager *Manager) locked(ctx context.Context, fn func() error) error {
	if manager == nil || manager.store == nil || manager.root == nil || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return configstore.WithStoreLock(manager.store, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn()
	})
}

func (manager *Manager) List(ctx context.Context, now time.Time) (InventoryView, error) {
	var result InventoryView
	if !validTime(now) {
		return result, ErrInvalid
	}
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		result = InventoryView{Revision: current.Revision, RevisionScope: RevisionScope, Books: []BookView{}}
		ids := make([]string, 0, len(current.Books))
		for id := range current.Books {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			view, err := manager.publicView(current, current.Books[id], now)
			if err != nil {
				return err
			}
			result.Books = append(result.Books, view)
		}
		return nil
	})
	if err != nil {
		return InventoryView{}, err
	}
	return result, nil
}
func (manager *Manager) Show(ctx context.Context, id string, now time.Time) (BookView, error) {
	if !validDigest(id) || !validTime(now) {
		return BookView{}, ErrInvalid
	}
	var result BookView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, exists := current.Books[id]
		if !exists {
			return ErrUnknownBook
		}
		result, err = manager.publicView(current, entry, now)
		return err
	})
	if err != nil {
		return BookView{}, err
	}
	return result, nil
}

func (manager *Manager) ExportPublic(ctx context.Context, id string, now time.Time) (PublicExport, error) {
	if !validDigest(id) || !validTime(now) {
		return PublicExport{}, ErrInvalid
	}
	var result PublicExport
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, found := current.Books[id]
		if !found {
			return ErrUnknownBook
		}
		if entry.Governance != nil {
			governance, err := restoreGovernance(entry)
			if err != nil {
				return err
			}
			if governance.HasQuarantine() {
				return addressbook.ErrQuarantined
			}
		}
		state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return ErrIntegrity
		}
		genesis, err := canonicalPublic(entry.Genesis)
		if err != nil {
			return err
		}
		result = PublicExport{Version: 1, BookID: id, InventoryRevision: current.Revision, RevisionScope: RevisionScope, GenesisWireBase64URL: base64.RawURLEncoding.EncodeToString(genesis), KeySetWireBase64URL: base64.RawURLEncoding.EncodeToString(entry.KeySet), Records: []PublicRecordExport{}}
		for _, kind := range []addressbook.Kind{addressbook.NodeKeySet, addressbook.NodeProfile} {
			stream, _ := addressbook.StreamID(state.BookID(), kind, manager.root.NodeID().String(), "")
			head, found := state.Lookup(stream, now)
			if !found {
				return ErrIntegrity
			}
			if head.Quarantined {
				// This ordinary bundle has no fork-evidence channel. Emitting one
				// branch alone would conceal a locally verified conflict.
				return addressbook.ErrQuarantined
			}
			wire, found := state.HeadWire(stream)
			if !found {
				return ErrIntegrity
			}
			result.Records = append(result.Records, PublicRecordExport{Kind: kind, Digest: head.Digest, WireBase64URL: base64.RawURLEncoding.EncodeToString(wire)})
		}
		return nil
	})
	if err != nil {
		return PublicExport{}, err
	}
	return result, nil
}

func mutationResult(action string, current inventory, dryRun bool) MutationResult {
	return MutationResult{Action: action, BeforeRevision: current.Revision, AfterRevision: current.Revision + 1, RevisionScope: RevisionScope, DryRun: dryRun, Changed: true}
}
func checkRevision(current inventory, expected int64) error {
	if expected < 0 || current.Revision != expected {
		return ErrRevisionConflict
	}
	if current.Revision >= 1<<53-1 {
		return ErrLimit
	}
	return nil
}

func (manager *Manager) Create(ctx context.Context, expected int64, options CreateOptions, now time.Time, dryRun bool) (MutationResult, error) {
	if !validTime(now) || !validName(options.Name) || !validName(options.Profile.DisplayName) || !validPolicy(policyFrom(options)) {
		return MutationResult{}, ErrInvalid
	}
	var result MutationResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		if len(current.Books) >= MaxBooks {
			return ErrLimit
		}
		result = mutationResult("create", current, dryRun)
		result.WouldCreate = true
		profile := options.Profile
		result.ProposedProfile = &profile
		if dryRun {
			return nil
		}
		genesis, err := manager.createGenesis(options, now)
		if err != nil {
			return err
		}
		id := genesis.Genesis.BookID
		if _, exists := current.Books[id]; exists {
			return ErrIntegrity
		}
		material, signed, err := nodekeys.Generate(manager.root, nodekeys.GenerationOptions{BookID: id, Epoch: 1, NotBefore: now, NotAfter: now.Add(time.Duration(options.KeyLifetimeSeconds) * time.Second)})
		if err != nil {
			return err
		}
		secret, err := material.ExportForSecretStore()
		if err != nil {
			return err
		}
		defer clear(secret)
		entry := bookEntry{Genesis: genesis, KeySet: signed.Bytes(), KeyEpoch: 1, KeySetDigest: signed.Digest(), Material: secret, Profile: options.Profile}
		verified, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: id, ExpectedNodeID: manager.root.NodeID(), Now: now})
		if err != nil {
			return err
		}
		entry.Snapshot, err = manager.initializeRecords(ctx, entry, verified, material, nil, now)
		if err != nil {
			return err
		}
		next := advancedInventory(current)
		next.Books[id] = entry
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := manager.commitLocked(current, next); err != nil {
			return err
		}
		view, err := manager.publicView(next, entry, now)
		if err != nil {
			return commitUnknown(err)
		}
		result.BookID = id
		result.Book = &view
		result.WouldCreate = false
		return nil
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

func (manager *Manager) PublishProfile(ctx context.Context, expected int64, id string, profile Profile, now time.Time, dryRun bool) (MutationResult, error) {
	if !validDigest(id) || !validName(profile.DisplayName) || !validTime(now) {
		return MutationResult{}, ErrInvalid
	}
	var result MutationResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		entry, exists := current.Books[id]
		if !exists {
			return ErrUnknownBook
		}
		verified, err := manager.verifiedKeys(entry, now)
		if err != nil {
			return err
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, verified)
		if err != nil {
			return err
		}
		state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		entry.Profile = profile
		signed, err := manager.signRecord(entry, verified, state, addressbook.NodeProfile, material, now)
		if err != nil {
			return err
		}
		result = mutationResult("publish-profile", current, dryRun)
		result.BookID = id
		result.ProposedProfile = &profile
		if dryRun {
			_, _, err = addressbook.Apply(ctx, state, signed.Bytes(), manager.recordAuthority(entry, verified, addressbook.NodeProfile), recordValidator(entry), now, limitsFor(entry.Genesis.Genesis.Policy))
			return err
		}
		transaction := &lockedTransactionStore{manager: manager, current: current, bookID: id, profile: profile}
		if _, err := addressbook.Ingest(ctx, transaction, manager.recordAuthority(entry, verified, addressbook.NodeProfile), recordValidator(entry), signed.Bytes(), now, limitsFor(entry.Genesis.Genesis.Policy)); err != nil {
			return err
		}
		view, err := manager.publicView(transaction.committed, transaction.committed.Books[id], now)
		if err != nil {
			return commitUnknown(err)
		}
		result.Book = &view
		return nil
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

func (manager *Manager) RotateKeys(ctx context.Context, expected int64, id string, keyLifetimeSeconds int64, now time.Time, dryRun bool) (MutationResult, error) {
	if !validDigest(id) || !validTime(now) || keyLifetimeSeconds < 1 || keyLifetimeSeconds > maxPolicySeconds {
		return MutationResult{}, ErrInvalid
	}
	var result MutationResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		entry, exists := current.Books[id]
		if !exists {
			return ErrUnknownBook
		}
		if keyLifetimeSeconds > entry.Genesis.Genesis.Policy.KeyLifetimeSeconds || entry.KeyEpoch >= 1<<53-1 {
			return ErrInvalid
		}
		// This is root-authorized recovery/rotation. Historical operational
		// expiry does not invalidate the root or the durable predecessor head.
		state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		for _, kind := range []addressbook.Kind{addressbook.NodeKeySet, addressbook.NodeProfile} {
			stream, _ := addressbook.StreamID(state.BookID(), kind, manager.root.NodeID().String(), "")
			head, ok := state.Lookup(stream, now)
			if !ok || head.Quarantined {
				return addressbook.ErrQuarantined
			}
		}
		result = mutationResult("rotate-keys", current, dryRun)
		result.BookID = id
		result.ProposedKeyEpoch = entry.KeyEpoch + 1
		if dryRun {
			return nil
		}
		material, signed, err := nodekeys.Generate(manager.root, nodekeys.GenerationOptions{BookID: id, Epoch: entry.KeyEpoch + 1, PreviousDigest: entry.KeySetDigest, NotBefore: now, NotAfter: now.Add(time.Duration(keyLifetimeSeconds) * time.Second)})
		if err != nil {
			return err
		}
		verified, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: id, ExpectedNodeID: manager.root.NodeID(), AcceptedEpoch: entry.KeyEpoch, AcceptedDigest: entry.KeySetDigest, Now: now})
		if err != nil {
			return err
		}
		secret, err := material.ExportForSecretStore()
		if err != nil {
			return err
		}
		defer clear(secret)
		prior := entry.Snapshot
		entry.KeySet = signed.Bytes()
		entry.KeyEpoch++
		entry.KeySetDigest = signed.Digest()
		entry.Material = secret
		entry.Snapshot, err = manager.initializeRecords(ctx, entry, verified, material, &prior, now)
		if err != nil {
			return err
		}
		if err := syncGovernanceKeys(ctx, &entry, now); err != nil {
			return err
		}
		next := advancedInventory(current)
		next.Books[id] = entry
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := manager.commitLocked(current, next); err != nil {
			return err
		}
		view, err := manager.publicView(next, entry, now)
		if err != nil {
			return commitUnknown(err)
		}
		result.Book = &view
		return nil
	})
	if err != nil {
		return MutationResult{}, err
	}
	return result, nil
}

func (manager *Manager) publicView(value inventory, entry bookEntry, now time.Time) (BookView, error) {
	verified, err := manager.historicalKeys(entry)
	if err != nil {
		return BookView{}, ErrIntegrity
	}
	state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil {
		return BookView{}, ErrIntegrity
	}
	view := BookView{ID: entry.Genesis.Genesis.BookID, Name: entry.Genesis.Genesis.Name, InventoryRevision: value.Revision, RevisionScope: RevisionScope, Genesis: entry.Genesis, KeySet: append(json.RawMessage(nil), entry.KeySet...), KeyEpoch: entry.KeyEpoch, KeySetDigest: entry.KeySetDigest, KeySetExpiresAt: verified.Public().NotAfter, KeySetStale: verified.ValidAt(now) != nil, Profile: entry.Profile, RecordRevision: state.Revision(), Heads: []HeadView{}}
	for _, kind := range []addressbook.Kind{addressbook.NodeKeySet, addressbook.NodeProfile} {
		stream, _ := addressbook.StreamID(state.BookID(), kind, manager.root.NodeID().String(), "")
		head, found := state.Lookup(stream, now)
		if !found {
			return BookView{}, ErrIntegrity
		}
		public := HeadView{Kind: kind, StreamID: stream, Digest: head.Digest, KeyEpoch: head.Header.KeyEpoch, Sequence: head.Header.Sequence, IssuedAt: head.Header.IssuedAt, ValidUntil: head.Header.ValidUntil, Stale: head.Stale, Quarantined: head.Quarantined}
		if first, second, fork := state.ForkEvidence(stream); fork {
			public.Fork = true
			for _, wire := range [][]byte{first, second} {
				sum := sha256.Sum256(wire)
				public.ForkEvidenceSHA256 = append(public.ForkEvidenceSHA256, hex.EncodeToString(sum[:]))
			}
		}
		view.Heads = append(view.Heads, public)
	}
	return view, nil
}
