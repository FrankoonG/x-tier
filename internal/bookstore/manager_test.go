package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var bookTestNow = time.Unix(1800000000, 0).UTC()

func bookTestRoot(t *testing.T) *identity.Identity {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root
}
func bookTestOptions() CreateOptions {
	return CreateOptions{Name: "Local laboratory", Governance: GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, MaxFutureSkewSeconds: 0, KeyLifetimeSeconds: 3600, Profile: Profile{DisplayName: "Local node"}}
}
func bookTestManager(t *testing.T) (*Manager, *statestore.Store) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	manager, err := NewManager(store, bookTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	return manager, store
}
func createTestBook(t *testing.T, manager *Manager) MutationResult {
	t.Helper()
	result, err := manager.Create(context.Background(), 0, bookTestOptions(), bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func bookObjects() []statestore.Object {
	return []statestore.Object{statestore.BookInventory, statestore.BookInventoryFence, statestore.BookEnrollment, statestore.BookPending}
}

func TestBooksCreateRestartCASAndExpiryRecovery(t *testing.T) {
	manager, store := bookTestManager(t)
	ctx := context.Background()
	before, err := manager.List(ctx, bookTestNow)
	if err != nil || before.Revision != 0 || len(before.Books) != 0 {
		t.Fatal("uninitialized public read failed")
	}
	for _, object := range bookObjects() {
		if _, err := store.Read(object, MaxInventoryBytes+4096); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("read initialized storage")
		}
	}
	preview, err := manager.Create(ctx, 0, bookTestOptions(), bookTestNow, true)
	if err != nil || !preview.WouldCreate || preview.BookID != "" || preview.Book != nil || preview.AfterRevision != 1 {
		t.Fatal("dry run generated or published book identity")
	}
	for _, object := range bookObjects() {
		if _, err := store.Read(object, MaxInventoryBytes+4096); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("dry run wrote private state")
		}
	}
	created := createTestBook(t, manager)
	if created.BeforeRevision != 0 || created.AfterRevision != 1 || created.RevisionScope != RevisionScope || created.Book == nil || len(created.Book.Heads) != 2 || created.Book.RecordRevision != 2 {
		t.Fatal("create did not commit both signed initial streams")
	}
	if _, err := store.ReadConfig(4096); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("book operation changed ordinary configuration")
	}
	path := store.ConfigPath()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	fresh, err := NewManager(reopened, manager.root)
	if err != nil {
		t.Fatal(err)
	}
	view, err := fresh.Show(ctx, created.BookID, bookTestNow)
	if err != nil || view.KeyEpoch != 1 || view.Profile.DisplayName != "Local node" {
		t.Fatal("restart lost local book")
	}
	if _, err := fresh.PublishProfile(ctx, 0, created.BookID, Profile{DisplayName: "stale"}, bookTestNow, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("book CAS accepted stale config revision")
	}
	updated, err := fresh.PublishProfile(ctx, 1, created.BookID, Profile{DisplayName: "Renamed node"}, bookTestNow.Add(time.Second), false)
	if err != nil || updated.AfterRevision != 2 {
		t.Fatal("profile transaction failed")
	}
	stale, err := fresh.Show(ctx, created.BookID, bookTestNow.Add(2*time.Hour))
	if err != nil || !stale.KeySetStale || !stale.Heads[0].Stale || !stale.Heads[1].Stale {
		t.Fatal("expired facts became unreadable or falsely fresh")
	}
	if _, err := fresh.PublishProfile(ctx, 2, created.BookID, Profile{DisplayName: "expired signer"}, bookTestNow.Add(2*time.Hour), false); !errors.Is(err, nodekeys.ErrExpired) {
		t.Fatal("expired operational key published a profile")
	}
	rotated, err := fresh.RotateKeys(ctx, 2, created.BookID, 3600, bookTestNow.Add(2*time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Book.KeyEpoch != 2 || rotated.Book.KeySetStale || rotated.Book.Profile.DisplayName != "Renamed node" || rotated.AfterRevision != 3 {
		t.Fatal("root rotation failed to recover an expired operational generation")
	}
	for _, head := range rotated.Book.Heads {
		if head.KeyEpoch != 2 || head.Stale || head.Sequence != 1 {
			t.Fatal("rotation did not atomically republish both current heads")
		}
	}
}

func TestBookPolicyRequiresExplicitSupportedValues(t *testing.T) {
	manager, _ := bookTestManager(t)
	for _, change := range []func(*CreateOptions){func(o *CreateOptions) { o.Governance = "" }, func(o *CreateOptions) { o.Governance = "k-of-n" }, func(o *CreateOptions) { o.CheckpointMaxAgeSeconds = 0 }, func(o *CreateOptions) { o.MaxRecordLifetimeSeconds = 0 }, func(o *CreateOptions) { o.KeyLifetimeSeconds = 0 }, func(o *CreateOptions) { o.MaxFutureSkewSeconds = 301 }} {
		options := bookTestOptions()
		change(&options)
		if _, err := manager.Create(context.Background(), 0, options, bookTestNow, false); !errors.Is(err, ErrInvalid) {
			t.Fatal("implicit or unsupported policy accepted")
		}
	}
}

func TestBookConcurrentManagersHaveOneCASWinner(t *testing.T) {
	first, store := bookTestManager(t)
	created := createTestBook(t, first)
	secondStore, err := statestore.Open(store.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	defer secondStore.Close()
	second, err := NewManager(secondStore, first.root)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var wait sync.WaitGroup
	for index, manager := range []*Manager{first, second} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := manager.PublishProfile(context.Background(), 1, created.BookID, Profile{DisplayName: fmt.Sprintf("writer-%d", index)}, bookTestNow, false)
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	applied, conflicts := 0, 0
	for err := range results {
		if err == nil {
			applied++
		} else if errors.Is(err, ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if applied != 1 || conflicts != 1 {
		t.Fatal("concurrent local writers did not serialize one independent inventory CAS")
	}
	view, err := first.List(context.Background(), bookTestNow)
	if err != nil || view.Revision != 2 {
		t.Fatal("concurrent commit left inconsistent fence")
	}
}

func TestBookJournalCommitFaultsRecoverOnlyFencedCandidate(t *testing.T) {
	for _, stage := range []string{"before-journal", "after-journal", "after-fence", "after-data"} {
		t.Run(stage, func(t *testing.T) {
			manager, store := bookTestManager(t)
			created := createTestBook(t, manager)
			crash := errors.New("injected storage boundary")
			manager.fault = func(point string) error {
				if point == stage {
					return crash
				}
				return nil
			}
			_, err := manager.PublishProfile(context.Background(), 1, created.BookID, Profile{DisplayName: "candidate"}, bookTestNow, false)
			if err == nil {
				t.Fatal("fault returned clean success")
			}
			if (stage == "after-fence" || stage == "after-data") && !errors.Is(err, configstore.ErrCommitOutcomeUnknown) {
				t.Fatal("advanced-fence failure was not indeterminate")
			}
			fresh, err := NewManager(store, manager.root)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "after-fence" {
				if _, err := fresh.PublishProfile(context.Background(), 1, created.BookID, Profile{DisplayName: "preview"}, bookTestNow, true); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("dry run wrote the pending secret inventory")
				}
			}
			view, err := fresh.Show(context.Background(), created.BookID, bookTestNow)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "before-journal" || stage == "after-journal" {
				if view.InventoryRevision != 1 || view.Profile.DisplayName != "Local node" {
					t.Fatal("unfenced journal advanced authority")
				}
			} else if view.InventoryRevision != 2 || view.Profile.DisplayName != "candidate" {
				t.Fatal("fenced candidate did not recover exactly")
			}
		})
	}
}

func TestBooksFailClosedOnMissingRollbackCorruptOrForeignObjects(t *testing.T) {
	for _, scenario := range []string{"missing-data", "missing-fence", "missing-enrollment", "rollback-data", "corrupt-journal-after-fence", "foreign-store"} {
		t.Run(scenario, func(t *testing.T) {
			manager, store := bookTestManager(t)
			created := createTestBook(t, manager)
			old, err := store.Read(statestore.BookInventory, MaxInventoryBytes)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "foreign-store" {
				other, otherStore := bookTestManager(t)
				if store.ConfigKey() != otherStore.ConfigKey() || manager.storeID == other.storeID {
					t.Fatal("fixture does not compare identical filenames and distinct stores")
				}
				for _, object := range bookObjects() {
					raw, err := store.Read(object, MaxInventoryBytes+4096)
					if err != nil {
						t.Fatal(err)
					}
					if err := otherStore.Replace(object, raw); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := other.List(context.Background(), bookTestNow); !errors.Is(err, ErrIntegrity) {
					t.Fatal("same filename and root accepted copied foreign store objects")
				}
				return
			}
			if scenario == "corrupt-journal-after-fence" {
				manager.fault = func(stage string) error {
					if stage == "after-fence" {
						return errors.New("crash")
					}
					return nil
				}
			}
			if _, err := manager.PublishProfile(context.Background(), 1, created.BookID, Profile{DisplayName: "new"}, bookTestNow, false); err != nil && scenario != "corrupt-journal-after-fence" {
				t.Fatal(err)
			}
			switch scenario {
			case "missing-data", "missing-fence", "missing-enrollment":
				object := statestore.BookInventory
				if scenario == "missing-fence" {
					object = statestore.BookInventoryFence
				}
				if scenario == "missing-enrollment" {
					object = statestore.BookEnrollment
				}
				path, _ := store.DiagnosticPath(object)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "rollback-data":
				if _, err := manager.PublishProfile(context.Background(), 2, created.BookID, Profile{DisplayName: "newer"}, bookTestNow, false); err != nil {
					t.Fatal(err)
				}
				if err := store.Replace(statestore.BookInventory, old); err != nil {
					t.Fatal(err)
				}
			case "corrupt-journal-after-fence":
				if err := store.Replace(statestore.BookPending, []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
			}
			fresh, err := NewManager(store, manager.root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.List(context.Background(), bookTestNow); !errors.Is(err, ErrIntegrity) {
				t.Fatal("damaged initialized state reopened as genesis or trusted a wrong journal")
			}
		})
	}
}

func TestBookPublicViewsAndExactExportExcludePrivateMaterial(t *testing.T) {
	manager, store := bookTestManager(t)
	created := createTestBook(t, manager)
	var private inventory
	raw, err := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil || strictDecode(raw, &private) != nil {
		t.Fatal("cannot inspect fixture private inventory")
	}
	var secrets map[string]any
	if json.Unmarshal(private.Books[created.BookID].Material, &secrets) != nil {
		t.Fatal("invalid test private material")
	}
	export, err := manager.ExportPublic(context.Background(), created.BookID, bookTestNow)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip PublicExport
	if json.Unmarshal(pretty, &roundTrip) != nil {
		t.Fatal("public export did not roundtrip")
	}
	keyset, err := base64.RawURLEncoding.DecodeString(roundTrip.KeySetWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodekeys.Verify(keyset, nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: created.BookID, ExpectedNodeID: manager.root.NodeID(), Now: bookTestNow}); err != nil {
		t.Fatal("pretty CLI export changed the exact root-signed keyset")
	}
	for _, value := range []any{created, export, created.Book, manager, private, private.Books[created.BookID]} {
		formatted := fmt.Sprintf("%+v %#v", value, value)
		public, _ := json.Marshal(value)
		// The two unexported private wire types may be encoded only inside this
		// package's transaction implementation; they are not public Manager APIs.
		_, isPrivateInventory := value.(inventory)
		_, isPrivateEntry := value.(bookEntry)
		if isPrivateInventory || isPrivateEntry {
			public = nil
		}
		for _, key := range []string{"record_signing_seed", "node_session_seed", "exchange_private_key"} {
			secret := secrets[key].(string)
			if strings.Contains(formatted, secret) || bytes.Contains(public, []byte(secret)) {
				t.Fatal("public output or ordinary logging leaked operational private material")
			}
		}
	}
	if _, err := json.Marshal(manager); !errors.Is(err, ErrSecretExport) {
		t.Fatal("manager exposed full private state")
	}
	for _, record := range export.Records {
		wire, err := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		if err != nil || len(wire) == 0 {
			t.Fatal("missing exact signed record")
		}
	}
	if len(export.Records) != 2 {
		t.Fatal("export included anything other than the two local public streams")
	}
	var genesis SignedGenesis
	genesisWire, _ := base64.RawURLEncoding.DecodeString(export.GenesisWireBase64URL)
	if json.Unmarshal(genesisWire, &genesis) != nil || manager.validateGenesis(genesis) != nil {
		t.Fatal("exported genesis signature failed")
	}
}

func TestBookBootstrapResumesOnlyExactEmptyStoreBoundPrefix(t *testing.T) {
	for _, withFence := range []bool{false, true} {
		t.Run(fmt.Sprint(withFence), func(t *testing.T) {
			manager, store := bookTestManager(t)
			empty := manager.emptyInventory()
			raw, _ := json.Marshal(empty)
			if err := store.CreateExclusive(statestore.BookInventory, raw); err != nil {
				t.Fatal(err)
			}
			if withFence {
				fence, _ := json.Marshal(fenceFor(empty, raw))
				if err := store.CreateExclusive(statestore.BookInventoryFence, fence); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := manager.Create(context.Background(), 0, bookTestOptions(), bookTestNow, true); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("dry run repaired partial bootstrap")
			}
			if _, err := store.Read(statestore.BookEnrollment, 2048); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("preview created enrollment")
			}
			created := createTestBook(t, manager)
			if created.AfterRevision != 1 {
				t.Fatal("empty bootstrap did not resume safely")
			}
		})
	}
	for _, object := range []statestore.Object{statestore.BookInventory, statestore.BookPending} {
		t.Run(fmt.Sprint(object), func(t *testing.T) {
			original, originalStore := bookTestManager(t)
			createTestBook(t, original)
			data, err := originalStore.Read(object, MaxInventoryBytes+4096)
			if err != nil {
				t.Fatal(err)
			}
			manager, store := bookTestManager(t)
			if err := store.Replace(object, data); err != nil {
				t.Fatal(err)
			}
			if _, err := manager.Create(context.Background(), 0, bookTestOptions(), bookTestNow, false); !errors.Is(err, ErrIntegrity) {
				t.Fatal("orphan nonempty data/journal claimed a new local genesis")
			}
		})
	}
}

func TestBookPendingCannotAdvanceAnOldFenceAndRecoveryKeepsExactKeys(t *testing.T) {
	manager, store := bookTestManager(t)
	created := createTestBook(t, manager)
	manager.fault = func(stage string) error {
		if stage == "after-journal" {
			return errors.New("crash before fence")
		}
		return nil
	}
	if _, err := manager.RotateKeys(context.Background(), 1, created.BookID, 3600, bookTestNow, false); err == nil {
		t.Fatal("injected journal fault succeeded")
	}
	fresh, _ := NewManager(store, manager.root)
	view, err := fresh.Show(context.Background(), created.BookID, bookTestNow)
	if err != nil || view.KeyEpoch != 1 || view.InventoryRevision != 1 {
		t.Fatal("unfenced new keyset became authoritative")
	}
	fresh.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("crash after fence")
		}
		return nil
	}
	if _, err := fresh.RotateKeys(context.Background(), 1, created.BookID, 3600, bookTestNow, false); !errors.Is(err, addressbook.ErrCommitUnknown) {
		t.Fatal("advanced-fence fault was not indeterminate")
	}
	journalData, err := store.Read(statestore.BookPending, MaxInventoryBytes+4096)
	if err != nil {
		t.Fatal(err)
	}
	var pending pendingJournal
	if strictDecode(journalData, &pending) != nil {
		t.Fatal("bad pending fixture")
	}
	restarted, _ := NewManager(store, manager.root)
	view, err = restarted.Show(context.Background(), created.BookID, bookTestNow)
	if err != nil || view.KeyEpoch != 2 || view.InventoryRevision != 2 {
		t.Fatal("fenced key rotation did not recover")
	}
	actual, err := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil || !bytes.Equal(actual, pending.Candidate) {
		t.Fatal("recovery regenerated private keys instead of publishing the exact fenced candidate")
	}
}

func TestBookForkMetadataPersistsWithoutClearingQuarantine(t *testing.T) {
	manager, _ := bookTestManager(t)
	created := createTestBook(t, manager)
	ctx := context.Background()
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry := current.Books[created.BookID]
		verified, err := manager.verifiedKeys(entry, bookTestNow)
		if err != nil {
			return err
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, verified)
		if err != nil {
			return err
		}
		empty, err := addressbook.NewState(addressbook.BookID(created.BookID))
		if err != nil {
			return err
		}
		contradictory := entry
		contradictory.Profile = Profile{DisplayName: "contradictory signed name"}
		signed, err := manager.signRecord(contradictory, verified, empty, addressbook.NodeProfile, material, bookTestNow)
		if err != nil {
			return err
		}
		transaction := &lockedTransactionStore{manager: manager, current: current, bookID: created.BookID, profile: entry.Profile}
		result, err := addressbook.Ingest(ctx, transaction, manager.recordAuthority(entry, verified, addressbook.NodeProfile), recordValidator(contradictory), signed.Bytes(), bookTestNow, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return err
		}
		if result.Outcome != addressbook.ForkDetected {
			t.Fatal("valid contradictory signature did not create fork evidence")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := manager.Show(ctx, created.BookID, bookTestNow)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Heads[1].Fork || !view.Heads[1].Quarantined || len(view.Heads[1].ForkEvidenceSHA256) != 2 || view.Profile.DisplayName != "Local node" {
		t.Fatal("public fork metadata lost the original head or quarantine")
	}
	if _, err := manager.ExportPublic(ctx, created.BookID, bookTestNow); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("normal public export omitted a locally known fork and exported an isolated head")
	}
	if _, err := manager.PublishProfile(ctx, 2, created.BookID, Profile{DisplayName: "overwrite"}, bookTestNow, false); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("publish cleared a fork without recovery authority")
	}
}
