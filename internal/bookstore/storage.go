package bookstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type inventory struct {
	Version        uint32               `json:"version"`
	StoreKey       string               `json:"store_key"`
	StoreID        string               `json:"store_id"`
	RootNodeID     identity.NodeID      `json:"root_node_id"`
	Revision       int64                `json:"revision"`
	PreviousDigest string               `json:"previous_digest"`
	Books          map[string]bookEntry `json:"books"`
	JoinRequests   map[string]joinEntry `json:"join_requests,omitempty"`
}

func (inventory) String() string   { return "[REDACTED book inventory]" }
func (inventory) GoString() string { return "bookstore.inventory{[REDACTED]}" }

type bookEntry struct {
	Genesis          SignedGenesis          `json:"genesis"`
	KeySet           json.RawMessage        `json:"key_set"`
	KeyEpoch         uint64                 `json:"key_epoch"`
	KeySetDigest     string                 `json:"keyset_digest"`
	Material         json.RawMessage        `json:"material"`
	Snapshot         addressbook.Snapshot   `json:"snapshot"`
	Directory        *addressbook.Snapshot  `json:"directory,omitempty"`
	Profile          Profile                `json:"profile"`
	Governance       *governanceEntry       `json:"governance,omitempty"`
	Invites          map[string]inviteEntry `json:"invites,omitempty"`
	Admission        *admissionBinding      `json:"admission,omitempty"`
	AdmissionRenewal *admissionRenewal      `json:"admission_renewal,omitempty"`
}

func (bookEntry) String() string   { return "[REDACTED private book entry]" }
func (bookEntry) GoString() string { return "bookstore.bookEntry{[REDACTED]}" }

type inventoryFence struct {
	Version    uint32          `json:"version"`
	StoreKey   string          `json:"store_key"`
	StoreID    string          `json:"store_id"`
	RootNodeID identity.NodeID `json:"root_node_id"`
	Revision   int64           `json:"revision"`
	Digest     string          `json:"digest"`
}
type bookEnrollmentMarker struct {
	Version    uint32          `json:"version"`
	StoreKey   string          `json:"store_key"`
	StoreID    string          `json:"store_id"`
	RootNodeID identity.NodeID `json:"root_node_id"`
}
type pendingJournal struct {
	Version   uint32          `json:"version"`
	From      inventoryFence  `json:"from"`
	To        inventoryFence  `json:"to"`
	Candidate json.RawMessage `json:"candidate"`
}

func (pendingJournal) String() string   { return "[REDACTED private book journal]" }
func (pendingJournal) GoString() string { return "bookstore.pendingJournal{[REDACTED]}" }

func (manager *Manager) emptyInventory() inventory {
	return inventory{Version: 1, StoreKey: manager.store.ConfigKey(), StoreID: manager.storeID, RootNodeID: manager.root.NodeID(), Books: map[string]bookEntry{}}
}
func (manager *Manager) enrollment() bookEnrollmentMarker {
	return bookEnrollmentMarker{Version: 1, StoreKey: manager.store.ConfigKey(), StoreID: manager.storeID, RootNodeID: manager.root.NodeID()}
}
func inventoryDigest(raw []byte) string {
	sum := sha256.Sum256(append([]byte("xtier/books-inventory/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func fenceFor(value inventory, raw []byte) inventoryFence {
	return inventoryFence{Version: 1, StoreKey: value.StoreKey, StoreID: value.StoreID, RootNodeID: value.RootNodeID, Revision: value.Revision, Digest: inventoryDigest(raw)}
}
func (manager *Manager) validFence(fence inventoryFence) bool {
	return fence.Version == 1 && fence.StoreKey == manager.store.ConfigKey() && fence.StoreID == manager.storeID && fence.RootNodeID == manager.root.NodeID() && fence.Revision >= 0 && fence.Revision < 1<<53 && validDigest(fence.Digest)
}
func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// All callers already own ConfigLock. A normal read does not write. Recovery
// may only publish the journal candidate already fixed by the external fence.
func (manager *Manager) loadLocked(recover bool) (inventory, error) {
	storeID, err := manager.store.InstanceID()
	if err != nil || storeID != manager.storeID {
		return inventory{}, ErrIntegrity
	}
	data, dataErr := manager.store.Read(statestore.BookInventory, MaxInventoryBytes)
	fenceData, fenceErr := manager.store.Read(statestore.BookInventoryFence, 2048)
	enrolled, enrollmentErr := manager.store.Read(statestore.BookEnrollment, 2048)
	journalData, journalErr := manager.store.Read(statestore.BookPending, MaxInventoryBytes+4096)
	if errors.Is(dataErr, fs.ErrNotExist) && errors.Is(fenceErr, fs.ErrNotExist) && errors.Is(enrollmentErr, fs.ErrNotExist) && errors.Is(journalErr, fs.ErrNotExist) {
		return manager.emptyInventory(), nil
	}
	if enrollmentErr != nil {
		// Only an exact, non-secret empty bootstrap prefix can resume. In
		// particular, a nonempty inventory or any journal never creates genesis.
		if !errors.Is(enrollmentErr, fs.ErrNotExist) || dataErr != nil || !errors.Is(journalErr, fs.ErrNotExist) {
			return inventory{}, ErrIntegrity
		}
		empty := manager.emptyInventory()
		expected, _ := json.Marshal(empty)
		if !bytes.Equal(data, expected) {
			return inventory{}, ErrIntegrity
		}
		want := fenceFor(empty, expected)
		if fenceErr == nil {
			var found inventoryFence
			if strictDecode(fenceData, &found) != nil || found != want {
				return inventory{}, ErrIntegrity
			}
		} else if !errors.Is(fenceErr, fs.ErrNotExist) {
			return inventory{}, ErrIntegrity
		}
		if !recover {
			return inventory{}, ErrRecoveryRequired
		}
		if err := manager.ensureBootstrapLocked(); err != nil {
			return inventory{}, err
		}
		return empty, nil
	}
	var marker bookEnrollmentMarker
	if strictDecode(enrolled, &marker) != nil || marker != manager.enrollment() || dataErr != nil || fenceErr != nil {
		return inventory{}, ErrIntegrity
	}
	var fence inventoryFence
	if strictDecode(fenceData, &fence) != nil || !manager.validFence(fence) {
		return inventory{}, ErrIntegrity
	}
	var current inventory
	if strictDecode(data, &current) != nil || manager.validateInventory(current) != nil {
		return inventory{}, ErrIntegrity
	}
	if fenceFor(current, data) == fence {
		return current, nil
	}
	if journalErr != nil {
		return inventory{}, ErrIntegrity
	}
	var pending pendingJournal
	if strictDecode(journalData, &pending) != nil || pending.Version != 1 || !manager.validFence(pending.From) || !manager.validFence(pending.To) || pending.To != fence || pending.From != fenceFor(current, data) || pending.To.Revision != pending.From.Revision+1 {
		return inventory{}, ErrIntegrity
	}
	var candidate inventory
	if len(pending.Candidate) > MaxInventoryBytes || strictDecode(pending.Candidate, &candidate) != nil || manager.validateInventory(candidate) != nil || fenceFor(candidate, pending.Candidate) != pending.To || candidate.PreviousDigest != pending.From.Digest {
		return inventory{}, ErrIntegrity
	}
	if !recover {
		return inventory{}, ErrRecoveryRequired
	}
	if err := manager.store.Replace(statestore.BookInventory, pending.Candidate); err != nil {
		return inventory{}, commitUnknown(err)
	}
	return candidate, nil
}

func (manager *Manager) ensureBootstrapLocked() error {
	empty := manager.emptyInventory()
	data, _ := json.Marshal(empty)
	fenceData, _ := json.Marshal(fenceFor(empty, data))
	marker, _ := json.Marshal(manager.enrollment())
	for _, object := range []struct {
		object statestore.Object
		data   []byte
	}{{statestore.BookInventory, data}, {statestore.BookInventoryFence, fenceData}, {statestore.BookEnrollment, marker}} {
		err := manager.store.CreateExclusive(object.object, object.data)
		if errors.Is(err, fs.ErrExist) {
			existing, readErr := manager.store.Read(object.object, int64(len(object.data)))
			if readErr != nil || !bytes.Equal(existing, object.data) {
				return ErrIntegrity
			}
			continue
		}
		if err != nil {
			return commitUnknown(err)
		}
	}
	return nil
}

func (manager *Manager) commitLocked(current, next inventory) error {
	if current.Revision < 0 || current.Revision >= 1<<53-1 || next.Revision != current.Revision+1 {
		return ErrRevisionConflict
	}
	before, _ := json.Marshal(current)
	next.PreviousDigest = inventoryDigest(before)
	if err := manager.validateInventory(next); err != nil {
		return err
	}
	data, err := json.Marshal(next)
	if err != nil || len(data) > MaxInventoryBytes {
		return ErrLimit
	}
	if _, err := manager.store.Read(statestore.BookEnrollment, 2048); errors.Is(err, fs.ErrNotExist) {
		if current.Revision != 0 || len(current.Books) != 0 {
			return ErrIntegrity
		}
		if err := manager.ensureBootstrapLocked(); err != nil {
			return err
		}
	} else if err != nil {
		return ErrIntegrity
	}
	pending := pendingJournal{Version: 1, From: fenceFor(current, before), To: fenceFor(next, data), Candidate: data}
	journal, _ := json.Marshal(pending)
	if err := manager.inject("before-journal"); err != nil {
		return err
	}
	if err := manager.store.Replace(statestore.BookPending, journal); err != nil {
		return commitUnknown(err)
	}
	if err := manager.inject("after-journal"); err != nil {
		return err
	}
	fenceData, _ := json.Marshal(pending.To)
	if err := manager.store.Replace(statestore.BookInventoryFence, fenceData); err != nil {
		return commitUnknown(err)
	}
	if err := manager.inject("after-fence"); err != nil {
		return commitUnknown(err)
	}
	if err := manager.store.Replace(statestore.BookInventory, data); err != nil {
		return commitUnknown(err)
	}
	if err := manager.inject("after-data"); err != nil {
		return commitUnknown(err)
	}
	return nil
}
func commitUnknown(err error) error {
	return errors.Join(addressbook.ErrCommitUnknown, statestore.ErrCommitOutcomeUnknown, configstore.ErrCommitOutcomeUnknown, err)
}
func (manager *Manager) inject(stage string) error {
	if manager.fault != nil {
		return manager.fault(stage)
	}
	return nil
}

// The adapter is only used while Manager owns ConfigLock. Update returns nil
// only after committing the complete inventory and its external fence.
type lockedTransactionStore struct {
	manager   *Manager
	current   inventory
	bookID    string
	profile   Profile
	committed inventory
}

var _ addressbook.TransactionStore = (*lockedTransactionStore)(nil)

func (transaction *lockedTransactionStore) Update(ctx context.Context, book addressbook.BookID, update func(addressbook.Snapshot) (addressbook.Snapshot, error)) error {
	if ctx == nil || update == nil || string(book) != transaction.bookID {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	entry, exists := transaction.current.Books[transaction.bookID]
	if !exists {
		return ErrUnknownBook
	}
	nextSnapshot, err := update(addressbook.Snapshot{Data: append([]byte(nil), entry.Snapshot.Data...), Fence: entry.Snapshot.Fence})
	if err != nil {
		return err
	}
	if nextSnapshot.Fence.BookID != book || nextSnapshot.Fence.Revision < entry.Snapshot.Fence.Revision || nextSnapshot.Fence.Revision == entry.Snapshot.Fence.Revision && nextSnapshot.Fence.Digest != entry.Snapshot.Fence.Digest {
		return addressbook.ErrRollback
	}
	if _, err := addressbook.RestoreSnapshot(nextSnapshot, limitsFor(entry.Genesis.Genesis.Policy)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next := advancedInventory(transaction.current)
	entry.Snapshot = nextSnapshot
	entry.Profile = transaction.profile
	next.Books[transaction.bookID] = entry
	if err := transaction.manager.commitLocked(transaction.current, next); err != nil {
		return err
	}
	transaction.committed = next
	return nil
}
func cloneInventory(source inventory) inventory {
	result := source
	result.Books = make(map[string]bookEntry, len(source.Books))
	for key, value := range source.Books {
		value.Invites = cloneInviteEntries(value.Invites)
		result.Books[key] = value
	}
	result.JoinRequests = make(map[string]joinEntry, len(source.JoinRequests))
	for key, value := range source.JoinRequests {
		result.JoinRequests[key] = value
	}
	return result
}

func advancedInventory(current inventory) inventory {
	next := cloneInventory(current)
	next.Revision++
	before, _ := json.Marshal(current)
	next.PreviousDigest = inventoryDigest(before)
	return next
}

func strictDecode(raw []byte, target any) error {
	if len(raw) == 0 || len(raw) > MaxInventoryBytes+4096 {
		return ErrIntegrity
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	var scan func(int) error
	scan = func(depth int) error {
		nodes++
		if depth > 24 || nodes > 100000 {
			return ErrLimit
		}
		token, err := decoder.Token()
		if err != nil {
			return ErrIntegrity
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				token, err := decoder.Token()
				key, ok := token.(string)
				if err != nil || !ok || seen[key] {
					return ErrIntegrity
				}
				seen[key] = true
				if err := scan(depth + 1); err != nil {
					return err
				}
			}
			if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
				return ErrIntegrity
			}
		case '[':
			for decoder.More() {
				if err := scan(depth + 1); err != nil {
					return err
				}
			}
			if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
				return ErrIntegrity
			}
		default:
			return ErrIntegrity
		}
		return nil
	}
	if err := scan(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrIntegrity
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrIntegrity
	}
	roundTrip, err := json.Marshal(target)
	if err != nil || !bytes.Equal(roundTrip, raw) {
		return ErrIntegrity
	}
	return nil
}
