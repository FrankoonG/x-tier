package userruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// ValidateStoredUsage checks a coherent offline snapshot without acquiring an
// owner, initializing absent state, consuming reservations or repairing files.
// A fully authenticated pending transaction is valid recoverable evidence.
func ValidateStoredUsage(store *statestore.Store) error {
	if store == nil {
		return ErrLedger
	}
	id, err := store.InstanceID()
	if err != nil {
		return ErrLedger
	}
	data, de := store.Read(statestore.UserUsage, maxLedgerBytes)
	bound, be := store.Read(statestore.UserUsageFence, 1024)
	mark, me := store.Read(statestore.UserUsageEnrollment, 128)
	journal, je := store.Read(statestore.UserUsagePending, maxLedgerBytes+4096)
	if errors.Is(de, fs.ErrNotExist) && errors.Is(be, fs.ErrNotExist) && errors.Is(me, fs.ErrNotExist) && errors.Is(je, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(me, fs.ErrNotExist) {
		empty := ledger{Version: 1, StoreID: id, Users: map[string]Usage{}, Reservations: map[string]reservation{}}
		raw, _ := json.Marshal(empty)
		f, _ := json.Marshal(fence(empty, raw))
		if de == nil && bytes.Equal(data, raw) && errors.Is(je, fs.ErrNotExist) && (errors.Is(be, fs.ErrNotExist) || be == nil && bytes.Equal(bound, f)) {
			return nil
		}
		return ErrLedger
	}
	if de != nil || be != nil || me != nil || !bytes.Equal(mark, []byte(id)) {
		return ErrLedger
	}
	var current ledger
	var high ledgerFence
	if decode(data, &current) != nil || validateLedger(current, id) != nil || decode(bound, &high) != nil {
		return ErrLedger
	}
	if high == fence(current, data) {
		return nil
	}
	var pending ledgerJournal
	var candidate ledger
	if je != nil || decode(journal, &pending) != nil || pending.From != fence(current, data) || pending.To != high || pending.To.Revision != pending.From.Revision+1 || decode(pending.Data, &candidate) != nil || validateLedger(candidate, id) != nil || fence(candidate, pending.Data) != high || candidate.Previous != pending.From.Digest {
		return ErrLedger
	}
	return nil
}
