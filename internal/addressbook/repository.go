package addressbook

import (
	"context"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// TransactionStore is a trusted persistence boundary for one realm state, not
// a generic file API.
//
// Update must serialize callbacks for the realm; supply an owned copy of the
// current data and its fence; persist the next data and fence atomically (or
// fail closed with ErrCommitUnknown); and return nil only after the commit.
// The zero Snapshot is permitted only for a genuinely uninitialized realm.
// Corrupt initialized state must never be returned as zero. Authorization
// must remain valid across the callback and commit; integrations hold their
// realm-state lock outside Update in a fixed lock order. Callbacks never
// recursively call this store.
type TransactionStore interface {
	Update(context.Context, realm.RealmID, func(Snapshot) (Snapshot, error)) error
}

// Ingest verifies and advances state inside the caller's transaction. It is
// stateless: a failed or uncertain durable write never publishes an optimistic
// in-memory head or reports success.
func Ingest(ctx context.Context, store TransactionStore, authorizer Authorizer, validator PayloadValidator, wire []byte, now time.Time, limits Limits) (Result, error) {
	if ctx == nil || store == nil || authorizer == nil || validator == nil {
		return Result{}, ErrAuthority
	}
	e, _, _, err := decodeEnvelope(wire, limits)
	if err != nil {
		return Result{}, err
	}
	var result Result
	err = store.Update(ctx, e.RealmID, func(current Snapshot) (Snapshot, error) {
		var state State
		var err error
		if len(current.Data) == 0 && current.Fence == (Fence{}) {
			state, err = NewState(e.RealmID)
		} else {
			state, err = RestoreSnapshot(current, limits)
		}
		if err != nil {
			return Snapshot{}, err
		}
		next, transition, err := Apply(ctx, state, wire, authorizer, validator, now, limits)
		if err != nil {
			return Snapshot{}, err
		}
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		encoded, err := EncodeSnapshot(next, limits)
		if err != nil {
			return Snapshot{}, err
		}
		result = transition
		return encoded, nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// MemoryStore is a test/model repository, not durable production persistence.
type MemoryStore struct {
	mu     sync.Mutex
	realms map[realm.RealmID]Snapshot
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{realms: make(map[realm.RealmID]Snapshot)} }
func cloneSnapshot(snapshot Snapshot) Snapshot {
	return Snapshot{Data: append([]byte(nil), snapshot.Data...), Fence: snapshot.Fence}
}
func (s *MemoryStore) Update(ctx context.Context, home realm.RealmID, update func(Snapshot) (Snapshot, error)) error {
	if ctx == nil || update == nil || !ValidRealmID(home) {
		return ErrSnapshot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current := s.realms[home]
	next, err := update(cloneSnapshot(current))
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if next.Fence.RealmID != home || snapshotDigest(next.Data) != next.Fence.Digest ||
		next.Fence.Revision < current.Fence.Revision ||
		(len(current.Data) > 0 && next.Fence.Revision == current.Fence.Revision && next.Fence.Digest != current.Fence.Digest) {
		return ErrRollback
	}
	if s.realms == nil {
		s.realms = make(map[realm.RealmID]Snapshot)
	}
	s.realms[home] = cloneSnapshot(next)
	return nil
}
func (s *MemoryStore) Snapshot(home realm.RealmID) (Snapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.realms[home]
	return cloneSnapshot(value), ok
}
