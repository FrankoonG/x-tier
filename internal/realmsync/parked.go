package realmsync

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Parked rotation records: a record verified under its realm's key whose
// writer this node's view does not place yet (realmstate.ErrWriterNotPlaced).
// Right after an adoption the adopted realm's members may not see the
// adopter's ancestors, and a cascade written by one of them would be lost:
// the member stays behind with no member ahead of it to catch up from (15
// last/*: e1 stuck at E's old epoch). The record is kept and offered again
// each time the directory takes new records; the holder check is made then,
// in full.
const (
	maxParkedRotations = 32
	parkedRotationTTL  = realmstate.ForkWindow
)

type parkedRotation struct {
	tree   realm.TreeID
	record realmstate.RotationRecord
	at     time.Time
}

type parkedRotations struct {
	mu      sync.Mutex
	records map[string]parkedRotation
}

// park keeps record for tree if err says its writer is not placed yet.
func (s *Service) park(tree realm.TreeID, record realmstate.RotationRecord, err error) {
	if !errors.Is(err, realmstate.ErrWriterNotPlaced) {
		return
	}
	digest, derr := record.Digest()
	if derr != nil {
		return
	}
	now := s.now()
	s.parked.mu.Lock()
	defer s.parked.mu.Unlock()
	if s.parked.records == nil {
		s.parked.records = map[string]parkedRotation{}
	}
	for key, p := range s.parked.records {
		if now.Sub(p.at) > parkedRotationTTL {
			delete(s.parked.records, key)
		}
	}
	if _, known := s.parked.records[digest]; !known && len(s.parked.records) >= maxParkedRotations {
		return
	}
	s.parked.records[digest] = parkedRotation{tree: tree, record: record, at: now}
}

// retryParked offers tree's parked records again. Each leaves the park
// before it is applied: one whose writer is still not placed parks again.
func (s *Service) retryParked(ctx context.Context, tree realm.TreeID) {
	now := s.now()
	var records []realmstate.RotationRecord
	s.parked.mu.Lock()
	for key, p := range s.parked.records {
		if p.tree != tree {
			continue
		}
		delete(s.parked.records, key)
		if now.Sub(p.at) <= parkedRotationTTL {
			records = append(records, p.record)
		}
	}
	s.parked.mu.Unlock()
	if len(records) > 0 {
		s.applyRotations(ctx, tree, records)
	}
}
