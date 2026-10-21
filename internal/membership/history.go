package membership

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

const MaxControlHistoryRecords = 128
const MaxControlHistoryBytes = 256 << 10

func (s State) CheckpointReady(now time.Time) error {
	if !validStamp(now) {
		return reject(Invalid)
	}
	if reason := s.proofReady(now); reason != Allowed {
		return reject(reason)
	}
	if s.HasQuarantine() {
		return reject(Quarantined)
	}
	return nil
}
func (s State) HasAcceptedRecord(wire []byte) bool {
	for _, f := range s.history {
		if bytes.Equal(wire, f.wire) {
			return true
		}
	}
	for _, f := range s.facts {
		if bytes.Equal(wire, f.wire) {
			return true
		}
	}
	return false
}

type HistoryRecord struct {
	Head Head
	Wire []byte
}

// AcceptedHistory returns only bounded public signed artifacts. Stored writer
// witnesses stay inside the protected snapshot and never become peer authority.
func (s State) AcceptedHistory() []HistoryRecord {
	result := make([]HistoryRecord, 0, len(s.history))
	for _, f := range s.history {
		result = append(result, HistoryRecord{Head: f.head, Wire: bytes.Clone(f.wire)})
	}
	return result
}

func (s *State) retainHistory(f fact) {
	for _, old := range s.history {
		if old.head.Digest == f.head.Digest {
			return
		}
	}
	s.history = append(append([]fact(nil), s.history...), f)
	size := 0
	for _, item := range s.history {
		size += len(item.wire) + 512
	}
	for len(s.history) > MaxControlHistoryRecords || size > MaxControlHistoryBytes {
		size -= len(s.history[0].wire) + 512
		s.history = s.history[1:]
	}
}

// CoversCheckpoint follows actual accepted predecessor digests. A higher
// numeric sequence alone never establishes causal coverage; a compacted gap
// returns false and requires explicit older signed consistency evidence.
func (s State) CoversCheckpoint(digest addressbook.Digest, sequence uint64) bool {
	current, ok := s.Head(addressbook.BookCheckpoint, string(s.anchor.BookID), "")
	if !ok {
		return false
	}
	byDigest := map[addressbook.Digest]fact{}
	for _, f := range s.history {
		if f.head.Kind == addressbook.BookCheckpoint {
			byDigest[f.head.Digest] = f
		}
	}
	if f, ok := s.facts[current.Digest]; ok {
		byDigest[current.Digest] = f
	}
	for n := 0; n <= MaxControlHistoryRecords; n++ {
		if current.Digest == digest && current.Sequence == sequence {
			return true
		}
		f, ok := byDigest[current.Digest]
		if !ok {
			return false
		}
		cp, ok := f.payload.(*Checkpoint)
		if !ok || cp.Previous == "" {
			return false
		}
		previous, ok := byDigest[cp.Previous]
		if !ok || previous.head.Sequence+1 != current.Sequence || f.header.PreviousDigest != previous.head.Digest {
			return false
		}
		current = previous.head
	}
	return false
}

// ApplyHistorical advances only through the ordinary signed predecessor and
// key/policy transition rules. The signed IssuedAt is used to audit an expired
// intermediate record, never as an authorization clock. Callers must finish
// their atomic batch at a fresh closed checkpoint and evaluate all permissions
// at now; this API does not create an AcceptedSnapshot or confer online rights.
func ApplyHistorical(ctx context.Context, state State, wire []byte, now time.Time) (State, Change, error) {
	if ctx == nil || !validStamp(now) || len(wire) == 0 || len(wire) > state.parameters.Records.MaxEnvelopeBytes {
		return state, Change{}, reject(Invalid)
	}
	var envelope previewEnvelope
	if json.Unmarshal(wire, &envelope) != nil || envelope.IssuedAt == 0 || envelope.IssuedAt > uint64(now.Unix()) || envelope.ValidUntil <= envelope.IssuedAt {
		return state, Change{}, reject(Invalid)
	}
	return apply(ctx, state, wire, time.Unix(int64(envelope.IssuedAt), 0), nil)
}
