package circuit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"io/fs"
	"sync"
	"time"
)

type replayDocument struct {
	Version     uint32           `json:"version"`
	StoreID     string           `json:"store_id"`
	Revision    uint64           `json:"revision"`
	LastTime    int64            `json:"last_time"`
	MinIssuedAt uint64           `json:"min_issued_at"`
	Entries     map[string]int64 `json:"entries"`
}
type replayFence struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}
type replayPending struct {
	From replayFence     `json:"from"`
	To   replayFence     `json:"to"`
	Data json.RawMessage `json:"data"`
}
type Replay struct {
	store *statestore.Store
	mu    sync.Mutex
}

func NewReplay(s *statestore.Store) *Replay {
	if s == nil {
		return nil
	}
	return &Replay{store: s}
}
func replayHash(raw []byte) string {
	sum := sha256.Sum256(append([]byte("xtier/circuit-replay/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func replayBound(d replayDocument) replayFence {
	raw, _ := json.Marshal(d)
	return replayFence{d.Revision, replayHash(raw)}
}
func exact(raw []byte, v any) bool {
	if json.Unmarshal(raw, v) != nil {
		return false
	}
	want, _ := json.Marshal(v)
	return bytes.Equal(raw, want)
}
func validReplay(d replayDocument, id string) bool {
	if d.Version != 1 || d.StoreID != id || d.Revision >= 1<<53 || d.Entries == nil || len(d.Entries) > 4096 || d.LastTime < 0 || d.MinIssuedAt >= 1<<53 {
		return false
	}
	for key, end := range d.Entries {
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != key || end <= 0 {
			return false
		}
	}
	return true
}
func replayLoad(s *statestore.Store) (replayDocument, error) {
	id, err := s.InstanceID()
	if err != nil {
		return replayDocument{}, ErrReplay
	}
	empty := replayDocument{Version: 1, StoreID: id, Entries: map[string]int64{}}
	raw, re := s.Read(statestore.CircuitReplay, 1<<20)
	bound, be := s.Read(statestore.CircuitReplayFence, 1024)
	marker, me := s.Read(statestore.CircuitReplayEnrollment, 128)
	pending, pe := s.Read(statestore.CircuitReplayPending, (1<<20)+4096)
	missing := func(err error) bool { return errors.Is(err, fs.ErrNotExist) }
	if missing(re) && missing(be) && missing(me) && missing(pe) {
		return empty, nil
	}
	var doc replayDocument
	var fence replayFence
	if re != nil || !exact(raw, &doc) || !validReplay(doc, id) {
		return empty, ErrReplay
	}
	if missing(me) {
		initial, _ := json.Marshal(empty)
		f, _ := json.Marshal(replayBound(empty))
		if !bytes.Equal(initial, raw) || !missing(pe) || !(missing(be) || be == nil && bytes.Equal(bound, f)) {
			return empty, ErrReplay
		}
		return empty, nil
	}
	if me != nil || string(marker) != id || be != nil || !exact(bound, &fence) {
		return empty, ErrReplay
	}
	if fence == replayBound(doc) {
		return doc, nil
	}
	var tx replayPending
	var candidate replayDocument
	if pe != nil || !exact(pending, &tx) || tx.From != replayBound(doc) || tx.To != fence || tx.To.Revision != tx.From.Revision+1 || !exact(tx.Data, &candidate) || !validReplay(candidate, id) || replayBound(candidate) != fence {
		return empty, ErrReplay
	}
	return candidate, nil
}
func ValidateReplay(s *statestore.Store) error { _, err := replayLoad(s); return err }
func (r *Replay) update(ctx context.Context, mutate func(*replayDocument) error) error {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return ErrReplay
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return configstore.WithStoreLock(r.store, func() error { return r.updateLocked(ctx, mutate) })
}
func (r *Replay) updateLocked(ctx context.Context, mutate func(*replayDocument) error) error {
	doc, err := replayLoad(r.store)
	if err != nil {
		return err
	}
	before, _ := json.Marshal(doc)
	if _, err := r.store.Read(statestore.CircuitReplayEnrollment, 128); errors.Is(err, fs.ErrNotExist) {
		f, _ := json.Marshal(replayBound(doc))
		for _, item := range []struct {
			o   statestore.Object
			raw []byte
		}{{statestore.CircuitReplay, before}, {statestore.CircuitReplayFence, f}, {statestore.CircuitReplayEnrollment, []byte(doc.StoreID)}} {
			if err := r.store.CreateExclusive(item.o, item.raw); err != nil {
				if !errors.Is(err, fs.ErrExist) {
					return err
				}
				got, e := r.store.Read(item.o, int64(len(item.raw)))
				if e != nil || !bytes.Equal(got, item.raw) {
					return ErrReplay
				}
			}
		}
	}
	// Complete only an authenticated fence-ahead journal; never lower its fence.
	if got, err := r.store.Read(statestore.CircuitReplay, 1<<20); err != nil || !bytes.Equal(got, before) {
		if err := r.store.Replace(statestore.CircuitReplay, before); err != nil {
			return errors.Join(ErrReplay, statestore.ErrCommitOutcomeUnknown)
		}
	}
	from := replayBound(doc)
	if err := mutate(&doc); err != nil {
		return err
	}
	doc.Revision++
	if !validReplay(doc, doc.StoreID) {
		return ErrReplay
	}
	data, _ := json.Marshal(doc)
	to := replayBound(doc)
	pending, _ := json.Marshal(replayPending{From: from, To: to, Data: data})
	bound, _ := json.Marshal(to)
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, item := range []struct {
		o   statestore.Object
		raw []byte
	}{{statestore.CircuitReplayPending, pending}, {statestore.CircuitReplayFence, bound}, {statestore.CircuitReplay, data}} {
		if err := r.store.Replace(item.o, item.raw); err != nil {
			return errors.Join(ErrReplay, statestore.ErrCommitOutcomeUnknown)
		}
	}
	return nil
}
func (r *Replay) Consume(ctx context.Context, m Manifest, index int) error {
	if _, err := m.Bytes(); err != nil {
		return err
	}
	if index < 0 || index >= len(m.Path.Hops) {
		return ErrReplay
	}
	return r.update(ctx, func(doc *replayDocument) error {
		now := time.Now().Unix()
		if int64(m.Deadline) <= now || int64(m.IssuedAt) > now+1 || now+1 < doc.LastTime || m.IssuedAt <= doc.MinIssuedAt {
			return ErrReplay
		}
		for key, end := range doc.Entries {
			if end < now {
				delete(doc.Entries, key)
			}
		}
		raw, _ := json.Marshal(struct {
			Book, Origin, Request, Nonce string
			Hop                          int
		}{m.BookID, m.Origin.String(), m.RequestID, m.Nonce, index})
		sum := sha256.Sum256(raw)
		key := hex.EncodeToString(sum[:])
		if _, exists := doc.Entries[key]; exists || len(doc.Entries) >= 4096 {
			return ErrReplay
		}
		doc.Entries[key] = int64(m.Deadline) + 2
		doc.LastTime = max(doc.LastTime, now)
		return nil
	})
}

// RaiseRestoredReplayFloor requires the staging target's ConfigLock. It rejects
// requests issued before this restore, including ones accepted after the old
// snapshot was taken, without erasing retained negative evidence.
func RaiseRestoredReplayFloor(ctx context.Context, s *statestore.Store, now time.Time) error {
	if ctx == nil || s == nil || ctx.Err() != nil || now.Unix() <= 0 {
		return ErrReplay
	}
	return NewReplay(s).updateLocked(ctx, func(d *replayDocument) error {
		d.MinIssuedAt = max(d.MinIssuedAt, uint64(now.Unix()+2))
		d.LastTime = max(d.LastTime, now.Unix())
		return nil
	})
}
