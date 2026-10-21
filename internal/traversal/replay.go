package traversal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
	"sync"
	"time"
)

// Journal is the parent's exclusively owned, private, atomic durable store.
// Load nil is permitted only for a new unenrolled ledger, never a missing file
// from an established store. The adapter must bind it to the local StoreID.
type Journal interface {
	Load(context.Context) ([]byte, error)
	Save(context.Context, []byte) error
}
type replayEntry struct {
	ID        string    `json:"id"`
	Digest    string    `json:"digest"`
	ExpiresAt time.Time `json:"expires_at"`
}
type replayDocument struct {
	Version uint32        `json:"version"`
	Entries []replayEntry `json:"entries"`
}
type ReplayLedger struct {
	mu      sync.Mutex
	store   Journal
	entries map[string]replayEntry
	failed  bool
}

func NewReplayLedger(ctx context.Context, store Journal) (*ReplayLedger, error) {
	if ctx == nil || store == nil {
		return nil, ErrInvalid
	}
	raw, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	document, err := decodeReplay(raw)
	if err != nil {
		return nil, err
	}
	ledger := &ReplayLedger{store: store, entries: map[string]replayEntry{}}
	for _, entry := range document.Entries {
		ledger.entries[entry.ID] = entry
	}
	return ledger, nil
}
func decodeReplay(raw []byte) (replayDocument, error) {
	if len(raw) == 0 {
		return replayDocument{Version: 1, Entries: []replayEntry{}}, nil
	}
	if len(raw) > 1<<20 {
		return replayDocument{}, ErrCapacity
	}
	var document replayDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF || document.Version != 1 || document.Entries == nil || len(document.Entries) > 4096 {
		return replayDocument{}, ErrInvalid
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, raw) {
		return replayDocument{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, entry := range document.Entries {
		if !token(entry.ID, 64) || !validHex(entry.Digest, 32) || entry.ExpiresAt.IsZero() || seen[entry.ID] {
			return replayDocument{}, ErrInvalid
		}
		seen[entry.ID] = true
	}
	return document, nil
}
func ValidateReplayJournal(raw []byte) error { _, err := decodeReplay(raw); return err }
func (l *ReplayLedger) Claim(ctx context.Context, id, digest string, expires time.Time) error {
	if l == nil || ctx == nil || ctx.Err() != nil || !token(id, 64) || !validHex(digest, 32) || !expires.After(time.Now()) || expires.After(time.Now().Add(MaxTicketLifetime+2*time.Minute)) {
		return ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return ErrClosed
	}
	now := time.Now()
	for key, entry := range l.entries {
		if !now.Before(entry.ExpiresAt) {
			delete(l.entries, key)
		}
	}
	if _, exists := l.entries[id]; exists {
		return ErrReplay
	}
	if len(l.entries) >= 4096 {
		return ErrCapacity
	}
	l.entries[id] = replayEntry{ID: id, Digest: digest, ExpiresAt: expires}
	document := replayDocument{Version: 1, Entries: make([]replayEntry, 0, len(l.entries))}
	for _, entry := range l.entries {
		document.Entries = append(document.Entries, entry)
	}
	sort.Slice(document.Entries, func(i, j int) bool { return document.Entries[i].ID < document.Entries[j].ID })
	raw, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if err := l.store.Save(ctx, raw); err != nil {
		l.failed = true
		return err
	}
	return nil
}
