// Package traversalstate binds the private traversal replay ledger to one
// protected state store. It owns no sockets and performs no network discovery.
package traversalstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/traversal"
)

type Store struct{ State *statestore.Store }
type document struct {
	Version uint32          `json:"version"`
	StoreID string          `json:"store_id"`
	Journal json.RawMessage `json:"journal"`
}

var empty = []byte(`{"version":1,"entries":[]}`)

func (s Store) Load(ctx context.Context) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || s.State == nil {
		return nil, traversal.ErrInvalid
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return nil, err
	}
	raw, re := s.State.Read(statestore.TraversalJournal, 2<<20)
	marker, me := s.State.Read(statestore.TraversalEnrollment, 128)
	if errors.Is(re, fs.ErrNotExist) && errors.Is(me, fs.ErrNotExist) {
		return nil, nil
	}
	if re != nil {
		return nil, traversal.ErrInvalid
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || doc.Version != 1 || doc.StoreID != id || len(doc.Journal) == 0 || traversal.ValidateReplayJournal(doc.Journal) != nil {
		return nil, traversal.ErrInvalid
	}
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, traversal.ErrInvalid
	}
	if errors.Is(me, fs.ErrNotExist) {
		if !bytes.Equal(doc.Journal, empty) {
			return nil, traversal.ErrInvalid
		}
	} else if me != nil || !bytes.Equal(marker, []byte(id)) {
		return nil, traversal.ErrInvalid
	}
	return bytes.Clone(doc.Journal), nil
}
func (s Store) Save(ctx context.Context, data []byte) error {
	if ctx == nil || ctx.Err() != nil || s.State == nil || len(data) == 0 || len(data) > 1<<20 || traversal.ValidateReplayJournal(data) != nil {
		return traversal.ErrInvalid
	}
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return err
	}
	if _, err := s.State.Read(statestore.TraversalEnrollment, 128); errors.Is(err, fs.ErrNotExist) {
		raw, _ := json.Marshal(document{1, id, empty})
		if err := s.State.CreateExclusive(statestore.TraversalJournal, raw); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if _, err := s.Load(ctx); err != nil {
			return err
		}
		if err := s.State.CreateExclusive(statestore.TraversalEnrollment, []byte(id)); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	raw, err := json.Marshal(document{1, id, bytes.Clone(data)})
	if err != nil {
		return err
	}
	return s.State.Replace(statestore.TraversalJournal, raw)
}
func ValidateStore(ctx context.Context, state *statestore.Store) error {
	_, err := (Store{State: state}).Load(ctx)
	return err
}
