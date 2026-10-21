// Package connectivitystate binds the mapping journal to its protected store.
package connectivitystate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type Store struct{ State *statestore.Store }
type document struct {
	Version uint32          `json:"version"`
	StoreID string          `json:"store_id"`
	Journal json.RawMessage `json:"journal"`
}

var emptyJournal = []byte(`{"version":1,"records":[]}`)

// Load is read-only. Only the exact empty initialization prefix may lack its
// enrollment marker; a nonempty journal can never be adopted after marker loss.
func (s Store) Load(ctx context.Context) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || s.State == nil {
		return nil, connectivity.ErrStore
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return nil, connectivity.ErrStore
	}
	raw, re := s.State.Read(statestore.ConnectivityJournal, 1<<20)
	marker, me := s.State.Read(statestore.ConnectivityEnrollment, 128)
	if errors.Is(re, fs.ErrNotExist) && errors.Is(me, fs.ErrNotExist) {
		return nil, nil
	}
	if re != nil {
		return nil, connectivity.ErrStore
	}
	var doc document
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || doc.Version != 1 || doc.StoreID != id {
		return nil, connectivity.ErrStore
	}
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(canonical, raw) || len(doc.Journal) == 0 || connectivity.ValidateJournal(doc.Journal) != nil {
		return nil, connectivity.ErrStore
	}
	if errors.Is(me, fs.ErrNotExist) {
		if !bytes.Equal(doc.Journal, emptyJournal) {
			return nil, connectivity.ErrStore
		}
	} else if me != nil || !bytes.Equal(marker, []byte(id)) {
		return nil, connectivity.ErrStore
	}
	return bytes.Clone(doc.Journal), nil
}

// Save runs under the daemon's single mapping owner. Validate existing pairing
// before enrollment; never recreate a missing marker for an established journal.
func (s Store) Save(ctx context.Context, data []byte) error {
	if ctx == nil || ctx.Err() != nil || s.State == nil || len(data) == 0 || len(data) > 512<<10 || connectivity.ValidateJournal(data) != nil {
		return connectivity.ErrStore
	}
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return connectivity.ErrStore
	}
	if _, err := s.State.Read(statestore.ConnectivityEnrollment, 128); errors.Is(err, fs.ErrNotExist) {
		empty, _ := json.Marshal(document{1, id, emptyJournal})
		if err := s.State.CreateExclusive(statestore.ConnectivityJournal, empty); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if _, err := s.Load(ctx); err != nil {
			return err
		}
		if err := s.State.CreateExclusive(statestore.ConnectivityEnrollment, []byte(id)); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	raw, err := json.Marshal(document{1, id, bytes.Clone(data)})
	if err != nil {
		return connectivity.ErrStore
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.State.Replace(statestore.ConnectivityJournal, raw)
}

func ValidateStore(ctx context.Context, store *statestore.Store) error {
	_, err := (Store{State: store}).Load(ctx)
	return err
}
