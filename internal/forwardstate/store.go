package forwardstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type Store struct{ State *statestore.Store }
type document struct {
	Version uint32          `json:"version"`
	StoreID string          `json:"store_id"`
	Journal json.RawMessage `json:"journal"`
}

func (s Store) Load(ctx context.Context) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || s.State == nil {
		return nil, forwarding.ErrJournal
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return nil, err
	}
	raw, re := s.State.Read(statestore.ForwardingJournal, 2<<20)
	marker, me := s.State.Read(statestore.ForwardingEnrollment, 128)
	if errors.Is(re, fs.ErrNotExist) && errors.Is(me, fs.ErrNotExist) {
		return nil, nil
	}
	if re != nil {
		return nil, forwarding.ErrJournal
	}
	var doc document
	if json.Unmarshal(raw, &doc) != nil || doc.Version != 1 || doc.StoreID != id || forwarding.ValidateJournal(doc.Journal) != nil {
		return nil, forwarding.ErrJournal
	}
	want, _ := json.Marshal(doc)
	if !bytes.Equal(want, raw) {
		return nil, forwarding.ErrJournal
	}
	if errors.Is(me, fs.ErrNotExist) {
		if !bytes.Equal(doc.Journal, []byte(`{"version":1,"records":[]}`)) {
			return nil, forwarding.ErrJournal
		}
	} else if me != nil || string(marker) != id {
		return nil, forwarding.ErrJournal
	}
	return bytes.Clone(doc.Journal), nil
}
func (s Store) Save(ctx context.Context, raw []byte) error {
	if ctx == nil || ctx.Err() != nil || s.State == nil || len(raw) == 0 || forwarding.ValidateJournal(raw) != nil {
		return forwarding.ErrJournal
	}
	id, err := s.State.InstanceID()
	if err != nil {
		return err
	}
	data, err := (s).Load(ctx)
	if err != nil {
		return err
	}
	encoded, _ := json.Marshal(document{1, id, bytes.Clone(raw)})
	if data == nil || bytes.Equal(data, []byte(`{"version":1,"records":[]}`)) {
		empty, _ := json.Marshal(document{1, id, json.RawMessage(`{"version":1,"records":[]}`)})
		if err := s.State.CreateExclusive(statestore.ForwardingJournal, empty); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if _, err := s.Load(ctx); err != nil {
			return err
		}
		if err := s.State.CreateExclusive(statestore.ForwardingEnrollment, []byte(id)); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	return s.State.Replace(statestore.ForwardingJournal, encoded)
}
func ValidateStore(ctx context.Context, s *statestore.Store) error {
	_, err := (Store{s}).Load(ctx)
	return err
}
