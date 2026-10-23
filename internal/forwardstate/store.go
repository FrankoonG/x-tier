// Package forwardstate keeps the forwarding lease journal in the private
// state store: forwarding-leases.v2.json with its enrollment marker (14 §10).
// The version 1 journal is a retired object; its kernel tables are swept
// from the copy the daemon set aside (SweepLegacy).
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

// documentVersion is the version of the document wrapping a version 2
// journal.
const documentVersion = 2

// emptyJournal is the journal an enrolled store with no lease holds.
var emptyJournal = []byte(`{"version":2,"records":[]}`)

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
	if json.Unmarshal(raw, &doc) != nil || doc.Version != documentVersion || doc.StoreID != id || forwarding.ValidateJournal(doc.Journal) != nil {
		return nil, forwarding.ErrJournal
	}
	want, _ := json.Marshal(doc)
	if !bytes.Equal(want, raw) {
		return nil, forwarding.ErrJournal
	}
	if errors.Is(me, fs.ErrNotExist) {
		if !bytes.Equal(doc.Journal, emptyJournal) {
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
	encoded, _ := json.Marshal(document{documentVersion, id, bytes.Clone(raw)})
	if data == nil || bytes.Equal(data, emptyJournal) {
		empty, _ := json.Marshal(document{documentVersion, id, json.RawMessage(emptyJournal)})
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

// legacyJournalName is the retired version 1 journal.
const legacyJournalName = "forwarding-leases.v1.json"

// SweepLegacy removes the kernel tables named by a version 1 journal that
// the daemon set aside (statestore.RetireLegacyObjects runs first). The
// version 1 document is read with a frozen decoder that takes only its inner
// journal; the store ID is not checked, since the tables are named by their
// own ownership comment. With no journal set aside there is nothing to do.
// It returns the tables handled; an error means some may remain, and the
// daemon must not start as if they were gone.
func SweepLegacy(ctx context.Context, s *statestore.Store, remover forwarding.LegacyKernelRemover) ([]forwarding.LegacyKernelTable, error) {
	if ctx == nil || s == nil {
		return nil, forwarding.ErrJournal
	}
	raw, err := s.ReadLegacyObject(legacyJournalName, 2<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(forwarding.ErrLegacySweep, err)
	}
	var doc struct {
		Version uint32          `json:"version"`
		Journal json.RawMessage `json:"journal"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Version != 1 {
		return nil, errors.Join(forwarding.ErrLegacySweep, forwarding.ErrJournal)
	}
	tables, err := forwarding.SweepLegacyKernel(ctx, doc.Journal, remover)
	if err != nil && !errors.Is(err, forwarding.ErrLegacySweep) {
		err = errors.Join(forwarding.ErrLegacySweep, err)
	}
	return tables, err
}
