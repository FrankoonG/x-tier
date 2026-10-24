package userruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"strings"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

const maxLedgerBytes = 8 << 20
const maxUsers = 16384

// maxReservations allows every session a held credit in both directions
// (credit.go).
const maxReservations = 2 * maxSessions
const maxCounter = uint64(1<<53 - 1)

type Usage struct {
	UploadBytes   uint64 `json:"upload_bytes"`
	DownloadBytes uint64 `json:"download_bytes"`
	// Legacy totals have no reliable direction. Keep their provenance visible
	// while charging exactly the same quota as native application bytes.
	ImportedBytes   uint64 `json:"imported_bytes,omitempty"`
	UncertainBytes  uint64 `json:"uncertain_bytes"`
	ReservedBytes   uint64 `json:"reserved_bytes"`
	ResetGeneration uint64 `json:"reset_generation"`
}

func (u Usage) ChargedBytes() uint64 {
	return u.UploadBytes + u.DownloadBytes + u.ImportedBytes + u.UncertainBytes + u.ReservedBytes
}

type reservation struct {
	UserID string `json:"user_id"`
	Upload bool   `json:"upload"`
	Bytes  uint64 `json:"bytes"`
}
type ledger struct {
	Version      uint32                 `json:"version"`
	StoreID      string                 `json:"store_id"`
	Revision     uint64                 `json:"revision"`
	Previous     string                 `json:"previous"`
	Users        map[string]Usage       `json:"users"`
	Reservations map[string]reservation `json:"reservations"`
}
type ledgerFence struct {
	Version  uint32 `json:"version"`
	StoreID  string `json:"store_id"`
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}
type ledgerJournal struct {
	From ledgerFence     `json:"from"`
	To   ledgerFence     `json:"to"`
	Data json.RawMessage `json:"data"`
}

func decode(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return ErrLedger
	}
	// These files are generated exclusively by this package. Canonical local
	// bytes also reject duplicate keys/alternate representations during load.
	want, err := json.Marshal(target)
	if err != nil || !bytes.Equal(want, raw) {
		return ErrLedger
	}
	return nil
}
func ledgerDigest(raw []byte) string {
	sum := sha256.Sum256(append([]byte("xtier/user-usage/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func fence(l ledger, raw []byte) ledgerFence {
	return ledgerFence{1, l.StoreID, l.Revision, ledgerDigest(raw)}
}
func validID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}
func validateLedger(l ledger, storeID string) error {
	if l.Version != 1 || l.StoreID != storeID || l.Revision > maxCounter || l.Users == nil || l.Reservations == nil || len(l.Users) > maxUsers || len(l.Reservations) > maxReservations {
		return ErrLedger
	}
	if l.Revision == 0 && (l.Previous != "" || len(l.Users) != 0 || len(l.Reservations) != 0) || l.Revision > 0 && len(l.Previous) != 64 {
		return ErrLedger
	}
	reserved := map[string]uint64{}
	for id, r := range l.Reservations {
		if !validID(id) || !validID(r.UserID) || r.Bytes == 0 || r.Bytes > max(maxPacket, maxCreditBlock) {
			return ErrLedger
		}
		if _, ok := l.Users[r.UserID]; !ok {
			return ErrLedger
		}
		reserved[r.UserID] += r.Bytes
	}
	for id, u := range l.Users {
		if !validID(id) || u.UploadBytes > maxCounter || u.DownloadBytes > maxCounter || u.ImportedBytes > maxCounter || u.UncertainBytes > maxCounter || u.ReservedBytes > maxCounter || u.ResetGeneration > maxCounter || u.ChargedBytes() > maxCounter || u.ReservedBytes != reserved[id] {
			return ErrLedger
		}
	}
	return nil
}
func cloneLedger(l ledger) ledger {
	l.Users = maps.Clone(l.Users)
	l.Reservations = maps.Clone(l.Reservations)
	return l
}

func (m *Manager) loadLedger() error {
	if m.store == nil {
		m.ledger = ledger{Version: 1, StoreID: "memory", Users: map[string]Usage{}, Reservations: map[string]reservation{}}
		return nil
	}
	id, err := m.store.InstanceID()
	if err != nil {
		return ErrLedger
	}
	empty := ledger{Version: 1, StoreID: id, Users: map[string]Usage{}, Reservations: map[string]reservation{}}
	emptyRaw, _ := json.Marshal(empty)
	emptyFence, _ := json.Marshal(fence(empty, emptyRaw))
	marker := []byte(id)
	data, de := m.store.Read(statestore.UserUsage, maxLedgerBytes)
	bound, be := m.store.Read(statestore.UserUsageFence, 1024)
	mark, me := m.store.Read(statestore.UserUsageEnrollment, 128)
	journal, je := m.store.Read(statestore.UserUsagePending, maxLedgerBytes+4096)
	if errors.Is(de, fs.ErrNotExist) && errors.Is(be, fs.ErrNotExist) && errors.Is(me, fs.ErrNotExist) && errors.Is(je, fs.ErrNotExist) {
		// Creation is resumable only for the exact empty prefix below.
		de, be, me = fs.ErrNotExist, fs.ErrNotExist, fs.ErrNotExist
	} else if errors.Is(me, fs.ErrNotExist) {
		if de != nil || !bytes.Equal(data, emptyRaw) || !errors.Is(je, fs.ErrNotExist) || be == nil && !bytes.Equal(bound, emptyFence) || be != nil && !errors.Is(be, fs.ErrNotExist) {
			return ErrLedger
		}
	}
	if errors.Is(me, fs.ErrNotExist) {
		for _, v := range []struct {
			o   statestore.Object
			raw []byte
		}{{statestore.UserUsage, emptyRaw}, {statestore.UserUsageFence, emptyFence}, {statestore.UserUsageEnrollment, marker}} {
			if err := m.store.CreateExclusive(v.o, v.raw); err != nil {
				if !errors.Is(err, fs.ErrExist) {
					return errors.Join(ErrLedger, err)
				}
				got, e := m.store.Read(v.o, int64(len(v.raw)))
				if e != nil || !bytes.Equal(got, v.raw) {
					return ErrLedger
				}
			}
		}
		m.ledger = empty
		return nil
	}
	if de != nil || be != nil || me != nil || !bytes.Equal(mark, marker) {
		return ErrLedger
	}
	var current ledger
	var high ledgerFence
	if decode(data, &current) != nil || validateLedger(current, id) != nil || decode(bound, &high) != nil {
		return ErrLedger
	}
	if high != fence(current, data) {
		var pending ledgerJournal
		var candidate ledger
		if je != nil || decode(journal, &pending) != nil || pending.From != fence(current, data) || pending.To != high || pending.To.Revision != pending.From.Revision+1 || decode(pending.Data, &candidate) != nil || validateLedger(candidate, id) != nil || fence(candidate, pending.Data) != high || candidate.Previous != pending.From.Digest {
			return ErrLedger
		}
		if err := m.store.Replace(statestore.UserUsage, pending.Data); err != nil {
			return errors.Join(ErrLedger, statestore.ErrCommitOutcomeUnknown)
		}
		current = candidate
	}
	m.ledger = current
	if len(current.Reservations) != 0 {
		next := cloneLedger(current)
		for _, r := range next.Reservations {
			u := next.Users[r.UserID]
			u.ReservedBytes -= r.Bytes
			u.UncertainBytes += r.Bytes
			next.Users[r.UserID] = u
		}
		next.Reservations = map[string]reservation{}
		return m.commitLedger(next)
	}
	return nil
}

// Caller holds the single owner's mutex. A failed durable publication retires
// this owner; only a fresh Open/recovery can resolve the fenced outcome.
func (m *Manager) commitLedger(next ledger) error {
	if m.failure != nil {
		return m.failure
	}
	if m.ledger.Revision >= maxCounter {
		return ErrCapacity
	}
	before, _ := json.Marshal(m.ledger)
	next.Revision = m.ledger.Revision + 1
	next.Previous = ledgerDigest(before)
	if err := validateLedger(next, m.ledger.StoreID); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil || len(raw) > maxLedgerBytes {
		return ErrCapacity
	}
	if m.store != nil {
		id, e := m.store.InstanceID()
		if e != nil || id != m.ledger.StoreID {
			return m.failLocked(ErrLedger)
		}
		currentRaw, e := m.store.Read(statestore.UserUsage, maxLedgerBytes)
		if e != nil || !bytes.Equal(currentRaw, before) {
			return m.failLocked(ErrLedger)
		}
		high, e := m.store.Read(statestore.UserUsageFence, 1024)
		var f ledgerFence
		if e != nil || decode(high, &f) != nil || f != fence(m.ledger, before) {
			return m.failLocked(ErrLedger)
		}
		pending := ledgerJournal{From: f, To: fence(next, raw), Data: raw}
		journal, _ := json.Marshal(pending)
		high, _ = json.Marshal(pending.To)
		for _, v := range []struct {
			o   statestore.Object
			raw []byte
		}{{statestore.UserUsagePending, journal}, {statestore.UserUsageFence, high}, {statestore.UserUsage, raw}} {
			if err = m.store.Replace(v.o, v.raw); err != nil {
				return m.failLocked(errors.Join(ErrLedger, statestore.ErrCommitOutcomeUnknown))
			}
		}
	}
	m.ledger = next
	return nil
}
