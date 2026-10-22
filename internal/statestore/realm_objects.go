package statestore

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// The realm state objects (14 §10) follow the book store's "object + fence +
// compare-and-swap" pattern with two files each: the opaque object and an
// external fence naming its revision, its digest and the digest it replaced.
// A commit writes the fence first and the object second, so after a crash
// the object either matches the fence (committed) or matches the fence's
// previous digest (not committed). Anything else is a rollback or tampering
// and is refused, as an insecure file mode is refused by the open itself.
//
// Fences are never exported to a snapshot. An object present without its
// fence is therefore a restored backup (or a deleted fence); it is returned
// with Restored set so the realm store starts the restored realms behind.

var (
	// ErrRealmObjectIntegrity reports a realm object that matches neither
	// its fence nor the fence's previous digest, or a fence from another store.
	ErrRealmObjectIntegrity = errors.New("statestore: realm object does not match its fence")
	// ErrRealmObjectConflict reports a commit whose expected revision is not
	// the current one.
	ErrRealmObjectConflict = errors.New("statestore: realm object revision conflict")
)

const (
	// MaxRealmKeyringBytes bounds the keyring object.
	MaxRealmKeyringBytes = 8 << 20
	// MaxRealmDirectoryBytes bounds the directory object (12 §6.2 allows up
	// to 32 MiB per realm state; the snapshot limit bounds the whole file).
	MaxRealmDirectoryBytes = 128 << 20

	realmFenceVersion   = 1
	maxRealmFenceBytes  = 1024
	realmObjectDigestID = "xtier/statestore/realm-object/v1"
)

// RealmObjectState is one realm object as read from the store. Data may be
// secret (the keyring), so the type redacts itself.
type RealmObjectState struct {
	Data []byte
	// Revision is the committed revision, 0 when the object does not exist
	// or was restored without its fence.
	Revision uint64
	// Restored reports data present without a fence: a restored backup, so
	// the content may be older than what other nodes hold.
	Restored bool
}

func (RealmObjectState) String() string               { return "[REDACTED realm state object]" }
func (RealmObjectState) GoString() string             { return "statestore.RealmObjectState{[REDACTED]}" }
func (RealmObjectState) MarshalJSON() ([]byte, error) { return nil, ErrSnapshot }

// Format prints only the redaction marker for every verb: fmt consults
// String only for %v, %s, %q, %x and %X, so %d would print the bytes.
func (s RealmObjectState) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

type realmFence struct {
	Version  int    `json:"version"`
	Object   string `json:"object"`
	StoreID  string `json:"store_id"`
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
	Previous string `json:"previous"`
}

func realmObjectFence(object Object) (Object, int64, error) {
	switch object {
	case RealmKeyring:
		return RealmKeyringFence, MaxRealmKeyringBytes, nil
	case RealmDirectory:
		return RealmDirectoryFence, MaxRealmDirectoryBytes, nil
	default:
		return 0, 0, fmt.Errorf("statestore.object_not_realm")
	}
}

func realmObjectDigest(name string, data []byte) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, realmObjectDigestID+"\x00"+name+"\x00")
	_, _ = hash.Write(data)
	return hex.EncodeToString(hash.Sum(nil))
}

func digestEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ReadRealmObject reads RealmKeyring or RealmDirectory with its fence. The
// caller must own the config lock, as for every other state object.
func (s *Store) ReadRealmObject(object Object) (RealmObjectState, error) {
	fenceObject, limit, err := realmObjectFence(object)
	if err != nil {
		return RealmObjectState{}, err
	}
	name, _ := objectName(object)
	storeID, err := s.InstanceID()
	if err != nil {
		return RealmObjectState{}, err
	}
	data, dataErr := s.Read(object, limit)
	if dataErr != nil && !errors.Is(dataErr, fs.ErrNotExist) {
		return RealmObjectState{}, dataErr
	}
	rawFence, fenceErr := s.Read(fenceObject, maxRealmFenceBytes)
	if fenceErr != nil && !errors.Is(fenceErr, fs.ErrNotExist) {
		return RealmObjectState{}, fenceErr
	}
	hasData, hasFence := dataErr == nil, fenceErr == nil
	if !hasFence {
		if !hasData {
			return RealmObjectState{}, nil
		}
		return RealmObjectState{Data: data, Restored: true}, nil
	}
	fence, err := decodeRealmFence(rawFence, name, storeID)
	if err != nil {
		clear(data)
		return RealmObjectState{}, err
	}
	if !hasData {
		// Only the very first commit can stop between its fence and data.
		if fence.Revision == 1 && fence.Previous == "" {
			return RealmObjectState{}, nil
		}
		return RealmObjectState{}, ErrRealmObjectIntegrity
	}
	digest := realmObjectDigest(name, data)
	switch {
	case digestEqual(digest, fence.Digest):
		return RealmObjectState{Data: data, Revision: fence.Revision}, nil
	case fence.Previous != "" && digestEqual(digest, fence.Previous):
		// The commit to fence.Revision stopped before its data landed.
		return RealmObjectState{Data: data, Revision: fence.Revision - 1}, nil
	default:
		clear(data)
		return RealmObjectState{}, ErrRealmObjectIntegrity
	}
}

// CommitRealmObject replaces RealmKeyring or RealmDirectory when its current
// revision is expected, and returns the new revision. A restored object (no
// fence) has revision 0. Errors wrapping ErrCommitOutcomeUnknown mean the new
// data may or may not be the committed state; read again to find out.
func (s *Store) CommitRealmObject(object Object, expected uint64, data []byte) (uint64, error) {
	fenceObject, limit, err := realmObjectFence(object)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return 0, fmt.Errorf("statestore.realm_object_size")
	}
	name, _ := objectName(object)
	storeID, err := s.InstanceID()
	if err != nil {
		return 0, err
	}
	current, err := s.ReadRealmObject(object)
	if err != nil {
		return 0, err
	}
	defer clear(current.Data)
	if current.Revision != expected {
		return 0, ErrRealmObjectConflict
	}
	next := realmFence{
		Version:  realmFenceVersion,
		Object:   name,
		StoreID:  storeID,
		Revision: expected + 1,
		Digest:   realmObjectDigest(name, data),
	}
	if current.Data != nil {
		next.Previous = realmObjectDigest(name, current.Data)
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return 0, err
	}
	if err := s.Replace(fenceObject, encoded); err != nil {
		return 0, errors.Join(ErrCommitOutcomeUnknown, err)
	}
	if err := s.Replace(object, data); err != nil {
		return 0, errors.Join(ErrCommitOutcomeUnknown, err)
	}
	return next.Revision, nil
}

func decodeRealmFence(raw []byte, name, storeID string) (realmFence, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var fence realmFence
	if err := decoder.Decode(&fence); err != nil || decoder.Decode(new(any)) != io.EOF {
		return realmFence{}, ErrRealmObjectIntegrity
	}
	if canonical, err := json.Marshal(fence); err != nil || !bytes.Equal(canonical, raw) {
		return realmFence{}, ErrRealmObjectIntegrity
	}
	if fence.Version != realmFenceVersion || fence.Object != name || fence.StoreID != storeID ||
		fence.Revision == 0 || !validRealmDigest(fence.Digest) ||
		(fence.Previous != "" && !validRealmDigest(fence.Previous)) {
		return realmFence{}, ErrRealmObjectIntegrity
	}
	return fence, nil
}

func validRealmDigest(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}
