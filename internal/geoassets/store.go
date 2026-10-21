// Package geoassets owns public geodata bytes in the protected state store.
// Rule-visible names are mapped to exact content digests by committed config.
// Stage and Prune require the caller's ConfigLock; reads never change the store.
package geoassets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const MaxBlobBytes = 32 << 20
const MaxTotalBytes = 128 << 20
const MaxBlobs = 16
const maxInventoryBytes = ((MaxTotalBytes+2)/3)*4 + (64 << 10)

var (
	ErrInvalid       = errors.New("geoassets: invalid geodata name, kind or public protobuf")
	ErrIntegrity     = errors.New("geoassets: protected geodata inventory is inconsistent")
	ErrUnknown       = errors.New("geoassets: configured content digest is unavailable")
	ErrLimit         = errors.New("geoassets: geodata resource limit exceeded")
	ErrCommitUnknown = errors.New("geoassets: publication outcome is unknown; read back before retrying")
)

type Metadata struct {
	Name    string `json:"name,omitempty"`
	Kind    string `json:"kind"`
	Digest  string `json:"digest"`
	Bytes   int    `json:"bytes"`
	Entries int    `json:"entries"`
	Changed bool   `json:"changed"`
}
type PruneResult struct {
	Removed  []string `json:"removed"`
	Retained int      `json:"retained"`
	Changed  bool     `json:"changed"`
}
type blob struct {
	Kind    string `json:"kind"`
	Data    []byte `json:"data"`
	Entries int    `json:"entries"`
}
type inventory struct {
	Version  uint32          `json:"version"`
	StoreKey string          `json:"store_key"`
	StoreID  string          `json:"store_id"`
	Blobs    map[string]blob `json:"blobs"`
}
type objectStore interface {
	Read(statestore.Object, int64) ([]byte, error)
	Replace(statestore.Object, []byte) error
	ConfigKey() string
	InstanceID() (string, error)
}
type Manager struct {
	store   objectStore
	storeID string
}

func New(store *statestore.Store) (*Manager, error) {
	if store == nil {
		return nil, ErrInvalid
	}
	id, err := store.InstanceID()
	if err != nil {
		return nil, errors.Join(ErrIntegrity, err)
	}
	return &Manager{store: store, storeID: id}, nil
}
func ValidDigest(digest string) bool {
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}
func Digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func (m *Manager) empty() inventory {
	return inventory{Version: 1, StoreKey: m.store.ConfigKey(), StoreID: m.storeID, Blobs: map[string]blob{}}
}
func (m *Manager) load(ctx context.Context) (inventory, error) {
	if m == nil || m.store == nil || ctx == nil {
		return inventory{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return inventory{}, err
	}
	id, err := m.store.InstanceID()
	if err != nil || id != m.storeID {
		return inventory{}, ErrIntegrity
	}
	raw, err := m.store.Read(statestore.GeodataBlob, maxInventoryBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return m.empty(), nil
	}
	if err != nil {
		return inventory{}, errors.Join(ErrIntegrity, err)
	}
	var value inventory
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return inventory{}, ErrIntegrity
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || value.Version != 1 || value.StoreKey != m.store.ConfigKey() || value.StoreID != m.storeID || value.Blobs == nil || len(value.Blobs) > MaxBlobs {
		return inventory{}, ErrIntegrity
	}
	total := 0
	for digest, item := range value.Blobs {
		if err := ctx.Err(); err != nil {
			return inventory{}, err
		}
		total += len(item.Data)
		if !ValidDigest(digest) || len(item.Data) == 0 || len(item.Data) > MaxBlobBytes || total > MaxTotalBytes || Digest(item.Data) != digest {
			return inventory{}, ErrIntegrity
		}
		entries, err := Validate(ctx, item.Kind, item.Data)
		if err != nil || entries != item.Entries {
			return inventory{}, ErrIntegrity
		}
	}
	return value, nil
}
func metadata(name, digest string, item blob) Metadata {
	return Metadata{Name: name, Digest: digest, Kind: item.Kind, Bytes: len(item.Data), Entries: item.Entries}
}
func (m *Manager) List(ctx context.Context) ([]Metadata, error) {
	value, err := m.load(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]Metadata, 0, len(value.Blobs))
	for digest, item := range value.Blobs {
		result = append(result, metadata("", digest, item))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Digest < result[j].Digest })
	return result, nil
}

// Stage must run while the caller owns configstore.WithStoreLock for this
// Store. It changes only the content-addressed blob inventory, never Config's
// name mapping. A later config CAS failure may leave an explicit prune candidate.
// Non-nil errors, especially ErrCommitUnknown, make Changed non-authoritative.
func (m *Manager) Stage(ctx context.Context, name, kind string, data []byte) (Metadata, error) {
	result, candidate, err := m.prepareStage(ctx, name, kind, data)
	if err != nil {
		return result, err
	}
	if !result.Changed {
		return result, nil
	}
	if err := m.publish(ctx, candidate); err != nil {
		result.Changed = false
		return result, err
	}
	return result, nil
}

func (m *Manager) prepareStage(ctx context.Context, name, kind string, data []byte) (Metadata, inventory, error) {
	if !ValidName(name) || len(data) == 0 || len(data) > MaxBlobBytes {
		return Metadata{}, inventory{}, ErrInvalid
	}
	if name == "geoip.dat" && kind != "geoip" || name == "geosite.dat" && kind != "geosite" {
		return Metadata{}, inventory{}, ErrInvalid
	}
	data = bytes.Clone(data)
	entries, err := Validate(ctx, kind, data)
	if err != nil {
		return Metadata{}, inventory{}, err
	}
	digest := Digest(data)
	item := blob{Kind: kind, Data: data, Entries: entries}
	result := metadata(name, digest, item)
	current, err := m.load(ctx)
	if err != nil {
		return result, inventory{}, err
	}
	if existing, ok := current.Blobs[digest]; ok {
		if existing.Kind != kind || !bytes.Equal(existing.Data, data) {
			return result, inventory{}, ErrIntegrity
		}
		return result, current, nil
	}
	if len(current.Blobs) >= MaxBlobs {
		return result, inventory{}, ErrLimit
	}
	total := len(data)
	for _, existing := range current.Blobs {
		total += len(existing.Data)
	}
	if total > MaxTotalBytes {
		return result, inventory{}, ErrLimit
	}
	current.Blobs[digest] = item
	result.Changed = true
	return result, current, nil
}
func (m *Manager) publish(ctx context.Context, value inventory) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > maxInventoryBytes {
		return ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = m.store.Replace(statestore.GeodataBlob, raw); err != nil {
		if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
			return errors.Join(ErrCommitUnknown, err)
		}
		return err
	}
	// Keep the uncertain outcome even if publication returned success but the
	// owned object cannot be read back exactly. Never restore older contents.
	readback, err := m.store.Read(statestore.GeodataBlob, maxInventoryBytes)
	if err != nil || !bytes.Equal(readback, raw) {
		return errors.Join(ErrCommitUnknown, statestore.ErrCommitOutcomeUnknown, err)
	}
	return nil
}

// Prune must hold ConfigLock and include every protected config/backup mapping
// that the caller intends to preserve. Runtime owners must already have frozen
// their public matcher data. No implicit time-based or capacity eviction occurs.
func (m *Manager) Prune(ctx context.Context, referencedHashes []string) (PruneResult, error) {
	if len(referencedHashes) > MaxBlobs*8 {
		return PruneResult{}, ErrLimit
	}
	current, err := m.load(ctx)
	if err != nil {
		return PruneResult{}, err
	}
	keep := map[string]bool{}
	for _, digest := range referencedHashes {
		if !ValidDigest(digest) {
			return PruneResult{}, ErrInvalid
		}
		if _, ok := current.Blobs[digest]; !ok {
			return PruneResult{}, ErrUnknown
		}
		keep[digest] = true
	}
	result := PruneResult{Removed: []string{}, Retained: len(keep)}
	for digest := range current.Blobs {
		if !keep[digest] {
			delete(current.Blobs, digest)
			result.Removed = append(result.Removed, digest)
		}
	}
	sort.Strings(result.Removed)
	if len(result.Removed) == 0 {
		return result, nil
	}
	if err = m.publish(ctx, current); err != nil {
		return result, err
	}
	result.Changed = true
	return result, nil
}

type FileProvider struct {
	manager *Manager
	mapping map[string]string
	preview map[string]blob
}

var _ routingpolicy.AssetProvider = (*FileProvider)(nil)

// Provider freezes the committed filename-to-digest map. Each read verifies the
// protected inventory and exact content hash again; it cannot follow host paths,
// changed mappings, URLs or process environment asset directories.
func (m *Manager) Provider(mapping map[string]string) (*FileProvider, error) {
	if m == nil || m.store == nil || len(mapping) > MaxBlobs {
		return nil, ErrInvalid
	}
	copy := map[string]string{}
	for name, digest := range mapping {
		if !ValidName(name) || !ValidDigest(digest) {
			return nil, ErrInvalid
		}
		copy[name] = digest
	}
	return &FileProvider{manager: m, mapping: copy}, nil
}
func (p *FileProvider) ReadAsset(ctx context.Context, name string, maxBytes int) ([]byte, error) {
	if p == nil || ctx == nil || !ValidName(name) || maxBytes < 1 || maxBytes > MaxBlobBytes {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	digest, ok := p.mapping[name]
	if !ok {
		return nil, ErrUnknown
	}
	item, candidate := p.preview[digest]
	if !candidate {
		current, err := p.manager.load(ctx)
		if err != nil {
			return nil, err
		}
		var ok bool
		item, ok = current.Blobs[digest]
		if !ok {
			return nil, ErrUnknown
		}
	}
	if len(item.Data) == 0 || len(item.Data) > MaxBlobBytes || Digest(item.Data) != digest {
		return nil, ErrIntegrity
	}
	if len(item.Data) > maxBytes {
		return nil, ErrLimit
	}
	if name == "geoip.dat" && item.Kind != "geoip" || name == "geosite.dat" && item.Kind != "geosite" {
		return nil, ErrInvalid
	}
	return bytes.Clone(item.Data), nil
}
