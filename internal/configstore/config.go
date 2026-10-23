package configstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/remotecontrol"
	"github.com/FrankoonG/x-tier/internal/settings"
	"github.com/FrankoonG/x-tier/internal/stablelock"
)

// Config is the node-local configuration, schema 3. Realm keys, realm state
// and the directory never enter this document: it is copied into
// last-known-good checkpoints, backups and /v1/domain/local.
type Config struct {
	SchemaVersion int                              `json:"schema_version"`
	Revision      int64                            `json:"revision"`
	Node          NodeConfig                       `json:"node"`
	System        settings.Config                  `json:"system"`
	Inbounds      []InboundConfig                  `json:"inbounds,omitempty"`
	RouteIntents  map[string]RouteIntent           `json:"route_intents,omitempty"`
	Users         map[string]User                  `json:"users,omitempty"`
	Rules         map[string]RoutingRule           `json:"rules,omitempty"`
	DNS           *DNSPolicy                       `json:"dns,omitempty"`
	GeoData       map[string]string                `json:"geo_data,omitempty"`
	RemoteNodes   map[string]remotecontrol.Profile `json:"remote_nodes,omitempty"`
	Connectivity  map[string]connectivity.Profile  `json:"connectivity,omitempty"`
	VPN           map[string]VPNService            `json:"vpn,omitempty"`
	// Transit is the node-local transit setting (13 §5.9); nil is
	// DefaultTransit.
	Transit *TransitConfig `json:"transit,omitempty"`
}

const (
	CurrentSchemaVersion     = 3
	maxConfigBackups         = 5
	preMigrationConfigSuffix = ".pre-migration"
	rejectedConfigSuffix     = ".rejected"
)

type NodeConfig struct {
	NodeID            string `json:"node_id,omitempty"`
	DisplayName       string `json:"display_name,omitempty"`
	PublicKey         string `json:"public_key,omitempty"`
	RendrPersistentID string `json:"rendr_persistent_id,omitempty"`
	RendrInstanceID   string `json:"rendr_instance_id,omitempty"`
	RendrCapable      bool   `json:"rendr_capable"`
	Disabled          bool   `json:"disabled,omitempty"`
	DisabledCause     string `json:"disabled_cause,omitempty"`
}

// InboundConfig is one listener. Purpose is "user", "node" or "both". The
// only shape without an ID is the historical node-vless listener; every other
// inbound carries its protocol and native settings itself. Node accounts are
// never stored here: they are derived from realm keys at compile time.
type InboundConfig struct {
	Kind          string         `json:"kind,omitempty"`
	Purpose       string         `json:"purpose,omitempty"`
	Listen        string         `json:"listen"`
	Enabled       bool           `json:"enabled"`
	CertificateID string         `json:"certificate_id,omitempty"`
	RouteIntentID string         `json:"route_intent_id,omitempty"`
	ManagedUsers  bool           `json:"managed_users,omitempty"`
	DisabledCause string         `json:"disabled_cause,omitempty"`
	ID            string         `json:"id,omitempty"`
	Name          string         `json:"name,omitempty"`
	Protocol      string         `json:"protocol,omitempty"`
	Native        *NativeInbound `json:"native,omitempty"`
}

// UpdateResult identifies the committed revision transition of one CAS update.
type UpdateResult struct {
	BeforeRevision int64
	AfterRevision  int64
}

type codedConfigError struct {
	code string
	err  error
}

func (e codedConfigError) Error() string           { return e.err.Error() }
func (e codedConfigError) Unwrap() error           { return e.err }
func (e codedConfigError) PublicErrorCode() string { return e.code }

// configErrorf derives the public code from a package-owned format literal,
// never from the rendered error text or caller-controlled values.
func configErrorf(format string, args ...any) error {
	code, _, _ := strings.Cut(format, ":")
	if !strings.HasPrefix(code, "config.") {
		panic("configstore: invalid coded error format")
	}
	return codedConfigError{code: code, err: fmt.Errorf(format, args...)}
}

type configContentError struct {
	err error
}

func (e configContentError) Error() string { return e.err.Error() }
func (e configContentError) Unwrap() error { return e.err }

// IsContentError reports whether secure file access succeeded but the bytes
// could not be decoded or validated as a configuration. Callers may recover
// such failures from a trusted checkpoint without treating path, permission,
// ownership, or locking failures as recoverable content errors.
func IsContentError(err error) bool {
	var target configContentError
	return errors.As(err, &target)
}

func markContentError(err error) error {
	if err == nil || IsContentError(err) {
		return err
	}
	return configContentError{err: err}
}

type commitVisibleError struct {
	revision int64
	cause    error
}

func (e *commitVisibleError) Error() string {
	return fmt.Sprintf("config.commit_visible_and_resynced: revision=%d: %v", e.revision, e.cause)
}

func (e *commitVisibleError) Unwrap() error { return e.cause }
func (e *commitVisibleError) PublicErrorCode() string {
	return "config.commit_visible_and_resynced"
}

func CommitVisible(err error) bool {
	var visible *commitVisibleError
	return errors.As(err, &visible)
}

func DefaultConfig() Config {
	return Config{
		SchemaVersion: CurrentSchemaVersion,
		System:        settings.Defaults(),
	}
}

func Load(path string) (Config, error) {
	return load(path)
}

// LoadExisting reads a configuration that must already exist. Daemon runtime
// reconciliation uses this form so deleting a live config cannot be mistaken
// for an operator request to apply the revision-zero defaults.
func LoadExisting(path string) (Config, error) {
	return loadExisting(path)
}

// LoadOrMigrate versions an unversioned file only when every field is known to
// this binary. Versioned v1 documents use their frozen decoder. Unknown fields
// and newer schemas fail closed so migration cannot erase operator data.
func LoadOrMigrate(path string) (Config, bool, error) {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return Config{}, false, err
	}
	return loadOrMigrateWithLock(canonical, false, func(fn func(string) error) error {
		return withLockedPath(canonical, fn)
	})
}

// LoadPinnedOrMigrate is the daemon-owned form. The daemon already holds the
// stable path identity and parent-directory pin, so this takes only the
// per-operation file lock while preserving that lifetime ownership.
func LoadPinnedOrMigrate(configPath, canonicalKey string) (Config, bool, error) {
	if canonicalKey == "" {
		return Config{}, false, configErrorf("config.ownership_key_required")
	}
	return loadOrMigrateWithLock(configPath, true, func(fn func(string) error) error {
		return withLockedPathKey(configPath, canonicalKey, false, false, fn)
	})
}

func loadOrMigrateWithLock(path string, persistMissing bool, withLock func(func(string) error) error) (Config, bool, error) {
	var cfg Config
	migrated := false
	err := withLock(func(lockedPath string) error {
		payload, readErr := readSecureFile(lockedPath)
		if os.IsNotExist(readErr) {
			cfg = DefaultConfig()
			if persistMissing {
				if saveErr := savePathUnlocked(lockedPath, cfg); saveErr != nil {
					return configErrorf("config.initial_write: %w", saveErr)
				}
			}
			return nil
		}
		if readErr != nil {
			return readErr
		}
		schemaVersion, versioned, schemaErr := configSchemaFromJSON(payload)
		if schemaErr != nil {
			return schemaErr
		}
		if versioned && schemaVersion > CurrentSchemaVersion {
			return configErrorf("config.schema_newer: have %d support %d", schemaVersion, CurrentSchemaVersion)
		}
		if versioned && schemaVersion == CurrentSchemaVersion {
			current, currentErr := decodeConfig(payload)
			if currentErr != nil {
				return currentErr
			}
			cfg = current
			return nil
		}
		legacy, legacyErr := decodeMigratableConfig(payload, schemaVersion, versioned)
		if legacyErr != nil {
			return configErrorf("config.legacy_decode: %w", legacyErr)
		}
		if legacy.Revision == math.MaxInt64 {
			return configErrorf("config.revision_exhausted")
		}
		legacy.Revision++
		saveErr := saveMigratedPath(lockedPath, legacy, payload)
		if saveErr = confirmMigrationWrite(legacy, saveErr, func() (Config, error) {
			return loadExisting(lockedPath)
		}, func() error {
			return syncParentDirectory(filepath.Dir(lockedPath))
		}); saveErr != nil {
			return configErrorf("config.legacy_migration_write: %w", saveErr)
		}
		cfg = legacy
		migrated = true
		return nil
	})
	if err != nil {
		return Config{}, false, err
	}
	return cfg, migrated, nil
}

// decodeMigratableConfig decodes a document of an older schema with its
// frozen decoder and migrates it to the current schema. The report lists what
// the migration dropped or changed; MigrationReportFor recomputes it.
func decodeMigratableConfig(payload []byte, schemaVersion int, versioned bool) (Config, error) {
	cfg, _, err := decodeMigratableConfigWithReport(payload, schemaVersion, versioned)
	return cfg, err
}

func decodeMigratableConfigWithReport(payload []byte, schemaVersion int, versioned bool) (Config, MigrationReport, error) {
	var legacy configV2
	switch {
	case versioned && schemaVersion == 1:
		var v1 configV1
		if err := decodeFrozen(payload, &v1); err != nil {
			return Config{}, MigrationReport{}, err
		}
		if v1.SchemaVersion != 1 {
			return Config{}, MigrationReport{}, markContentError(configErrorf("config.schema_invalid"))
		}
		legacy = migrateV1ToV2(v1)
	case versioned && schemaVersion == 2, !versioned:
		// An unversioned document normally predates the schema marker and has
		// the version 2 shape; a field-strict decode proves that no field this
		// binary does not know is silently discarded. One written by hand in
		// the current shape only gains its marker.
		if err := decodeFrozen(payload, &legacy); err != nil {
			if !versioned {
				if current, currentErr := decodeConfig(payload); currentErr == nil {
					return current, MigrationReport{ToSchemaVersion: CurrentSchemaVersion, Items: []MigrationItem{}}, nil
				}
			}
			return Config{}, MigrationReport{}, err
		}
		if versioned && legacy.SchemaVersion != 2 {
			return Config{}, MigrationReport{}, markContentError(configErrorf("config.schema_invalid"))
		}
	default:
		return Config{}, MigrationReport{}, markContentError(configErrorf(
			"config.schema_migration_unavailable: have %d support %d",
			schemaVersion, CurrentSchemaVersion,
		))
	}
	from := schemaVersion
	if !versioned {
		from = 0
	}
	cfg, report, err := migrateV2ToV3(legacy, from)
	if err != nil {
		return Config{}, MigrationReport{}, markContentError(err)
	}
	return cfg, report, nil
}

func configSchemaFromJSON(payload []byte) (int, bool, error) {
	if err := preflightConfigJSON(payload); err != nil {
		return 0, false, err
	}
	var envelope struct {
		SchemaVersion json.RawMessage `json:"schema_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if err := decoder.Decode(&envelope); err != nil {
		return 0, false, markContentError(err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return 0, false, markContentError(err)
	}
	if len(envelope.SchemaVersion) == 0 {
		return 0, false, nil
	}
	if bytes.Equal(bytes.TrimSpace(envelope.SchemaVersion), []byte("null")) {
		return 0, false, markContentError(configErrorf("config.schema_invalid"))
	}
	var version int
	if err := json.Unmarshal(envelope.SchemaVersion, &version); err != nil || version < 1 {
		return 0, false, markContentError(configErrorf("config.schema_invalid"))
	}
	return version, true, nil
}

func load(path string) (Config, error) {
	cfg, err := loadExisting(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return Config{}, err
	}
	return cfg, nil
}

func loadExisting(path string) (Config, error) {
	b, err := readSecureFile(path)
	if err != nil {
		return Config{}, err
	}
	return decodeConfig(b)
}
func decodeConfig(b []byte) (Config, error) {
	if err := preflightConfigJSON(b); err != nil {
		return Config{}, err
	}
	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			err = configErrorf("config.schema_newer_or_unknown: %w", err)
		}
		return Config{}, markContentError(err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return Config{}, markContentError(err)
	}
	normalize(&cfg)
	if err := Validate(cfg); err != nil {
		return Config{}, markContentError(err)
	}
	return cfg, nil
}

// DecodeDocument strictly decodes one complete, runtime-valid configuration
// document.
func DecodeDocument(payload []byte) (Config, error) {
	return decodeConfig(payload)
}

// EncodeDocument normalizes and validates a configuration before producing
// its canonical persisted representation.
func EncodeDocument(cfg Config) ([]byte, error) {
	normalize(&cfg)
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return configErrorf("config.trailing_json")
		}
		return err
	}
	return nil
}

func Save(path string, cfg Config) error {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return configErrorf("config.backup_read: %w", err)
	}
	return withLockedPathKey(canonical, canonical, false, true, func(lockedPath string) error {
		return savePathUnlocked(lockedPath, cfg)
	})
}

func savePathUnlocked(path string, cfg Config) error {
	b, err := preparePathConfigPublication(path, cfg)
	if err != nil {
		return err
	}

	if previous, err := readSecureFile(path); err == nil {
		if pruneErr := pruneConfigBackups(path, maxConfigBackups-1); pruneErr != nil {
			return configErrorf("config.backup_prune: %w", pruneErr)
		}
		backup := fmt.Sprintf("%s.bak.%s", path, time.Now().UTC().Format("20060102T150405.000000000"))
		if writeErr := writeFileAtomic(backup, previous, 0o600); writeErr != nil {
			return configErrorf("config.backup_write: %w", writeErr)
		}
	} else if !os.IsNotExist(err) {
		return configErrorf("config.backup_read: %w", err)
	}
	if err := writeFileAtomic(path, b, 0o600); err != nil {
		return configErrorf("config.write: %w", err)
	}
	return nil
}

func saveMigratedPath(path string, cfg Config, source []byte) error {
	payload, err := preparePathConfigPublication(path, cfg)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path+preMigrationConfigSuffix, source, 0o600); err != nil {
		return configErrorf("config.pre_migration_write: %w", err)
	}
	if err := writeFileAtomic(path, payload, 0o600); err != nil {
		return configErrorf("config.write: %w", err)
	}
	return nil
}

// saveRestoredPath retains the most recently replaced active payload in one
// secure, non-authoritative diagnostic slot.
func saveRestoredPath(path string, cfg Config, rejected []byte) error {
	payload, err := preparePathConfigPublication(path, cfg)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path+rejectedConfigSuffix, rejected, 0o600); err != nil {
		return configErrorf("config.rejected_write: %w", err)
	}
	if err := writeFileAtomic(path, payload, 0o600); err != nil {
		return configErrorf("config.write: %w", err)
	}
	return nil
}

func pruneConfigBackups(path string, keep int) error {
	matches, err := filepath.Glob(path + ".bak.*")
	if err != nil {
		return err
	}
	sort.Strings(matches)
	remove := len(matches) - keep
	if remove <= 0 {
		return nil
	}
	for _, backup := range matches[:remove] {
		info, err := os.Lstat(backup)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to prune non-regular backup %s", filepath.Base(backup))
		}
		if err := os.Remove(backup); err != nil {
			return err
		}
	}
	return nil
}

func WithLock(path string, fn func() error) error {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return err
	}
	return withLockedPath(canonical, func(string) error { return fn() })
}

func withLockedPath(path string, fn func(string) error) error {
	return withLockedPathKey(path, path, true, true, fn)
}

func withLockedPathKey(path, ownershipKey string, acquireStable, pinPath bool, fn func(string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	pinnedPath := path
	closePinned := func() error { return nil }
	var err error
	if pinPath {
		pinnedPath, closePinned, err = pinConfigPath(path)
		if err != nil {
			return configErrorf("config.pin_path: %w", err)
		}
		defer closePinned()
	}
	var stable io.Closer
	if acquireStable {
		stable, err = stablelock.AcquirePathIdentity("config", ownershipKey, pinnedPath)
		if err != nil {
			return configErrorf("config.locked: %w", err)
		}
		defer stable.Close()
	}
	lockPath := pinnedPath + ".lock"
	f, err := openLockFile(lockPath)
	if err != nil {
		return configErrorf("config.lock_open: %w", err)
	}
	defer f.Close()
	if err := lockFileExclusiveBounded(f); err != nil {
		return configErrorf("config.locked: %w", err)
	}
	defer unlockFile(f)
	if err := f.Truncate(0); err != nil {
		return configErrorf("config.lock_metadata: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return configErrorf("config.lock_metadata: %w", err)
	}
	if _, err := fmt.Fprintf(f, "%d\n", os.Getpid()); err != nil {
		return configErrorf("config.lock_metadata: %w", err)
	}
	if err := f.Sync(); err != nil {
		return configErrorf("config.lock_metadata: %w", err)
	}
	return fn(pinnedPath)
}

// UpdateCAS is the sole read-modify-write transaction for a live config. It
// holds the process-shared file lock across load, revision validation, mutation,
// validation, backup, and atomic publication.
func UpdateCAS(path string, expectedRevision int64, mutate func(*Config) error) (UpdateResult, error) {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return UpdateResult{}, err
	}
	return updateCASWith(canonical, expectedRevision, mutate, LoadExisting, savePathUnlocked)
}

// UpdatePinnedCAS is for a daemon that already holds the lifetime ownership
// lease for canonicalKey and whose configPath is pinned to a parent directory
// handle. It still takes the per-operation file lock and all CAS checks.
func UpdatePinnedCAS(configPath, canonicalKey string, expectedRevision int64, mutate func(*Config) error) (UpdateResult, error) {
	if canonicalKey == "" {
		return UpdateResult{}, configErrorf("config.ownership_key_required")
	}
	return updateCASWithLock(configPath, expectedRevision, mutate, LoadExisting, savePathUnlocked, func(fn func(string) error) error {
		return withLockedPathKey(configPath, canonicalKey, false, false, fn)
	})
}

func confirmMigrationWrite(
	cfg Config,
	saveErr error,
	loadConfig func() (Config, error),
	syncConfigParent func() error,
) error {
	if saveErr == nil || CommitVisible(saveErr) {
		return nil
	}
	if !errors.Is(saveErr, ErrCommitOutcomeUnknown) {
		return saveErr
	}
	observed, loadErr := loadConfig()
	expected := cfg
	normalize(&expected)
	if loadErr == nil && reflect.DeepEqual(observed, expected) {
		if syncErr := syncConfigParent(); syncErr != nil {
			return errors.Join(saveErr, configErrorf("config.migration_commit_confirmation_sync: %w", syncErr))
		}
		return nil
	}
	if loadErr == nil {
		loadErr = configErrorf("config.migration_commit_confirmation_mismatch")
	}
	return errors.Join(saveErr, loadErr)
}

func updateCASWith(
	path string,
	expectedRevision int64,
	mutate func(*Config) error,
	loadConfig func(string) (Config, error),
	saveConfig func(string, Config) error,
) (UpdateResult, error) {
	return updateCASWithLock(path, expectedRevision, mutate, loadConfig, saveConfig, func(fn func(string) error) error {
		return withLockedPath(path, fn)
	})
}

func updateCASWithLock(
	path string,
	expectedRevision int64,
	mutate func(*Config) error,
	loadConfig func(string) (Config, error),
	saveConfig func(string, Config) error,
	withLock func(func(string) error) error,
) (UpdateResult, error) {
	if expectedRevision < 0 {
		return UpdateResult{}, configErrorf("config.revision_required")
	}
	if mutate == nil {
		return UpdateResult{}, configErrorf("config.mutation_required")
	}
	var result UpdateResult
	err := withLock(func(lockedPath string) error {
		cfg, err := loadConfig(lockedPath)
		if err != nil {
			return err
		}
		result.BeforeRevision = cfg.Revision
		if err := ValidateRevision(cfg, expectedRevision); err != nil {
			return err
		}
		if cfg.Revision == math.MaxInt64 {
			return configErrorf("config.revision_exhausted")
		}
		if err := mutate(&cfg); err != nil {
			return err
		}
		cfg.Revision = result.BeforeRevision + 1
		if err := Validate(cfg); err != nil {
			return err
		}
		if err := saveConfig(lockedPath, cfg); err != nil {
			if errors.Is(err, ErrCommitOutcomeUnknown) {
				observed, loadErr := loadConfig(lockedPath)
				expected := cfg
				normalize(&expected)
				if loadErr == nil && reflect.DeepEqual(observed, expected) {
					if syncErr := syncParentDirectory(filepath.Dir(lockedPath)); syncErr != nil {
						return errors.Join(err, configErrorf("config.commit_confirmation_sync: %w", syncErr))
					}
					result.AfterRevision = cfg.Revision
					return &commitVisibleError{revision: cfg.Revision, cause: err}
				}
				if loadErr == nil {
					loadErr = configErrorf("config.commit_confirmation_mismatch")
				}
				return errors.Join(err, loadErr)
			}
			return err
		}
		result.AfterRevision = cfg.Revision
		return nil
	})
	if err != nil {
		return UpdateResult{}, err
	}
	return result, nil
}

func Validate(cfg Config) error {
	if cfg.SchemaVersion != CurrentSchemaVersion {
		return configErrorf("config.schema_unsupported: have %d support %d", cfg.SchemaVersion, CurrentSchemaVersion)
	}
	if cfg.Revision < 0 {
		return configErrorf("config.revision_negative")
	}
	if err := settings.Validate(cfg.System); err != nil {
		return err
	}
	if err := validateNodeIdentity(cfg.Node); err != nil {
		return err
	}
	if err := validateRouteIntents(cfg); err != nil {
		return err
	}
	if err := ValidateUsers(cfg); err != nil {
		return err
	}
	if err := ValidateVPN(cfg); err != nil {
		return err
	}
	if err := ValidateRoutingPolicy(cfg); err != nil {
		return err
	}
	if err := validateGeoData(cfg); err != nil {
		return err
	}
	if err := validateTransit(cfg); err != nil {
		return err
	}
	if err := remotecontrol.ValidateProfiles(cfg.RemoteNodes); err != nil {
		return configErrorf("config.remote_profile_invalid")
	}
	if len(cfg.Connectivity) > connectivity.MaxLeases {
		return configErrorf("config.connectivity_limit")
	}
	for id, profile := range cfg.Connectivity {
		if !ValidInboundID(id) || connectivity.ValidateProfile(profile) != nil {
			return configErrorf("config.connectivity_profile_invalid")
		}
	}
	seenInboundKinds := make(map[string]struct{}, len(cfg.Inbounds))
	seenInboundListeners := make(map[string]string, len(cfg.Inbounds))
	for _, in := range cfg.Inbounds {
		id := EffectiveInboundID(in)
		if id == "" {
			return configErrorf("config.inbound_kind_required")
		}
		if _, duplicate := seenInboundKinds[id]; duplicate {
			return configErrorf("config.inbound_duplicate: %s", id)
		}
		seenInboundKinds[id] = struct{}{}
		if in.Enabled && in.Listen == "" && EffectiveInboundProtocol(in) != "tun" {
			return configErrorf("config.inbound_listen_required: %s", id)
		}
		if err := validateInbound(in); err != nil {
			return err
		}
		if in.Enabled && in.Listen != "" {
			listener, err := canonicalListenEndpoint(in.Listen)
			if err != nil {
				return configErrorf("config.inbound_listen_invalid: %s: %w", id, err)
			}
			if previous, conflict := seenInboundListeners[listener]; conflict {
				return configErrorf("config.inbound_listen_conflict: %s %s", previous, id)
			}
			seenInboundListeners[listener] = id
		}
	}
	return nil
}

func validateNodeIdentity(node NodeConfig) error {
	_, err := identity.ClassifyConfiguredIdentity(node.NodeID, node.PublicKey)
	if err == nil {
		return nil
	}
	if errors.Is(err, identity.ErrUnsupportedIdentitySuite) {
		return configErrorf("config.node_identity_unsupported: %w", err)
	}
	return configErrorf("config.node_identity_invalid: %w", err)
}

func ValidateRevision(cfg Config, want int64) error {
	if want >= 0 && cfg.Revision != want {
		return configErrorf("config.revision_conflict: have %d want %d", cfg.Revision, want)
	}
	return nil
}

func SortStable(cfg *Config) {
	sort.SliceStable(cfg.Inbounds, func(i, j int) bool {
		return EffectiveInboundID(cfg.Inbounds[i]) < EffectiveInboundID(cfg.Inbounds[j])
	})
}
func normalize(cfg *Config) {
	if cfg.SchemaVersion == 0 {
		cfg.SchemaVersion = CurrentSchemaVersion
	}
	cfg.System = settings.ApplyDefaults(cfg.System)
	for index := range cfg.Inbounds {
		if cfg.Inbounds[index].Purpose == "" && cfg.Inbounds[index].Kind == "node-vless" {
			cfg.Inbounds[index].Purpose = "node"
		}
	}
	SortStable(cfg)
}
func validateInbound(in InboundConfig) error {
	if in.ID != "" {
		return validateExplicitInbound(in)
	}
	// The only inbound without an ID is the historical node-vless listener.
	// The historical user SOCKS listener kept its credentials in an Xray
	// profile; schema 3 migration turns it into an explicit inbound.
	if in.Protocol != "" || in.Name != "" || in.Native != nil {
		return configErrorf("config.inbound_id_required")
	}
	if in.Kind != "node-vless" {
		return configErrorf("config.inbound_kind_unsupported: %s", in.Kind)
	}
	if in.Purpose != "node" {
		return configErrorf("config.inbound_purpose_invalid: %s", in.Purpose)
	}
	if in.RouteIntentID != "" || in.ManagedUsers {
		return configErrorf("config.inbound_node_routing_forbidden")
	}
	return validateNodeListener(in)
}

// validateNodeListener applies the transport rule of node listeners (12 §8,
// 11 §8.4): TLS 1.3 with a managed certificate or REALITY with its complete
// server material may listen anywhere; without either a node listener may
// only bind an isolated test endpoint, because Xray authentication alone
// must never become public plaintext.
func validateNodeListener(in InboundConfig) error {
	if in.CertificateID != "" && !ValidCertificateID(in.CertificateID) {
		return configErrorf("config.certificate_id_invalid")
	}
	security := NodeListenerSecurity(in)
	switch security {
	case NodeSecurityTLS, NodeSecurityNone:
	case NodeSecurityREALITY:
		if err := validateNodeREALITY(in); err != nil {
			return err
		}
	default:
		return configErrorf("config.inbound_node_security_invalid: %s", EffectiveInboundID(in))
	}
	if !in.Enabled {
		return nil
	}
	switch security {
	case NodeSecurityTLS, NodeSecurityREALITY:
		if err := ValidateTLSListenEndpoint(in.Listen); err != nil {
			return configErrorf("config.inbound_tls_listen_invalid: %w", err)
		}
	default:
		if err := ValidateIsolatedPlaintextEndpoint(in.Listen); err != nil {
			return configErrorf("config.inbound_plaintext_scope_invalid: %s: %w", EffectiveInboundID(in), err)
		}
	}
	return nil
}

// ValidateIsolatedPlaintextEndpoint confines the initial VLESS/TCP plaintext
// carrier to explicitly isolated networks. Public deployment requires a
// cryptographically protected Xray transport, which is not implemented yet.
func ValidateIsolatedPlaintextEndpoint(address string) error {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return configErrorf("config.plaintext_endpoint_invalid: host:port required")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return configErrorf("config.plaintext_endpoint_invalid: port is out of range")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return configErrorf("config.plaintext_endpoint_ip_literal_required")
	}
	if ip.IsUnspecified() {
		return configErrorf("config.plaintext_endpoint_wildcard_forbidden")
	}
	if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
		return configErrorf("config.plaintext_endpoint_private_ip_required")
	}
	return nil
}

func canonicalListenEndpoint(address string) (string, error) {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", fmt.Errorf("host:port required")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("IP literal required")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("port is out of range")
	}
	return net.JoinHostPort(ip.String(), strconv.FormatUint(port, 10)), nil
}
