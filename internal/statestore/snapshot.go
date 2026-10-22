package statestore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/FrankoonG/x-tier/internal/stablelock"
)

const MaxSnapshotBytes int64 = 256 << 20
const MaxSnapshotObjectBytes int64 = 192 << 20
const MaxSnapshotFiles = 1024

var ErrSnapshot = errors.New("statestore: protected snapshot invalid or incompatible")
var ErrSnapshotPreserved = errors.New("statestore: failed snapshot staging was preserved because exclusive cleanup could not be established")

// ProtectedSnapshot is plaintext secret-bearing state. It must never be logged
// or encoded as an ordinary public JSON object. Destroy clears owned buffers.
type ProtectedSnapshot struct {
	ConfigName string
	ConfigKey  string
	StoreID    string
	Manifest   []byte
	Config     []byte
	Objects    map[string][]byte
}

func (ProtectedSnapshot) String() string               { return "[REDACTED protected state snapshot]" }
func (ProtectedSnapshot) GoString() string             { return "[REDACTED protected state snapshot]" }
func (ProtectedSnapshot) MarshalJSON() ([]byte, error) { return nil, ErrSnapshot }
func (s *ProtectedSnapshot) Destroy() {
	if s == nil {
		return
	}
	clear(s.Manifest)
	clear(s.Config)
	for name, raw := range s.Objects {
		clear(raw)
		delete(s.Objects, name)
	}
	s.Manifest = nil
	s.Config = nil
}

// Fixed objects are explicit. Future enum additions require this format's
// source inventory to be reviewed, rather than silently omitted from backup.
var snapshotObjects = []Object{ControlToken, WebToken, IdentitySeed, LastKnownGood, ConfigRevisionHighWater, RejectedConfig, PreMigrationConfig, WebAccount, WebAccountEnrollment, TLSCertificates, TLSEnrollment, UserUsage, UserUsageFence, UserUsageEnrollment, UserUsagePending, GeodataBlob, ConnectivityJournal, ConnectivityEnrollment, ForwardingJournal, ForwardingEnrollment, RealmKeyring, RealmDirectory}

// unexportedSnapshotObjects are durable objects deliberately left out of the
// snapshot. The realm fences witness this store's own commits; a restore
// without them is how a restored keyring and directory are recognised, so a
// restored node starts behind and catches up (11 §13.1, 14 §10).
var unexportedSnapshotObjects = []Object{RealmKeyringFence, RealmDirectoryFence}

func unexportedSnapshotObjectName(name string) bool {
	for _, object := range unexportedSnapshotObjects {
		if objectNameOrEmpty(object) == name {
			return true
		}
	}
	return false
}

func objectNameOrEmpty(object Object) string {
	name, _ := objectName(object)
	return name
}

func snapshotObjectNames() map[string]bool {
	result := map[string]bool{}
	for _, o := range snapshotObjects {
		name, _ := objectName(o)
		result[name] = true
	}
	return result
}
func SnapshotObjectName(name string) bool {
	return snapshotObjectNames()[name] || name == legacyMigrationIntentName || name == legacyMigrationCompleteName
}

// snapshotFileName also admits retired objects: a store that has not started
// since they were retired still holds them, and a backup taken earlier still
// carries them. They are restored as they are and set aside at the next start.
func snapshotFileName(name string) bool {
	return SnapshotObjectName(name) || RetiredObjectName(name)
}
func ValidateProtectedSnapshot(s ProtectedSnapshot) error {
	if s.ConfigName == "" || filepath.Base(s.ConfigName) != s.ConfigName || strings.ContainsAny(s.ConfigName, "/\\\x00") || len(s.Config) == 0 || len(s.Config) > 16<<20 || len(s.Manifest) == 0 || len(s.Manifest) > maxManifestSize || s.Objects == nil || len(s.Objects)+2 > MaxSnapshotFiles {
		return ErrSnapshot
	}
	m, err := decodeManifest(s.Manifest)
	if err != nil || m.Version != manifestVersion || m.Kind != manifestKind || m.ConfigKey != s.ConfigKey || m.StoreID != s.StoreID || len(m.StoreID) != 32 || strings.ToLower(m.StoreID) != m.StoreID {
		return ErrSnapshot
	}
	if _, err := hex.DecodeString(m.StoreID); err != nil {
		return ErrSnapshot
	}
	digest := sha256.Sum256([]byte("xtier/statestore/v2\x00" + s.ConfigName))
	if hex.EncodeToString(digest[:]) != s.ConfigKey {
		return ErrSnapshot
	}
	total := int64(len(s.Config) + len(s.Manifest))
	for name, raw := range s.Objects {
		if !snapshotFileName(name) || int64(len(raw)) > MaxSnapshotObjectBytes {
			return ErrSnapshot
		}
		total += int64(len(raw))
		if total > MaxSnapshotBytes {
			return ErrSnapshot
		}
	}
	return nil
}

// ExportProtectedSnapshot requires the caller's offline maintenance ownership
// and ConfigLock. Reads use pinned roots and reject links/unknown durable files.
func (s *Store) ExportProtectedSnapshot() (snapshot ProtectedSnapshot, resultErr error) {
	if s == nil {
		return ProtectedSnapshot{}, ErrSnapshot
	}
	defer func() {
		if resultErr != nil {
			snapshot.Destroy()
		}
	}()
	id, err := s.InstanceID()
	if err != nil {
		return ProtectedSnapshot{}, ErrSnapshot
	}
	snapshot = ProtectedSnapshot{ConfigName: s.configName, ConfigKey: s.configKey, StoreID: id, Objects: map[string][]byte{}}
	snapshot.Manifest, err = readFromRoot(s.state, "manifest.v2.json", maxManifestSize)
	if err != nil {
		return snapshot, ErrSnapshot
	}
	snapshot.Config, err = s.ReadConfig(16 << 20)
	if err != nil {
		return snapshot, ErrSnapshot
	}
	entries, err := fs.ReadDir(s.state.FS(), ".")
	if err != nil {
		return snapshot, ErrSnapshot
	}
	total := int64(len(snapshot.Manifest) + len(snapshot.Config))
	for _, entry := range entries {
		name := entry.Name()
		if name == "manifest.v2.json" || name == "config.lock" || name == "daemon.lock" || validBackupName(name) || strings.HasPrefix(name, ".tmp-") {
			continue
		}
		// Retired objects set aside are never exported. This is the only
		// directory the state root may hold.
		if name == LegacyDirectory && entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		if unexportedSnapshotObjectName(name) && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		if !snapshotFileName(name) || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || len(snapshot.Objects)+3 > MaxSnapshotFiles {
			return snapshot, ErrSnapshot
		}
		raw, err := readFromRoot(s.state, name, min(MaxSnapshotObjectBytes, MaxSnapshotBytes-total))
		if err != nil {
			return snapshot, ErrSnapshot
		}
		snapshot.Objects[name] = raw
		total += int64(len(raw))
	}
	if err := ValidateProtectedSnapshot(snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

// CreateSnapshotStore creates a NEW owner-only config parent; an existing
// directory is always rejected. It preserves the supplied store manifest and
// imports state objects with create-exclusive semantics. Config is deliberately
// absent until the caller completes semantic validation and publishes it last.
func CreateSnapshotStore(configPath string, snapshot ProtectedSnapshot, lock func(*os.File) (io.Closer, error)) (_ *SnapshotImport, resultErr error) {
	if lock == nil || !filepath.IsAbs(configPath) || filepath.Clean(configPath) != configPath || rejectReservedPath(configPath) != nil || ValidateProtectedSnapshot(snapshot) != nil {
		return nil, ErrSnapshot
	}
	directory := filepath.Dir(configPath)
	container := filepath.Dir(directory)
	leaf := filepath.Base(directory)
	if directory == container {
		return nil, ErrSnapshot
	}
	parent, err := openPinnedRoot(container)
	if err != nil {
		return nil, ErrSnapshot
	}
	defer parent.Close()
	if err := createSecureRootDirectory(parent, leaf); err != nil {
		return nil, ErrSnapshot
	}
	createdInfo, err := parent.Lstat(leaf)
	if err != nil {
		return nil, ErrSnapshot
	}
	var owners []io.Closer
	defer func() {
		if resultErr != nil {
			for i := len(owners) - 1; i >= 0; i-- {
				_ = owners[i].Close()
			}
		}
	}()
	owned := false
	defer func() {
		if resultErr != nil && owned {
			if info, err := parent.Lstat(leaf); err == nil && os.SameFile(info, createdInfo) {
				if err := parent.RemoveAll(leaf); err != nil {
					resultErr = errors.Join(resultErr, ErrSnapshotPreserved)
				}
			} else {
				resultErr = errors.Join(resultErr, ErrSnapshotPreserved)
			}
		} else if resultErr != nil {
			resultErr = errors.Join(resultErr, ErrSnapshotPreserved)
		}
	}()
	root, err := parent.OpenRoot(leaf)
	if err != nil {
		return nil, ErrSnapshot
	}
	defer root.Close()
	// Take the actual daemon/config object identities BEFORE any state or
	// manifest is imported. If an alias owner won the creation race, leave its
	// directory alone: this call has not written secret state there.
	parentHandle, err := root.Open(".")
	if err != nil {
		return nil, ErrSnapshot
	}
	openedInfo, err := parentHandle.Stat()
	if err != nil || !os.SameFile(createdInfo, openedInfo) {
		_ = parentHandle.Close()
		return nil, ErrSnapshot
	}
	if secureRootDirectory(root, directory, true) != nil {
		_ = parentHandle.Close()
		return nil, ErrSnapshot
	}
	key, keyErr := stableIdentityKey(parentHandle, filepath.Base(configPath))
	closeErr := parentHandle.Close()
	if keyErr != nil || closeErr != nil {
		return nil, ErrSnapshot
	}
	for _, namespace := range []string{"daemon-object", "config-object"} {
		owner, err := stablelock.Acquire(namespace, key)
		if err != nil {
			return nil, ErrSnapshot
		}
		owners = append(owners, owner)
	}
	name, err := normalizedConfigName(root, filepath.Base(configPath))
	if err != nil || name != snapshot.ConfigName {
		return nil, ErrSnapshot
	}
	digest := sha256.Sum256([]byte("xtier/statestore/v2\x00" + name))
	if hex.EncodeToString(digest[:]) != snapshot.ConfigKey {
		return nil, ErrSnapshot
	}
	stateRoot := root
	opened := []*os.Root{}
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()
	diagnostic := directory
	for _, component := range []string{DirectoryName, LayoutVersion, snapshot.ConfigKey} {
		diagnostic = filepath.Join(diagnostic, component)
		next, err := ensureDirectory(stateRoot, component, diagnostic)
		if err != nil {
			return nil, ErrSnapshot
		}
		opened = append(opened, next)
		stateRoot = next
	}
	stateDir, err := stateRoot.Open(".")
	if err != nil {
		return nil, ErrSnapshot
	}
	defer stateDir.Close()
	stateLock, err := openSecureRootFile(stateRoot, "daemon.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrSnapshot
	}
	osLease, err := lock(stateLock)
	if err != nil || osLease == nil {
		_ = stateLock.Close()
		return nil, ErrSnapshot
	}
	owners = append(owners, osLease)
	owned = true
	if err := createExclusiveInRoot(stateRoot, stateDir, "manifest.v2.json", snapshot.Manifest); err != nil {
		return nil, ErrSnapshot
	}
	names := make([]string, 0, len(snapshot.Objects))
	for name := range snapshot.Objects {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := createExclusiveInRoot(stateRoot, stateDir, name, snapshot.Objects[name]); err != nil {
			return nil, ErrSnapshot
		}
	}
	// Duplicate the already pinned directory roots. Reopening configPath here
	// would allow a renamed/replaced parent to escape the object locks above,
	// even when a copied manifest retained the same StoreID.
	store, err := bindSnapshotStore(configPath, name, snapshot.ConfigKey, diagnostic, root, stateRoot)
	if err != nil {
		return nil, ErrSnapshot
	}
	if id, err := store.InstanceID(); err != nil || id != snapshot.StoreID {
		_ = store.Close()
		return nil, ErrSnapshot
	}
	return &SnapshotImport{store: store, path: directory, created: createdInfo, config: bytes.Clone(snapshot.Config), owners: owners}, nil
}

func bindSnapshotStore(configPath, configName, configKey, statePath string, parent, state *os.Root) (*Store, error) {
	parentCopy, err := parent.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	stateCopy, err := state.OpenRoot(".")
	if err != nil {
		_ = parentCopy.Close()
		return nil, err
	}
	parentDir, err := parentCopy.Open(".")
	if err != nil {
		_ = stateCopy.Close()
		_ = parentCopy.Close()
		return nil, err
	}
	stateDir, err := stateCopy.Open(".")
	if err != nil {
		_ = parentDir.Close()
		_ = stateCopy.Close()
		_ = parentCopy.Close()
		return nil, err
	}
	return &Store{configPath: configPath, configLeaf: filepath.Base(configPath), configName: configName, configKey: configKey, statePath: statePath, parent: parentCopy, state: stateCopy, parentDir: parentDir, stateDir: stateDir}, nil
}

// SnapshotImport can only own a newly created directory. Abort verifies the
// directory identity before removing staged plaintext and never removes a
// successfully published restore. Close releases handles without publishing.
type SnapshotImport struct {
	mu        sync.Mutex
	store     *Store
	path      string
	created   os.FileInfo
	config    []byte
	published bool
	owners    []io.Closer
}

func (i *SnapshotImport) Store() *Store {
	if i == nil {
		return nil
	}
	return i.store
}

// SetPendingConfig replaces only the still-unpublished config for a migration
// into a new directory. The caller must validate the candidate and update its
// protected revision/credential evidence before PublishConfig. Identity-bearing
// store objects and ownership remain those of the original protected snapshot.
func (i *SnapshotImport) SetPendingConfig(raw []byte) error {
	if i == nil || len(raw) == 0 || len(raw) > 16<<20 {
		return ErrSnapshot
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.published || i.store == nil {
		return ErrSnapshot
	}
	if _, err := i.store.ReadConfig(16 << 20); !errors.Is(err, fs.ErrNotExist) {
		return ErrSnapshot
	}
	clear(i.config)
	i.config = bytes.Clone(raw)
	return nil
}

func (i *SnapshotImport) PublishConfig() error {
	if i == nil {
		return ErrSnapshot
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.published || i.store == nil {
		return ErrSnapshot
	}
	if err := i.checkPublishedPath(); err != nil {
		return err
	}
	if err := i.store.CreateConfigExclusive(i.config); err != nil {
		if observed, readErr := i.store.ReadConfig(16 << 20); readErr == nil {
			defer clear(observed)
			if bytes.Equal(observed, i.config) {
				i.published = true
				clear(i.config)
				i.config = nil
				return errors.Join(err, ErrCommitOutcomeUnknown)
			}
		}
		return err
	}
	i.published = true
	clear(i.config)
	i.config = nil
	if err := i.checkPublishedPath(); err != nil {
		return errors.Join(ErrCommitOutcomeUnknown, err)
	}
	return nil
}

func (i *SnapshotImport) checkPublishedPath() error {
	parent, err := openPinnedRoot(filepath.Dir(i.path))
	if err != nil {
		return errors.Join(ErrSnapshot, ErrSnapshotPreserved)
	}
	defer parent.Close()
	info, err := parent.Lstat(filepath.Base(i.path))
	if err != nil || !os.SameFile(info, i.created) || info.Mode()&os.ModeSymlink != 0 {
		return errors.Join(ErrSnapshot, ErrSnapshotPreserved)
	}
	return nil
}
func (i *SnapshotImport) Close() error {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	clear(i.config)
	i.config = nil
	var err error
	if i.store != nil {
		err = i.store.Close()
	}
	for n := len(i.owners) - 1; n >= 0; n-- {
		err = errors.Join(err, i.owners[n].Close())
	}
	i.owners = nil
	return err
}
func (i *SnapshotImport) Abort() error {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	defer func() {
		for n := len(i.owners) - 1; n >= 0; n-- {
			_ = i.owners[n].Close()
		}
		i.owners = nil
	}()
	clear(i.config)
	i.config = nil
	if i.store != nil {
		if err := i.store.Close(); err != nil {
			return err
		}
	}
	if i.published {
		return ErrSnapshot
	}
	parent, err := openPinnedRoot(filepath.Dir(i.path))
	if err != nil {
		return ErrSnapshot
	}
	defer parent.Close()
	name := filepath.Base(i.path)
	info, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, i.created) || info.Mode()&os.ModeSymlink != 0 {
		return ErrSnapshot
	}
	if err := parent.RemoveAll(name); err != nil {
		return errors.Join(err, ErrSnapshotPreserved)
	}
	return nil
}

// ValidateSnapshotConfig publishes the exact config inside a disposable staged
// import so existing semantic readers can validate it. Abort remains permitted;
// callers must not use this method on the final installation target.
func (i *SnapshotImport) ValidateSnapshotConfig() error {
	if i == nil {
		return ErrSnapshot
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.published || i.store == nil {
		return ErrSnapshot
	}
	return i.store.CreateConfigExclusive(i.config)
}

// WriteSnapshotArchiveExclusive creates only a caller-selected output filename
// using the same no-follow/owner-only primitives as state objects. Data must be
// encrypted before it reaches this API; it never replaces an existing target.
func WriteSnapshotArchiveExclusive(path string, encrypted []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(encrypted) == 0 {
		return ErrSnapshot
	}
	root, err := openPinnedRoot(filepath.Dir(path))
	if err != nil {
		return ErrSnapshot
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return ErrSnapshot
	}
	defer directory.Close()
	return createExclusiveInRoot(root, directory, filepath.Base(path), encrypted)
}

// EqualProtectedSnapshots is for integrity checks, never an authorization or
// rollback decision. Callers retain all external fences and admission leases.
func EqualProtectedSnapshots(a, b ProtectedSnapshot) bool {
	if a.ConfigName != b.ConfigName || a.ConfigKey != b.ConfigKey || a.StoreID != b.StoreID || !bytes.Equal(a.Manifest, b.Manifest) || !bytes.Equal(a.Config, b.Config) || len(a.Objects) != len(b.Objects) {
		return false
	}
	for name, raw := range a.Objects {
		other, ok := b.Objects[name]
		if !ok || !bytes.Equal(raw, other) {
			return false
		}
	}
	return true
}
