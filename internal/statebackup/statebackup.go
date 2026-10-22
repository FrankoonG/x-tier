// Package statebackup exports complete protected state through the standard
// age password-encrypted format. Offline ownership and brand-new restore paths
// prevent this recovery operation from becoming an online rollback mechanism.
package statebackup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const Format = "xtier-protected-state-age-v1"
const MaxEncryptedBytes int64 = statestore.MaxSnapshotBytes + (8 << 20)
const maxTarBytes int64 = statestore.MaxSnapshotBytes + (4 << 20)
const maxManifestBytes int64 = 256 << 10
const scryptWorkFactor = 18

var ErrInvalid = errors.New("backup: invalid encrypted archive, password, or protected state")
var ErrTarget = errors.New("backup: restore requires a new directory and the original config basename on the same OS")
var ErrUnavailable = errors.New("backup: protected source or offline ownership unavailable")

type FileMetadata struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Format     string         `json:"format"`
	Version    uint32         `json:"version"`
	CreatedAt  uint64         `json:"created_at"`
	GOOS       string         `json:"goos"`
	ConfigName string         `json:"config_name"`
	ConfigKey  string         `json:"config_key"`
	StoreID    string         `json:"store_id"`
	Files      []FileMetadata `json:"files"`
}
type Report struct {
	Format         string `json:"format"`
	ConfigName     string `json:"config_name"`
	ConfigKey      string `json:"config_key"`
	StoreID        string `json:"store_id"`
	Files          int    `json:"files"`
	PlaintextBytes int64  `json:"plaintext_bytes"`
	Verified       bool   `json:"verified"`
	Restored       bool   `json:"restored"`
}
type archive struct {
	manifest Manifest
	snapshot statestore.ProtectedSnapshot
}

func (a *archive) destroy() { a.snapshot.Destroy() }
func report(m Manifest) Report {
	r := Report{Format: m.Format, ConfigName: m.ConfigName, ConfigKey: m.ConfigKey, StoreID: m.StoreID, Files: len(m.Files), Verified: true}
	for _, f := range m.Files {
		r.PlaintextBytes += f.Bytes
	}
	return r
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func password(path string) ([]byte, error) {
	raw, err := configstore.ReadProtectedFile(path, 4096)
	if err != nil {
		return nil, ErrInvalid
	}
	// Accept one conventional final line terminator, never whitespace-trim a
	// passphrase or echo its content. The age library owns its internal copies.
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	raw = bytes.TrimSuffix(raw, []byte("\r"))
	if len(raw) < 12 || !utf8.Valid(raw) || bytes.ContainsAny(raw, "\x00\r\n") {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}
func ctxOK(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func Export(ctx context.Context, sourceConfigPath, passwordFile, outputFile string) (Report, error) {
	if ctxOK(ctx) != nil {
		return Report{}, ErrInvalid
	}
	pass, err := password(passwordFile)
	if err != nil {
		return Report{}, err
	}
	defer clear(pass)
	source, err := configstore.CanonicalPath(sourceConfigPath)
	if err != nil {
		return Report{}, ErrUnavailable
	}
	owner, err := maintenancelease.Acquire(source)
	if err != nil {
		return Report{}, ErrUnavailable
	}
	defer owner.Close()
	var snapshot statestore.ProtectedSnapshot
	err = configstore.WithStoreLock(owner.Store(), func() error { var err error; snapshot, err = owner.Store().ExportProtectedSnapshot(); return err })
	if err != nil {
		return Report{}, ErrUnavailable
	}
	defer snapshot.Destroy()
	if err = validateSnapshot(ctx, snapshot); err != nil {
		return Report{}, err
	}
	a := makeArchive(snapshot, time.Now().UTC())
	sealed, err := encryptArchive(ctx, a, string(pass))
	if err != nil {
		return Report{}, err
	}
	output, err := filepath.Abs(outputFile)
	if err != nil {
		return Report{}, ErrInvalid
	}
	if err := statestore.WriteSnapshotArchiveExclusive(filepath.Clean(output), sealed); err != nil {
		return Report{}, ErrUnavailable
	}
	return report(a.manifest), nil
}

// Inspect is explicitly decrypting; no metadata is exposed outside age.
func Inspect(ctx context.Context, encryptedFile, passwordFile string) (Manifest, error) {
	a, err := readArchive(ctx, encryptedFile, passwordFile)
	if err != nil {
		return Manifest{}, err
	}
	defer a.destroy()
	return a.manifest, nil
}
func Verify(ctx context.Context, encryptedFile, passwordFile string) (Report, error) {
	a, err := readArchive(ctx, encryptedFile, passwordFile)
	if err != nil {
		return Report{}, err
	}
	defer a.destroy()
	if err := validateSnapshot(ctx, a.snapshot); err != nil {
		return Report{}, err
	}
	return report(a.manifest), nil
}

func Restore(ctx context.Context, encryptedFile, passwordFile, targetConfigPath string) (Report, error) {
	a, err := readArchive(ctx, encryptedFile, passwordFile)
	if err != nil {
		return Report{}, err
	}
	defer a.destroy()
	if a.manifest.GOOS != runtime.GOOS {
		return Report{}, ErrTarget
	}
	target, err := configstore.CanonicalPath(targetConfigPath)
	if err != nil {
		return Report{}, ErrTarget
	}
	target = filepath.Clean(target)
	if _, err := os.Lstat(filepath.Dir(target)); !errors.Is(err, os.ErrNotExist) {
		return Report{}, ErrTarget
	}
	if a.snapshot.ConfigName != filepath.Base(target) && runtime.GOOS != "windows" {
		return Report{}, ErrTarget
	}
	if err := validateSnapshot(ctx, a.snapshot); err != nil {
		return Report{}, err
	}
	return installSnapshot(ctx, target, a)
}

func makeArchive(snapshot statestore.ProtectedSnapshot, now time.Time) archive {
	m := Manifest{Format: Format, Version: 1, CreatedAt: uint64(now.Unix()), GOOS: runtime.GOOS, ConfigName: snapshot.ConfigName, ConfigKey: snapshot.ConfigKey, StoreID: snapshot.StoreID, Files: []FileMetadata{}}
	data := archiveFiles(snapshot)
	names := make([]string, 0, len(data))
	for name := range data {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		m.Files = append(m.Files, FileMetadata{name, int64(len(data[name])), digest(data[name])})
	}
	return archive{m, snapshot}
}
func archiveFiles(s statestore.ProtectedSnapshot) map[string][]byte {
	files := map[string][]byte{"config.json": s.Config, "state/manifest.v2.json": s.Manifest}
	for name, raw := range s.Objects {
		files["state/"+name] = raw
	}
	return files
}
func validArchiveName(name string) bool {
	return name == "config.json" || name == "state/manifest.v2.json" || strings.HasPrefix(name, "state/") && (statestore.SnapshotObjectName(strings.TrimPrefix(name, "state/")) || statestore.RetiredObjectName(strings.TrimPrefix(name, "state/")))
}
func encryptArchive(ctx context.Context, a archive, pass string) ([]byte, error) {
	recipient, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, ErrInvalid
	}
	recipient.SetWorkFactor(scryptWorkFactor)
	var encrypted bytes.Buffer
	writer, err := age.Encrypt(&encrypted, recipient)
	if err != nil {
		return nil, ErrInvalid
	}
	tw := tar.NewWriter(writer)
	manifestRaw, err := json.Marshal(a.manifest)
	if err != nil {
		return nil, ErrInvalid
	}
	write := func(name string, raw []byte) error {
		if err := ctxOK(ctx); err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(raw)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		_, err := tw.Write(raw)
		return err
	}
	if err := write("manifest.json", manifestRaw); err != nil {
		return nil, ErrInvalid
	}
	files := archiveFiles(a.snapshot)
	for _, file := range a.manifest.Files {
		if err := write(file.Name, files[file.Name]); err != nil {
			return nil, ErrInvalid
		}
	}
	if tw.Close() != nil || writer.Close() != nil || int64(encrypted.Len()) > MaxEncryptedBytes {
		return nil, ErrInvalid
	}
	return encrypted.Bytes(), nil
}
func readArchive(ctx context.Context, path, passwordFile string) (archive, error) {
	if ctxOK(ctx) != nil {
		return archive{}, ErrInvalid
	}
	pass, err := password(passwordFile)
	if err != nil {
		return archive{}, err
	}
	defer clear(pass)
	encrypted, err := configstore.ReadProtectedFile(path, MaxEncryptedBytes)
	if err != nil {
		return archive{}, ErrInvalid
	}
	identity, err := age.NewScryptIdentity(string(pass))
	if err != nil {
		return archive{}, ErrInvalid
	}
	identity.SetMaxWorkFactor(scryptWorkFactor)
	reader, err := age.Decrypt(bytes.NewReader(encrypted), identity)
	if err != nil {
		return archive{}, ErrInvalid
	}
	plain, err := io.ReadAll(io.LimitReader(reader, maxTarBytes+1))
	if err != nil || int64(len(plain)) > maxTarBytes {
		clear(plain)
		return archive{}, ErrInvalid
	}
	defer clear(plain)
	if ctxOK(ctx) != nil {
		return archive{}, ErrInvalid
	}
	return decodeArchive(plain)
}
func decodeArchive(raw []byte) (result archive, err error) {
	defer func() {
		if err != nil {
			result.destroy()
		}
	}()
	br := bytes.NewReader(raw)
	tr := tar.NewReader(br)
	first, err := tr.Next()
	if err != nil || first.Name != "manifest.json" || first.Size < 1 || first.Size > maxManifestBytes || !regularHeader(first) {
		return result, ErrInvalid
	}
	manifestRaw, err := io.ReadAll(tr)
	if err != nil {
		return result, ErrInvalid
	}
	defer clear(manifestRaw)
	d := json.NewDecoder(bytes.NewReader(manifestRaw))
	d.DisallowUnknownFields()
	if d.Decode(&result.manifest) != nil || d.Decode(new(any)) != io.EOF {
		return result, ErrInvalid
	}
	again, err := json.Marshal(result.manifest)
	if err != nil || !bytes.Equal(again, manifestRaw) {
		return result, ErrInvalid
	}
	m := result.manifest
	if m.Format != Format || m.Version != 1 || m.CreatedAt == 0 || m.CreatedAt >= 253402300799 || (m.GOOS != "windows" && m.GOOS != "linux" && m.GOOS != "darwin") || len(m.Files) < 2 || len(m.Files) > statestore.MaxSnapshotFiles {
		return result, ErrInvalid
	}
	result.snapshot = statestore.ProtectedSnapshot{ConfigName: m.ConfigName, ConfigKey: m.ConfigKey, StoreID: m.StoreID, Objects: map[string][]byte{}}
	previous := ""
	total := int64(0)
	// Every accepted entry is one USTAR header block plus block-padded
	// content, so the exact encoding length is known. tar.Reader treats a
	// stream that ends at an entry boundary, after one zero block, or inside
	// seekable final padding as a clean EOF; the explicit length and trailer
	// check rejects those truncated encodings.
	encoded := tarBlockSize + tarPaddedSize(first.Size)
	for _, file := range m.Files {
		if !validArchiveName(file.Name) || file.Name <= previous || file.Bytes < 0 || file.Bytes > statestore.MaxSnapshotObjectBytes || len(file.SHA256) != 64 || strings.ToLower(file.SHA256) != file.SHA256 {
			return result, ErrInvalid
		}
		previous = file.Name
		total += file.Bytes
		encoded += tarBlockSize + tarPaddedSize(file.Bytes)
		if total > statestore.MaxSnapshotBytes {
			return result, ErrInvalid
		}
		header, err := tr.Next()
		if err != nil || header.Name != file.Name || header.Size != file.Bytes || !regularHeader(header) {
			return result, ErrInvalid
		}
		data, err := io.ReadAll(tr)
		if err != nil || digest(data) != file.SHA256 {
			clear(data)
			return result, ErrInvalid
		}
		switch file.Name {
		case "config.json":
			result.snapshot.Config = data
		case "state/manifest.v2.json":
			result.snapshot.Manifest = data
		default:
			result.snapshot.Objects[strings.TrimPrefix(file.Name, "state/")] = data
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return result, ErrInvalid
	}
	if br.Len() != 0 {
		return result, ErrInvalid
	}
	encoded += 2 * tarBlockSize
	if int64(len(raw)) != encoded || !allZero(raw[encoded-2*tarBlockSize:]) {
		return result, ErrInvalid
	}
	if statestore.ValidateProtectedSnapshot(result.snapshot) != nil {
		return result, ErrInvalid
	}
	return result, nil
}

const tarBlockSize = int64(512)

func tarPaddedSize(size int64) int64 {
	return (size + tarBlockSize - 1) / tarBlockSize * tarBlockSize
}

func allZero(raw []byte) bool {
	for _, value := range raw {
		if value != 0 {
			return false
		}
	}
	return true
}

func regularHeader(h *tar.Header) bool {
	return h.Format == tar.FormatUSTAR && h.Typeflag == tar.TypeReg && h.Linkname == "" && h.Mode == 0600 && h.Uid == 0 && h.Gid == 0 && h.Uname == "" && h.Gname == "" && h.Devmajor == 0 && h.Devminor == 0 && len(h.PAXRecords) == 0 && len(h.Xattrs) == 0
}
