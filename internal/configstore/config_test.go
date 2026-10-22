package configstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

const testLegacyNodeID = "node-0123456789abcdef0123456789abcdef"

func TestDocumentCodecIsStrictAndCanonical(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Revision = 7
	cfg.Node.DisplayName = "codec"
	payload, err := EncodeDocument(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		t.Fatalf("encoded document is not newline terminated: %q", payload)
	}
	decoded, err := DecodeDocument(payload)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Revision != 7 || decoded.Node.DisplayName != "codec" {
		t.Fatalf("decoded document = %+v", decoded)
	}

	unknown := bytes.Replace(payload, []byte("\n}"), []byte(",\n  \"future\": true\n}"), 1)
	if bytes.Equal(unknown, payload) {
		t.Fatal("unknown-field fixture did not modify the document")
	}
	if _, err := DecodeDocument(unknown); err == nil || !IsContentError(err) {
		t.Fatalf("unknown field error=%v, want classified content error", err)
	}
	trailing := append(append([]byte(nil), payload...), []byte("{}")...)
	if _, err := DecodeDocument(trailing); err == nil || !IsContentError(err) {
		t.Fatalf("trailing JSON error=%v, want classified content error", err)
	}
}

func TestConfigJSONRejectsDuplicateObjectFieldsRecursively(t *testing.T) {
	tests := []struct {
		name      string
		payload   string
		sensitive []string
	}{
		{
			name:      "schema version",
			payload:   `{"schema_version":3,"schema_version":1,"revision":0,"node":{},"system":{}}`,
			sensitive: []string{"schema_version"},
		},
		{
			name: "top-level grants field",
			payload: `{"schema_version":3,"revision":0,"node":{},"system":{},` +
				`"node_egress_grants":{},"node_egress_grants":{"secret-peer":{}}}`,
			sensitive: []string{"node_egress_grants", "secret-peer"},
		},
		{
			name: "grant map key",
			payload: `{"schema_version":3,"revision":0,"node":{},"system":{},"node_egress_grants":{` +
				`"secret-peer":{"source_node_id":"secret-peer","network":"tcp","allow_ports":[]},` +
				`"secret-peer":{"source_node_id":"secret-peer","network":"tcp","allow_ports":[]}}}`,
			sensitive: []string{"secret-peer"},
		},
		{
			name: "nested grant field",
			payload: `{"schema_version":3,"revision":0,"node":{},"system":{},"node_egress_grants":{` +
				`"node-a":{"source_node_id":"node-a","network":"tcp","network":"secret-network","allow_ports":[]}}}`,
			sensitive: []string{"network", "secret-network"},
		},
		{
			name: "grant port field in array",
			payload: `{"schema_version":3,"revision":0,"node":{},"system":{},"node_egress_grants":{` +
				`"node-a":{"source_node_id":"node-a","network":"tcp","allow_ports":[{"from":443,"\u0066rom":8443,"to":443}]}}}`,
			sensitive: []string{"from", "8443"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := DecodeDocument([]byte(test.payload))
			assertDuplicateConfigFieldError(t, err, test.sensitive...)
		})
	}
}

func TestDuplicateFieldPreflightCoversSchemaAndVersionedDecoders(t *testing.T) {
	current := []byte(`{"schema_version":3,"revision":0,"node":{"display_name":"first","display_name":"secret-current"},"system":{}}`)
	legacy := []byte(`{"schema_version":1,"revision":0,"node":{"display_name":"first","display_name":"secret-legacy"},"system":{}}`)

	if _, _, err := configSchemaFromJSON(current); err == nil {
		t.Fatal("configSchemaFromJSON accepted duplicate nested field")
	} else {
		assertDuplicateConfigFieldError(t, err, "display_name", "secret-current")
	}
	if _, err := decodeConfig(current); err == nil {
		t.Fatal("decodeConfig accepted duplicate nested field")
	} else {
		assertDuplicateConfigFieldError(t, err, "display_name", "secret-current")
	}
	if _, err := decodeMigratableConfig(legacy, 1, true); err == nil {
		t.Fatal("v1 decode accepted duplicate nested field")
	} else {
		assertDuplicateConfigFieldError(t, err, "display_name", "secret-legacy")
	}
}

func assertDuplicateConfigFieldError(t *testing.T, err error, sensitive ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("duplicate field was accepted")
	}
	if !IsContentError(err) {
		t.Fatalf("error %T = %v, want content error", err, err)
	}
	var coded interface{ PublicErrorCode() string }
	if !errors.As(err, &coded) {
		t.Fatalf("error %T = %v, want public error code", err, err)
	}
	if got := coded.PublicErrorCode(); got != "config.json_duplicate_field" {
		t.Fatalf("public error code = %q, want config.json_duplicate_field", got)
	}
	if got := err.Error(); got != "config.json_duplicate_field" {
		t.Fatalf("error text = %q, want stable duplicate-field error", got)
	}
	for _, value := range sensitive {
		if strings.Contains(err.Error(), value) {
			t.Fatalf("error text leaked sensitive JSON content %q: %v", value, err)
		}
	}
}

func TestLoadExistingRejectsMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	if _, err := LoadExisting(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadExisting error = %v, want os.ErrNotExist", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Revision != 0 || cfg.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("Load default = %+v", cfg)
	}
}
func TestLoadExistingClassifiesContentFailuresWithoutClassifyingIO(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := LoadExisting(missing); err == nil || IsContentError(err) {
		t.Fatalf("missing config error = %v, want non-content I/O error", err)
	}

	root := t.TempDir()
	malformed := filepath.Join(root, "malformed.json")
	if err := Save(malformed, DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(malformed, []byte(`{"schema_version":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExisting(malformed); err == nil || !IsContentError(err) {
		t.Fatalf("malformed config error = %v, want content classification", err)
	}

	invalid := DefaultConfig()
	invalid.Inbounds = []InboundConfig{
		{Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:1080"},
		{Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:2080"},
	}
	payload, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	invalidPath := filepath.Join(root, "invalid.json")
	if err := Save(invalidPath, DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExisting(invalidPath); err == nil || !IsContentError(err) || !strings.Contains(err.Error(), "config.inbound_duplicate") {
		t.Fatalf("invalid config error = %v, want classified duplicate inbound", err)
	}
}

func TestSaveLoadRevisionAndBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Revision = 1
	cfg.Node.NodeID = testLegacyNodeID
	cfg.Node.DisplayName = "alpha"
	if err := Save(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	cfg.Revision = 2
	if err := Save(path, cfg); err != nil {
		t.Fatalf("save second: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Revision != 2 {
		t.Fatalf("revision = %d", got.Revision)
	}
	matches, err := filepath.Glob(path + ".bak.*")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("expected backup file")
	}
	if _, err := readSecureFile(matches[0]); err != nil {
		t.Fatalf("backup security: %v", err)
	}
}

func TestSaveRetainsBoundedBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	for revision := int64(0); revision < maxConfigBackups+4; revision++ {
		cfg.Revision = revision
		if err := Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	matches, err := filepath.Glob(path + ".bak.*")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != maxConfigBackups {
		t.Fatalf("backup count=%d, want %d", len(matches), maxConfigBackups)
	}
}

func TestWithLockIgnoresStaleLockFileAndRejectsLiveOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := WithLock(path, func() error { return nil }); err != nil {
		t.Fatalf("create stale lock fixture: %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- WithLock(path, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	if err := WithLock(path, func() error { return nil }); err == nil || !strings.Contains(err.Error(), "config.locked") {
		t.Fatalf("concurrent WithLock error = %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := WithLock(path, func() error { return nil }); err != nil {
		t.Fatalf("lock was not released: %v", err)
	}
}

func TestWithLockRejectsSymlinkWithoutChangingTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	target := filepath.Join(dir, "must-not-change")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := path + ".lock"
	if err := os.Symlink(target, lockPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := WithLock(path, func() error { return nil }); err == nil {
		t.Fatal("WithLock accepted a symlink")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "original" {
		t.Fatalf("symlink target was modified: %q", contents)
	}
}

func TestUpdateCASOwnsRevisionAndRejectsStaleWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Node.NodeID = testLegacyNodeID
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	result, err := UpdateCAS(path, 0, func(candidate *Config) error {
		candidate.Revision = 99
		candidate.Node.DisplayName = "first"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.BeforeRevision != 0 || result.AfterRevision != 1 {
		t.Fatalf("revision transition = %+v", result)
	}
	called := false
	if _, err := UpdateCAS(path, 0, func(*Config) error {
		called = true
		return nil
	}); err == nil || !strings.Contains(err.Error(), "config.revision_conflict") {
		t.Fatalf("stale update error = %v", err)
	}
	if called {
		t.Fatal("stale mutation callback was called")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != 1 || loaded.Node.DisplayName != "first" {
		t.Fatalf("committed config = %+v", loaded)
	}
}

func TestUpdateCASRejectsMissingRevisionAndMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if _, err := UpdateCAS(path, -1, func(*Config) error { return nil }); err == nil || !strings.Contains(err.Error(), "config.revision_required") {
		t.Fatalf("missing revision error = %v", err)
	}
	if _, err := UpdateCAS(path, 0, nil); err == nil || !strings.Contains(err.Error(), "config.mutation_required") {
		t.Fatalf("missing mutation error = %v", err)
	}
}

func TestUpdateCASRejectsMissingLiveConfigWithoutRecreatingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	called := false
	if _, err := UpdateCAS(path, 0, func(*Config) error {
		called = true
		return nil
	}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("UpdateCAS error = %v, want os.ErrNotExist", err)
	}
	if called {
		t.Fatal("mutation callback was called for a missing live config")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing live config was recreated: %v", err)
	}
}

func TestUpdateCASReportsUnknownEvenWhenVisibleCommitCanBeConfirmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Node.NodeID = testLegacyNodeID
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	result, err := updateCASWith(path, 0, func(candidate *Config) error {
		candidate.Node.DisplayName = "committed"
		return nil
	}, Load, func(path string, candidate Config) error {
		if err := savePathUnlocked(path, candidate); err != nil {
			return err
		}
		return fmt.Errorf("%w: injected parent sync failure", ErrCommitOutcomeUnknown)
	})
	if !errors.Is(err, ErrCommitOutcomeUnknown) || !strings.Contains(err.Error(), "config.commit_visible_and_resynced") {
		t.Fatalf("error = %v, want visible but durability-unknown commit", err)
	}
	if result != (UpdateResult{}) {
		t.Fatalf("public result on unknown outcome = %+v", result)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != 1 || loaded.Node.DisplayName != "committed" {
		t.Fatalf("visible commit = %+v", loaded)
	}
}

func TestUpdateCASKeepsUnknownOutcomeWhenRevisionCannotBeConfirmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Node.NodeID = testLegacyNodeID
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loadCalls := 0
	_, err := updateCASWith(path, 0, func(candidate *Config) error {
		candidate.Node.DisplayName = "uncertain"
		return nil
	}, func(path string) (Config, error) {
		loadCalls++
		if loadCalls == 1 {
			return Load(path)
		}
		return Config{}, errors.New("injected verification read failure")
	}, func(string, Config) error {
		return fmt.Errorf("%w: injected parent sync failure", ErrCommitOutcomeUnknown)
	})
	if !errors.Is(err, ErrCommitOutcomeUnknown) || !strings.Contains(err.Error(), "verification read failure") {
		t.Fatalf("error = %v, want unknown outcome and verification error", err)
	}
}

func TestUpdateCASDoesNotConfirmDifferentContentAtSameRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Node.NodeID = testLegacyNodeID
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loadCalls := 0
	_, err := updateCASWith(path, 0, func(candidate *Config) error {
		candidate.Node.DisplayName = "expected"
		return nil
	}, func(path string) (Config, error) {
		loadCalls++
		if loadCalls == 1 {
			return Load(path)
		}
		other, err := Load(path)
		other.Revision = 1
		other.Node.DisplayName = "different"
		return other, err
	}, func(string, Config) error {
		return fmt.Errorf("%w: injected parent sync failure", ErrCommitOutcomeUnknown)
	})
	if !errors.Is(err, ErrCommitOutcomeUnknown) || !strings.Contains(err.Error(), "config.commit_confirmation_mismatch") {
		t.Fatalf("error = %v, want unknown outcome and content mismatch", err)
	}
}

func TestUpdateCASRejectsRevisionExhaustionBeforeMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := DefaultConfig()
	cfg.Revision = math.MaxInt64
	cfg.Node.NodeID = testLegacyNodeID
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	called := false
	if _, err := UpdateCAS(path, math.MaxInt64, func(*Config) error {
		called = true
		return nil
	}); err == nil || !strings.Contains(err.Error(), "config.revision_exhausted") {
		t.Fatalf("revision exhaustion error = %v", err)
	}
	if called {
		t.Fatal("mutation callback ran after revision exhaustion")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != math.MaxInt64 {
		t.Fatalf("revision changed to %d", loaded.Revision)
	}
}

func TestAtomicWriteReplaceFailurePreservesTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := writeFileAtomic(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	replaceErr := errors.New("simulated interruption before replace")
	err := writeFileAtomicWith(path, []byte("new"), 0o600, func(_, _ string) error {
		return replaceErr
	})
	if !errors.Is(err, replaceErr) {
		t.Fatalf("write error = %v, want %v", err, replaceErr)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("target = %q, want old content", got)
	}
	temps, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".config.json.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(temps) != 0 {
		t.Fatalf("temporary files left behind: %v", temps)
	}
}

func TestAtomicWriteRejectsSymlinkWithoutChangingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := writeFileAtomic(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "backup-alias")
	if err := os.Symlink(target, alias); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := writeFileAtomic(alias, []byte("replacement"), 0o600); err == nil {
		t.Fatal("atomic write accepted a symlink target")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "original" {
		t.Fatalf("symlink target changed: %q", contents)
	}
}

func TestLoadRejectsUnknownFieldAndTrailingJSON(t *testing.T) {
	tests := map[string]string{
		"unknown":  `{"revision":0,"node":{},"system":{},"unexpected":true}`,
		"trailing": `{"revision":0,"node":{},"system":{}} {}`,
	}
	for name, contents := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := writeFileAtomic(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("expected strict load error")
			}
		})
	}
}

func TestLoadRejectsOversizedConfigBeforeJSONParsing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	if err := writeFileAtomic(path, make([]byte, maxConfigFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "config.file_too_large") {
		t.Fatalf("oversized config error = %v", err)
	}
}

func TestLoadOrMigrateRejectsUnknownUnversionedFieldWithoutRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	legacy := []byte(`{"revision":7,"node":{},"system":{},"future_extension":{"enabled":true}}`)
	if err := writeFileAtomic(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("strict legacy load error = %v", err)
	}
	if _, migrated, err := LoadOrMigrate(path); err == nil || migrated || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unsafe migration migrated=%v err=%v", migrated, err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, legacy) {
		t.Fatalf("rejected config was rewritten: before=%s after=%s", legacy, payload)
	}
	backups, err := filepath.Glob(path + ".bak.*")
	if err != nil || len(backups) != 0 {
		t.Fatalf("rejected config created backups=%v err=%v", backups, err)
	}
}

func TestLoadOrMigrateV1RejectsEveryUnknownExtensionWithoutRewrite(t *testing.T) {
	fixtures := map[string][]byte{
		"top level": []byte(`{"schema_version":1,"revision":7,"node":{},"system":{},"future":true}`),
		"nested":    []byte(`{"schema_version":1,"revision":7,"node":{"future":true},"system":{}}`),
		"v2 grant":  []byte(`{"schema_version":1,"revision":7,"node":{},"system":{},"node_egress_grants":{}}`),
	}
	for name, payload := range fixtures {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := writeFileAtomic(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, migrated, err := LoadOrMigrate(path); err == nil || migrated || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("migration result migrated=%v err=%v", migrated, err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, payload) {
				t.Fatalf("rejected v1 was rewritten: before=%s after=%s", payload, after)
			}
		})
	}
}

func TestLoadOrMigrateV1RevisionExhaustionDoesNotRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	payload := []byte(fmt.Sprintf(`{"schema_version":1,"revision":%d,"node":{},"system":{}}`, int64(math.MaxInt64)))
	if err := writeFileAtomic(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, migrated, err := LoadOrMigrate(path); err == nil || migrated || !strings.Contains(err.Error(), "config.revision_exhausted") {
		t.Fatalf("migration result migrated=%v err=%v", migrated, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, payload) {
		t.Fatalf("revision-exhausted v1 was rewritten: before=%s after=%s", payload, after)
	}
}

func TestLoadOrMigrateNeverRewritesCurrentUnknownOrNewerSchema(t *testing.T) {
	for name, payload := range map[string][]byte{
		"current unknown": []byte(`{"schema_version":3,"revision":7,"node":{},"system":{},"typo":true}`),
		"newer schema":    []byte(`{"schema_version":4,"revision":7,"node":{},"system":{},"future":true}`),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := writeFileAtomic(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, migrated, err := LoadOrMigrate(path); err == nil || migrated {
				t.Fatalf("unsafe migration migrated=%v err=%v", migrated, err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, payload) {
				t.Fatalf("rejected config was rewritten: before=%s after=%s", payload, after)
			}
			backups, err := filepath.Glob(path + ".bak.*")
			if err != nil || len(backups) != 0 {
				t.Fatalf("rejected config created backups=%v err=%v", backups, err)
			}
		})
	}
}

func TestLoadOrMigrateDoesNotRelaxMalformedOrTrailingJSON(t *testing.T) {
	for name, payload := range map[string]string{
		"malformed": `{"revision":0,"node":{},"system":{},`,
		"trailing":  `{"revision":0,"node":{},"system":{},"removed":true} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := writeFileAtomic(path, []byte(payload), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, migrated, err := LoadOrMigrate(path); err == nil || migrated {
				t.Fatalf("unsafe migration migrated=%v err=%v", migrated, err)
			}
		})
	}
}

func TestCanonicalPathResolvesExistingParentAliasAndAllowsMissingTarget(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, alias); err != nil {
		t.Skipf("directory symlink unavailable: %v", err)
	}

	got, err := CanonicalPath(filepath.Join(alias, "missing", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	canonicalParent, err := filepath.EvalSymlinks(realParent)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(canonicalParent, "missing", "config.json")
	if filepath.Clean(got) != filepath.Clean(want) {
		t.Fatalf("canonical path = %q, want %q", got, want)
	}
}

func TestCanonicalPathRejectsFileAsExistingParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(parent, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalPath(filepath.Join(parent, "config.json")); err == nil {
		t.Fatal("CanonicalPath accepted a regular file as a parent")
	}
}

func TestSaveReportsBackupReadFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	err := Save(path, DefaultConfig())
	if err == nil || !strings.Contains(err.Error(), "config.backup_read") {
		t.Fatalf("save error = %v, want backup read error", err)
	}
}

func TestValidateNodeIdentityClassification(t *testing.T) {
	raw := make([]byte, identity.SeedSize)
	for index := range raw {
		raw[index] = byte(index + 1)
	}
	seed, err := identity.NewNodeSeed(raw)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	public := derived.Public()

	tests := []struct {
		name      string
		node      NodeConfig
		wantError string
	}{
		{name: "uninitialized"},
		{name: "v2", node: NodeConfig{NodeID: public.NodeID.String(), PublicKey: public.PublicKey}},
		{name: "legacy", node: NodeConfig{NodeID: testLegacyNodeID}},
		{name: "v2 mismatch", node: NodeConfig{NodeID: public.NodeID.String(), PublicKey: strings.Repeat("a", 52)}, wantError: "config.node_identity_invalid"},
		{name: "legacy public key", node: NodeConfig{NodeID: testLegacyNodeID, PublicKey: "legacy-public-key"}, wantError: "config.node_identity_invalid"},
		{name: "arbitrary legacy", node: NodeConfig{NodeID: "legacy-random-id"}, wantError: "config.node_identity_invalid"},
		{name: "public key only", node: NodeConfig{PublicKey: public.PublicKey}, wantError: "config.node_identity_invalid"},
		{name: "unknown suite", node: NodeConfig{NodeID: "xtier-v3-ed25519-unknown", PublicKey: public.PublicKey}, wantError: "config.node_identity_unsupported"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Node = tc.node
			err := Validate(cfg)
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("valid identity rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v, want %s", err, tc.wantError)
			}
		})
	}
}

func TestValidateConfinesPlaintextEndpointsToIsolatedPrivateAddresses(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{name: "wildcard node inbound", mutate: func(cfg *Config) {
			cfg.Inbounds = append(cfg.Inbounds, InboundConfig{Kind: "node-vless", Purpose: "node", Listen: "0.0.0.0:2443", Enabled: true})
		}, want: "config.plaintext_endpoint_wildcard_forbidden"},
		{name: "public node inbound", mutate: func(cfg *Config) {
			cfg.Inbounds = append(cfg.Inbounds, InboundConfig{Kind: "node-vless", Purpose: "node", Listen: "203.0.113.9:2443", Enabled: true})
		}, want: "config.plaintext_endpoint_private_ip_required"},
		{name: "public explicit node inbound", mutate: func(cfg *Config) {
			cfg.Inbounds = append(cfg.Inbounds, InboundConfig{ID: "node-trojan", Protocol: "trojan", Purpose: "node", Listen: "203.0.113.9:2444", Enabled: true})
		}, want: "config.plaintext_endpoint_private_ip_required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validRuntimeConfigForValidation()
			tc.mutate(&cfg)
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %s", err, tc.want)
			}
		})
	}
}
func TestValidateRejectsDuplicateInboundKinds(t *testing.T) {
	cfg := validRuntimeConfigForValidation()
	duplicate := cfg.Inbounds[0]
	duplicate.Listen = "127.0.0.1:2080"
	duplicate.Enabled = false
	cfg.Inbounds = append(cfg.Inbounds, duplicate)
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "config.inbound_duplicate") {
		t.Fatalf("error = %v, want duplicate inbound rejection", err)
	}
}

func TestValidateRejectsEnabledInboundListenConflict(t *testing.T) {
	cfg := validRuntimeConfigForValidation()
	cfg.Inbounds = append(cfg.Inbounds, InboundConfig{
		Kind: "node-vless", Purpose: "node", Listen: "127.0.0.1:1080", Enabled: true,
	})
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "config.inbound_listen_conflict") {
		t.Fatalf("error = %v, want inbound listener conflict", err)
	}

	cfg.Inbounds[1].Enabled = false
	if err := Validate(cfg); err != nil {
		t.Fatalf("disabled inbound reserved a listener: %v", err)
	}
}
func TestSortStablePreservesEquivalentInboundOrder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Inbounds = []InboundConfig{
		{Kind: "socks", Listen: "127.0.0.1:1080"},
		{Kind: "node-vless", Listen: "127.0.0.1:2443"},
		{Kind: "socks", Listen: "127.0.0.1:2080"},
	}
	SortStable(&cfg)
	if cfg.Inbounds[1].Listen != "127.0.0.1:1080" || cfg.Inbounds[2].Listen != "127.0.0.1:2080" {
		t.Fatalf("equivalent inbound order changed: %+v", cfg.Inbounds)
	}
}

func TestConfirmMigrationWriteRequiresMatchingDurablePublication(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Revision = 8
	unknown := fmt.Errorf("%w: injected publication uncertainty", ErrCommitOutcomeUnknown)

	loadCalls := 0
	syncCalls := 0
	if err := confirmMigrationWrite(cfg, unknown, func() (Config, error) {
		loadCalls++
		return cfg, nil
	}, func() error {
		syncCalls++
		return nil
	}); err != nil {
		t.Fatalf("confirmed migration publication: %v", err)
	}
	if loadCalls != 1 || syncCalls != 1 {
		t.Fatalf("confirmation calls = load:%d sync:%d", loadCalls, syncCalls)
	}

	different := cfg
	different.Node.DisplayName = "different"
	if err := confirmMigrationWrite(cfg, unknown, func() (Config, error) {
		return different, nil
	}, func() error {
		t.Fatal("mismatched publication was synced")
		return nil
	}); !errors.Is(err, ErrCommitOutcomeUnknown) || !strings.Contains(err.Error(), "config.migration_commit_confirmation_mismatch") {
		t.Fatalf("mismatched publication error = %v", err)
	}

	if err := confirmMigrationWrite(cfg, unknown, func() (Config, error) {
		return cfg, nil
	}, func() error {
		return errors.New("injected sync failure")
	}); !errors.Is(err, ErrCommitOutcomeUnknown) || !strings.Contains(err.Error(), "config.migration_commit_confirmation_sync") {
		t.Fatalf("unsynced publication error = %v", err)
	}

	visible := &commitVisibleError{revision: cfg.Revision, cause: errors.New("injected backup prune failure")}
	if err := confirmMigrationWrite(cfg, visible, func() (Config, error) {
		t.Fatal("already visible publication was reloaded")
		return Config{}, nil
	}, func() error {
		t.Fatal("already durable publication was resynced")
		return nil
	}); err != nil {
		t.Fatalf("visible migration publication remained fatal: %v", err)
	}
}

func validRuntimeConfigForValidation() Config {
	cfg := DefaultConfig()
	cfg.Inbounds = []InboundConfig{{
		ID: "user-socks", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:1080", Enabled: true,
		Native: &NativeInbound{Settings: json.RawMessage(`{"auth":"password","accounts":[{"user":"terminal","pass":"entry-secret"}],"udp":false}`)},
	}}
	return cfg
}
