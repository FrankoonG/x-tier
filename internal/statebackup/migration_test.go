package statebackup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/legacyimport"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

func migrationFixture(t *testing.T, fixture *backupFixture) MigrationOptions {
	t.Helper()
	legacy := []byte(`users:
  - {id: imported, username: imported, password: synthetic-import-password, enabled: true, traffic_limit: 8000, traffic_used: 3456}
proxies:
  - {id: import-socks, protocol: socks5, listen: "127.0.0.1:19490", enabled: true}
dns_resolver: {enabled: false}
`)
	base, err := configstore.LoadStoreExisting(fixture.store)
	if err != nil {
		t.Fatal(err)
	}
	// ApplyMigration compares the plan target with the canonical source path,
	// as the CLI that writes plans does. A temporary directory may be named
	// through an alias (a Windows 8.3 short name), so canonicalize it here.
	target, err := configstore.CanonicalPath(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	plan, report, err := legacyimport.Preview(legacy, base, legacyimport.Options{TargetConfigPath: target})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.RequireConfigApplicable(); err != nil {
		t.Fatal("fixture contains an unsupported config conversion", err)
	}
	encoded, err := legacyimport.EncodePrivate(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	parent := t.TempDir()
	legacyPath, planPath := filepath.Join(parent, "legacy.yaml"), filepath.Join(parent, "plan.json")
	protectedTestFile(t, legacyPath, legacy)
	protectedTestFile(t, planPath, encoded)
	return MigrationOptions{SourceConfigPath: fixture.config, LegacyFile: legacyPath, PlanFile: planPath, ApprovedPlanSHA256: report.PlanSHA256, ExpectedRevision: base.Revision, TargetConfigPath: filepath.Join(parent, "migrated", filepath.Base(fixture.config)), PasswordFile: fixture.password, BackupOutput: filepath.Join(parent, "before-migration.age")}
}

func TestMigrationPublishesConfigLastWithExactImportedUsageAndBackup(t *testing.T) {
	fixture := newBackupFixture(t)
	options := migrationFixture(t, fixture)
	before, err := fixture.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer before.Destroy()
	report, err := ApplyMigration(context.Background(), options)
	if err != nil || !report.Applied || report.AfterRevision != report.BeforeRevision+1 || report.UsageEntries != 1 {
		t.Fatal("migration did not publish the validated target", err)
	}
	after, err := fixture.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer after.Destroy()
	if !statestore.EqualProtectedSnapshots(before, after) {
		t.Fatal("migration changed the source protected state")
	}
	if _, err := Verify(context.Background(), options.BackupOutput, options.PasswordFile); err != nil {
		t.Fatal("pre-migration encrypted backup was not valid", err)
	}
	store, err := statestore.Open(options.TargetConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Revision != report.AfterRevision || cfg.Users["imported"].TrafficLimitBytes != 8000 || configstore.ValidateStoredRevisionEvidence(store, cfg) != nil {
		t.Fatal("target config/revision evidence did not agree")
	}
	if id, err := store.InstanceID(); err != nil || id != before.StoreID {
		t.Fatal("store identity changed across migration")
	}
	manager, err := userruntime.New(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close(context.Background())
	usage := manager.Snapshot("imported")
	if len(usage) != 1 || usage[0].ImportedBytes != 3456 || usage[0].UploadBytes != 0 || usage[0].DownloadBytes != 0 {
		t.Fatal("legacy total was reset or misrepresented as directional traffic")
	}
}

func TestMigrationMismatchAndBusySourceNeverCreateTarget(t *testing.T) {
	for _, kind := range []string{"source", "approval", "revision", "busy", "existing-target"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newBackupFixture(t)
			options := migrationFixture(t, fixture)
			switch kind {
			case "source":
				if err := os.WriteFile(options.LegacyFile, []byte("users: []\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "approval":
				options.ApprovedPlanSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
			case "revision":
				options.ExpectedRevision++
			case "busy":
				owner, err := maintenancelease.Acquire(fixture.config)
				if err != nil {
					t.Fatal(err)
				}
				defer owner.Close()
			case "existing-target":
				if err := os.Mkdir(filepath.Dir(options.TargetConfigPath), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if result, err := ApplyMigration(context.Background(), options); err == nil || result.Applied {
				t.Fatal("invalid migration was presented as applied")
			}
			if _, err := os.Lstat(options.TargetConfigPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("rejected migration made a runnable target")
			}
		})
	}
}
