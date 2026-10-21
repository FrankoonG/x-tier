package statebackup

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/legacyimport"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

func migrationReviewCandidate(t *testing.T, f *backupFixture) (MigrationOptions, configstore.Config, configstore.Config, map[string]uint64) {
	t.Helper()
	options := migrationFixture(t, f)
	base, err := configstore.LoadStoreExisting(f.store)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := configstore.ReadProtectedFile(options.LegacyFile, legacyimport.MaxSourceBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacy)
	raw, err := configstore.ReadProtectedFile(options.PlanFile, legacyimport.MaxPlanBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	plan, _, err := legacyimport.ValidateExactPlan(legacy, base, raw, options.ApprovedPlanSHA256)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := plan.ExportCandidate()
	if err != nil {
		t.Fatal(err)
	}
	candidate.Revision = base.Revision + 1
	seeds, err := plan.UsageSeed()
	if err != nil {
		t.Fatal(err)
	}
	return options, base, candidate, seeds
}

func TestMigrationReviewFinalInputFenceAbortsAlreadyStagedUsage(t *testing.T) {
	f := newBackupFixture(t)
	options, base, candidate, seeds := migrationReviewCandidate(t, f)
	before, err := f.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer before.Destroy()
	checks := 0
	published := false
	err = installMigration(context.Background(), options.TargetConfigPath, before, base, candidate, seeds, func() error { checks++; return legacyimport.ErrMismatch }, &published)
	if !errors.Is(err, legacyimport.ErrMismatch) || published || checks != 1 {
		t.Fatal("final input mismatch crossed config-last publication", published, checks, err)
	}
	if _, err := os.Lstat(options.TargetConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("final mismatch left runnable candidate", err)
	}
	after, err := f.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer after.Destroy()
	if !statestore.EqualProtectedSnapshots(before, after) {
		t.Fatal("aborting staged usage changed original root/config/counters")
	}
}

func TestMigrationReviewDeletedUserCounterCannotBeAdoptedAgain(t *testing.T) {
	f := newBackupFixture(t)
	options, base, candidate, seeds := migrationReviewCandidate(t, f)
	// A historical counter exists even though the base config has no active
	// user with that ID. Migration must preserve this anti-refund evidence.
	usage, err := userruntime.New(context.Background(), f.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := usage.AdoptUsage(context.Background(), map[string]uint64{"imported": 7000}); err != nil {
		t.Fatal(err)
	}
	if err := usage.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, err := f.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer before.Destroy()
	published := false
	err = installMigration(context.Background(), options.TargetConfigPath, before, base, candidate, seeds, func() error { return nil }, &published)
	if !errors.Is(err, userruntime.ErrDenied) || published {
		t.Fatal("reimport replaced a deleted user's charged counter", published, err)
	}
	if _, err := os.Lstat(options.TargetConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("quota conflict published a target", err)
	}
	after, err := f.store.ExportProtectedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer after.Destroy()
	if !statestore.EqualProtectedSnapshots(before, after) {
		t.Fatal("failed quota adoption changed original identity or usage")
	}
}
