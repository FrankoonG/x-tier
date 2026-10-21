package statebackup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/legacyimport"
	"github.com/FrankoonG/x-tier/internal/maintenancelease"
	"github.com/FrankoonG/x-tier/internal/stablelock"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

type MigrationOptions struct {
	SourceConfigPath   string
	LegacyFile         string
	PlanFile           string
	ApprovedPlanSHA256 string
	ExpectedRevision   int64
	TargetConfigPath   string
	PasswordFile       string
	BackupOutput       string
}
type MigrationReport struct {
	Applied        bool   `json:"applied"`
	Outcome        string `json:"outcome"`
	TargetConfig   string `json:"target_config"`
	PlanSHA256     string `json:"plan_sha256"`
	SourceSHA256   string `json:"source_sha256"`
	BeforeRevision int64  `json:"before_revision"`
	AfterRevision  int64  `json:"after_revision"`
	ImportedUsers  int    `json:"imported_users"`
	UsageEntries   int    `json:"usage_entries"`
	Backup         Report `json:"backup"`
}

// ApplyMigration installs into a NEW target directory only. The original
// X-Tier store remains untouched and exclusively owned until publication. The
// operator must first stop hy2scale and capture its final private source file;
// X-Tier's maintenance lock cannot lock another program's in-memory counters.
func ApplyMigration(ctx context.Context, options MigrationOptions) (result MigrationReport, resultErr error) {
	result.Outcome = "not_applied"
	if ctxOK(ctx) != nil || options.ExpectedRevision < 0 || options.ExpectedRevision == math.MaxInt64 || options.LegacyFile == "" || options.PlanFile == "" || options.PasswordFile == "" || options.BackupOutput == "" {
		return result, ErrInvalid
	}
	source, err := configstore.CanonicalPath(options.SourceConfigPath)
	if err != nil {
		return result, ErrUnavailable
	}
	target, err := configstore.CanonicalPath(options.TargetConfigPath)
	if err != nil {
		return result, ErrTarget
	}
	if filepath.Base(source) != filepath.Base(target) || source == target {
		return result, ErrTarget
	}
	if _, err := os.Lstat(filepath.Dir(target)); !errors.Is(err, os.ErrNotExist) {
		return result, ErrTarget
	}
	backupPath, err := filepath.Abs(options.BackupOutput)
	if err != nil {
		return result, ErrInvalid
	}
	backupPath = filepath.Clean(backupPath)
	if backupPath == source || backupPath == target {
		return result, ErrTarget
	}
	pass, err := password(options.PasswordFile)
	if err != nil {
		return result, err
	}
	defer clear(pass)
	owner, err := maintenancelease.Acquire(source)
	if err != nil {
		return result, ErrUnavailable
	}
	defer func() {
		if closeErr := owner.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, closeErr)
			if result.Applied {
				resultErr = errors.Join(resultErr, statestore.ErrCommitOutcomeUnknown)
				result.Outcome = "unknown"
			}
		}
	}()
	err = configstore.WithStoreLock(owner.Store(), func() error {
		base, err := configstore.LoadStoreExisting(owner.Store())
		if err != nil {
			return ErrUnavailable
		}
		if base.Revision != options.ExpectedRevision {
			return legacyimport.ErrMismatch
		}
		legacy, err := configstore.ReadProtectedFile(options.LegacyFile, legacyimport.MaxSourceBytes)
		if err != nil {
			return ErrUnavailable
		}
		defer clear(legacy)
		encoded, err := configstore.ReadProtectedFile(options.PlanFile, legacyimport.MaxPlanBytes)
		if err != nil {
			return ErrUnavailable
		}
		defer clear(encoded)
		plan, preview, err := legacyimport.ValidateExactPlan(legacy, base, encoded, options.ApprovedPlanSHA256)
		if err != nil {
			return err
		}
		if plan.TargetConfigPath() != source {
			return legacyimport.ErrMismatch
		}
		if err := plan.RequireConfigApplicable(); err != nil {
			return err
		}
		candidate, err := plan.ExportCandidate()
		if err != nil {
			return err
		}
		seeds, err := plan.UsageSeed()
		if err != nil {
			return err
		}
		candidate.Revision = base.Revision + 1
		if configstore.Validate(candidate) != nil {
			return legacyimport.ErrPlan
		}
		snapshot, err := owner.Store().ExportProtectedSnapshot()
		if err != nil {
			return ErrUnavailable
		}
		defer snapshot.Destroy()
		if err := validateSnapshot(ctx, snapshot); err != nil {
			return err
		}
		preimage := makeArchive(snapshot, time.Now().UTC())
		sealed, err := encryptArchive(ctx, preimage, string(pass))
		if err != nil {
			return err
		}
		defer clear(sealed)
		// Complete encrypted preimage is committed before any target is created.
		if err := statestore.WriteSnapshotArchiveExclusive(backupPath, sealed); err != nil {
			return ErrUnavailable
		}
		checkInputs := func() error {
			again, err := configstore.ReadProtectedFile(options.LegacyFile, legacyimport.MaxSourceBytes)
			if err != nil {
				return legacyimport.ErrMismatch
			}
			defer clear(again)
			planAgain, err := configstore.ReadProtectedFile(options.PlanFile, legacyimport.MaxPlanBytes)
			if err != nil {
				return legacyimport.ErrMismatch
			}
			defer clear(planAgain)
			if !bytes.Equal(again, legacy) || !bytes.Equal(planAgain, encoded) {
				return legacyimport.ErrMismatch
			}
			return ctxOK(ctx)
		}
		if err := checkInputs(); err != nil {
			return err
		}
		published := false
		installErr := installMigration(ctx, target, snapshot, base, candidate, seeds, checkInputs, &published)
		outcome := "not_applied"
		if published {
			outcome = "applied"
		}
		if errors.Is(installErr, statestore.ErrCommitOutcomeUnknown) {
			outcome = "unknown"
		}
		result = MigrationReport{Applied: published, Outcome: outcome, TargetConfig: target, PlanSHA256: preview.PlanSHA256, SourceSHA256: preview.SourceSHA256, BeforeRevision: base.Revision, AfterRevision: candidate.Revision, ImportedUsers: preview.Counts.Users, UsageEntries: len(seeds), Backup: report(preimage.manifest)}
		return installErr
	})
	return result, err
}

func installMigration(ctx context.Context, target string, snapshot statestore.ProtectedSnapshot, base, candidate configstore.Config, seeds map[string]uint64, checkInputs func() error, published *bool) (resultErr error) {
	var owners []io.Closer
	defer func() {
		for index := len(owners) - 1; index >= 0; index-- {
			if closeErr := owners[index].Close(); closeErr != nil {
				resultErr = errors.Join(resultErr, closeErr)
				if *published {
					resultErr = errors.Join(resultErr, statestore.ErrCommitOutcomeUnknown)
				}
			}
		}
	}()
	for _, namespace := range []string{"daemon-name", "config-name"} {
		owner, err := stablelock.Acquire(namespace, target)
		if err != nil {
			return ErrUnavailable
		}
		owners = append(owners, owner)
	}
	staged, err := statestore.CreateSnapshotStore(target, snapshot, lockSnapshotFile)
	if err != nil {
		return errors.Join(ErrTarget, err)
	}
	keep := false
	defer func() {
		if keep {
			if closeErr := staged.Close(); closeErr != nil {
				resultErr = errors.Join(resultErr, closeErr, statestore.ErrCommitOutcomeUnknown)
			}
		} else if err := staged.Abort(); err != nil {
			resultErr = errors.Join(resultErr, ErrUnavailable, statestore.ErrSnapshotPreserved)
		}
	}()
	store := staged.Store()
	return configstore.WithStoreLock(store, func() error {
		if store.ConfigName() != snapshot.ConfigName || store.ConfigKey() != snapshot.ConfigKey {
			return ErrTarget
		}
		if id, err := store.InstanceID(); err != nil || id != snapshot.StoreID {
			return ErrTarget
		}
		payload, err := configstore.PrepareMigrationPublication(store, base, candidate)
		if err != nil {
			return err
		}
		defer clear(payload)
		if err := staged.SetPendingConfig(payload); err != nil {
			return err
		}
		usage, err := userruntime.New(ctx, store)
		if err != nil {
			return ErrUnavailable
		}
		adoptErr := usage.AdoptUsage(ctx, seeds)
		closeErr := usage.Close(context.Background())
		if adoptErr != nil || closeErr != nil {
			return errors.Join(ErrUnavailable, adoptErr, closeErr)
		}
		if err := userruntime.ValidateStoredUsage(store); err != nil {
			return ErrInvalid
		}
		if err := configstore.ValidateStoredRevisionEvidence(store, candidate); err != nil {
			return ErrInvalid
		}
		// Compile only: check the new native listeners/routes and certificate
		// references without starting a daemon or binding any network listener.
		compiled, compileErr := xrayconfig.CompileWithCertificates(candidate, store)
		var policyCloseErr error
		if compiled.Policy != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			policyCloseErr = compiled.Policy.Close(closeCtx)
			cancel()
		}
		if compileErr != nil || policyCloseErr != nil {
			return legacyimport.ErrNotSupported
		}
		if err := checkInputs(); err != nil {
			return err
		}
		if err := circuit.RaiseRestoredReplayFloor(ctx, store, time.Now().UTC()); err != nil {
			return err
		}
		if err := staged.PublishConfig(); err != nil {
			if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				keep = true
			}
			return err
		}
		keep = true
		*published = true
		return nil
	})
}
