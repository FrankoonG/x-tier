package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/legacyimport"
	"github.com/FrankoonG/x-tier/internal/statebackup"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// Intercept before generic offline state initialization, like the backup CLI.
func isMigrationCommand(args []string) bool {
	return len(args) >= 2 && args[0] == "local" && args[1] == "migration"
}

func runMigration(g globals, args []string, stdout, stderr io.Writer) int {
	invalid := func() int {
		return writeCommandError(g, stdout, stderr, commandError{"migration.arguments", errors.New("use --offline local migration preview --file <private-legacy> --output-file <private-plan> [--options-file <private-resolutions>]; validate/apply --file <private-legacy> --plan-file <private-plan> --plan-sha256 <approved-hash>; apply also requires --revision, --target-config <new-directory/config>, --password-file and --backup-output")})
	}
	if g.daemon || !g.offline {
		return writeCommandError(g, stdout, stderr, commandError{"migration.offline_required", errors.New("migration requires a local offline CLI; stop the legacy process before taking its final private usage/config snapshot")})
	}
	if len(args) < 3 || g.dryRun {
		return invalid()
	}
	action := args[2]
	flags := flag.NewFlagSet("migration "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	sourceFile := flags.String("file", "", "")
	planFile := flags.String("plan-file", "", "")
	outputFile := flags.String("output-file", "", "")
	optionsFile := flags.String("options-file", "", "")
	approved := flags.String("plan-sha256", "", "")
	target := flags.String("target-config", "", "")
	passwordFile := flags.String("password-file", "", "")
	backupOutput := flags.String("backup-output", "", "")
	if flags.Parse(args[3:]) != nil || flags.NArg() != 0 || *sourceFile == "" {
		return invalid()
	}
	if action == "apply" {
		if *planFile == "" || *approved == "" || *target == "" || *passwordFile == "" || *backupOutput == "" || *outputFile != "" || *optionsFile != "" || g.revision < 0 {
			return invalid()
		}
		result, err := statebackup.ApplyMigration(g.ctx, statebackup.MigrationOptions{SourceConfigPath: g.configPath, LegacyFile: *sourceFile, PlanFile: *planFile, ApprovedPlanSHA256: *approved, ExpectedRevision: g.revision, TargetConfigPath: *target, PasswordFile: *passwordFile, BackupOutput: *backupOutput})
		if err != nil {
			code := writeCommandError(g, stdout, stderr, migrationError(err))
			if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				return controlapi.IndeterminateExitCode
			}
			return code
		}
		if writeOutput(g, stdout, map[string]any{"ok": true, "migration": result}) != nil {
			writeCommandError(g, stdout, stderr, commandError{"migration.commit_unknown", errors.New("migration output failed after target publication; inspect the new target before retrying")})
			return controlapi.IndeterminateExitCode
		}
		return 0
	}
	if *target != "" || *passwordFile != "" || *backupOutput != "" || g.revision >= 0 {
		return invalid()
	}
	basePath, err := configstore.CanonicalPath(g.configPath)
	if err != nil {
		return writeCommandError(g, stdout, stderr, migrationError(err))
	}
	base, err := configstore.LoadExisting(basePath)
	if err != nil {
		return writeCommandError(g, stdout, stderr, migrationError(err))
	}
	source, err := configstore.ReadProtectedFile(*sourceFile, legacyimport.MaxSourceBytes)
	if err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"migration.source_unavailable", errors.New("cannot read private legacy source snapshot")})
	}
	defer clear(source)
	var report legacyimport.Report
	switch action {
	case "preview":
		if *outputFile == "" || !filepath.IsAbs(*outputFile) || filepath.Clean(*outputFile) != *outputFile || *planFile != "" || *approved != "" {
			return invalid()
		}
		options := legacyimport.Options{TargetConfigPath: basePath}
		if *optionsFile != "" {
			raw, readErr := configstore.ReadProtectedFile(*optionsFile, 128<<10)
			if readErr != nil {
				return writeCommandError(g, stdout, stderr, migrationError(legacyimport.ErrPlan))
			}
			defer clear(raw)
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if configstore.ValidateJSONObject(raw) != nil || decoder.Decode(&options) != nil || decoder.Decode(new(any)) != io.EOF {
				return writeCommandError(g, stdout, stderr, migrationError(legacyimport.ErrPlan))
			}
			if options.TargetConfigPath != "" && options.TargetConfigPath != basePath {
				return writeCommandError(g, stdout, stderr, migrationError(legacyimport.ErrMismatch))
			}
			options.TargetConfigPath = basePath
		}
		plan, preview, previewErr := legacyimport.Preview(source, base, options)
		if previewErr != nil {
			return writeCommandError(g, stdout, stderr, migrationError(previewErr))
		}
		encoded, encodeErr := legacyimport.EncodePrivate(plan)
		if encodeErr != nil {
			return writeCommandError(g, stdout, stderr, migrationError(encodeErr))
		}
		defer clear(encoded)
		if err := statestore.WriteSecretExportExclusive(*outputFile, encoded); err != nil {
			return writeCommandError(g, stdout, stderr, commandError{"migration.plan_output_failed", errors.New("cannot exclusively create protected migration plan")})
		}
		report = preview
	case "validate":
		if *planFile == "" || *approved == "" || *outputFile != "" || *optionsFile != "" {
			return invalid()
		}
		encoded, readErr := configstore.ReadProtectedFile(*planFile, legacyimport.MaxPlanBytes)
		if readErr != nil {
			return writeCommandError(g, stdout, stderr, migrationError(legacyimport.ErrPlan))
		}
		defer clear(encoded)
		plan, validated, validateErr := legacyimport.ValidateExactPlan(source, base, encoded, *approved)
		if validateErr != nil || plan.TargetConfigPath() != basePath {
			if validateErr == nil {
				validateErr = legacyimport.ErrMismatch
			}
			return writeCommandError(g, stdout, stderr, migrationError(validateErr))
		}
		report = validated
	default:
		return invalid()
	}
	if err := writeOutput(g, stdout, map[string]any{"ok": true, "action": action, "applied": false, "migration": report}); err != nil {
		return writeCommandError(g, stdout, stderr, migrationError(err))
	}
	return 0
}

func migrationError(err error) error {
	switch {
	case errors.Is(err, legacyimport.ErrMismatch):
		return commandError{"migration.mismatch", errors.New("source, approved plan or target revision changed")}
	case errors.Is(err, legacyimport.ErrNotSupported):
		return commandError{"migration.not_supported", errors.New("migration has unresolved fields; review the public blocker codes and private plan")}
	case errors.Is(err, statestore.ErrCommitOutcomeUnknown):
		return commandError{"migration.commit_unknown", errors.New("target publication outcome is unknown; inspect the preserved target before retrying")}
	default:
		return commandError{"migration.failed", errors.New("migration could not complete; no sensitive source details were logged")}
	}
}
