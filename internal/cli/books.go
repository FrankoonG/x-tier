package cli

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// BookResourceCommand identifies independent inventory mutations. The control
// server must not treat their revision as a configuration revision to reconcile.
func BookResourceCommand(args []string) bool {
	return len(args) >= 3 && args[0] == "local" && args[1] == "book"
}

func localBook(g globals, args []string, out io.Writer) error {
	if len(args) == 0 {
		return commandError{"cli.command_required", errors.New("book subcommand is required")}
	}
	if args[0] == "bootstrap" {
		return localBookBootstrap(g, args[1:], out)
	}
	if args[0] == "presence" {
		return localBookPresence(g, args[1:], out)
	}
	if args[0] == "sync" {
		return localBookSync(g, args[1:], out)
	}
	if g.stateStore == nil {
		return commandError{"book.store_required", errors.New("book operations require the protected state store")}
	}
	config, err := loadConfig(g)
	if err != nil {
		return err
	}
	observed, root, err := inspectIdentityForGlobals(g, config)
	if err != nil {
		return err
	}
	if observed.State != identityStateBacked {
		return commandError{"book.identity_required", errors.New("initialize and verify the local node identity before creating a book")}
	}
	manager, err := bookstore.NewManager(g.stateStore, root)
	if err != nil {
		return bookCommandError(err)
	}
	now := time.Now().UTC()
	if args[0] == "auth" {
		return localBookAuth(g, manager, args[1:], now, out)
	}
	if args[0] == "history" {
		return localBookHistory(g, manager, args[1:], now, out)
	}
	if args[0] == "directory" {
		return localBookDirectory(g, manager, args[1:], now, out)
	}
	if args[0] == "governance" {
		return localBookGovernance(g, manager, args[1:], now, out)
	}
	if args[0] == "enrollment" {
		return localBookEnrollment(g, manager, args[1:], now, out)
	}
	if args[0] == "invite" {
		return localBookInvite(g, manager, args[1:], now, out)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return commandError{"cli.argument_unexpected", errors.New("book list does not accept arguments")}
		}
		view, err := manager.List(g.ctx, now)
		if err != nil {
			return bookCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.Revision, "books": view.Books})
	case "show":
		if len(args) != 2 {
			return commandError{"cli.argument_required", errors.New("book show requires the book ID")}
		}
		view, err := manager.Show(g.ctx, args[1], now)
		if err != nil {
			return bookCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.InventoryRevision, "book": view})
	case "export":
		if len(args) != 2 {
			return commandError{"cli.argument_required", errors.New("book export requires the book ID")}
		}
		view, err := manager.ExportPublic(g.ctx, args[1], now)
		if err != nil {
			return bookCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "public_export": view})
	case "init", "publish-profile", "rotate-keys":
	default:
		return commandError{"cli.unknown_command", errors.New("unknown book operation")}
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the books revision reported by local book list")}
	}
	var result bookstore.MutationResult
	if args[0] == "init" {
		options, err := parseBookCreate(args[1:])
		if err != nil {
			return err
		}
		result, err = manager.Create(g.ctx, g.revision, options, now, g.dryRun)
		if err != nil {
			return bookCommandError(err)
		}
	} else {
		if len(args) < 2 {
			return commandError{"cli.argument_required", errors.New("the book ID is required")}
		}
		flags := flag.NewFlagSet("book "+args[0], flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		if args[0] == "publish-profile" {
			name := flags.String("display-name", "", "")
			if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || !wasFlagSet(flags, "display-name") {
				return commandError{"book.option_required", errors.New("publish-profile requires --display-name")}
			}
			result, err = manager.PublishProfile(g.ctx, g.revision, args[1], bookstore.Profile{DisplayName: *name}, now, g.dryRun)
		} else {
			lifetime := flags.String("key-lifetime", "", "")
			if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || !wasFlagSet(flags, "key-lifetime") {
				return commandError{"book.option_required", errors.New("rotate-keys requires --key-lifetime")}
			}
			seconds, parseErr := bookDuration(*lifetime)
			if parseErr != nil {
				return parseErr
			}
			result, err = manager.RotateKeys(g.ctx, g.revision, args[1], seconds, now, g.dryRun)
		}
		if err != nil {
			return bookCommandError(err)
		}
	}
	if err := writeOutput(g, out, map[string]any{"ok": true, "revision_scope": result.RevisionScope, "result": result}); err != nil {
		if !g.dryRun {
			return appliedCommandError{err: err}
		}
		return err
	}
	return nil
}

func parseBookCreate(args []string) (bookstore.CreateOptions, error) {
	flags := flag.NewFlagSet("book init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	name := flags.String("name", "", "")
	governance := flags.String("governance", "", "")
	profile := flags.String("display-name", "", "")
	checkpoint := flags.String("checkpoint-max-age", "", "")
	record := flags.String("record-max-age", "", "")
	skew := flags.String("clock-skew", "", "")
	key := flags.String("key-lifetime", "", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return bookstore.CreateOptions{}, commandError{"cli.flag_invalid", errors.New("invalid book initialization options")}
	}
	for _, required := range []string{"name", "governance", "display-name", "checkpoint-max-age", "record-max-age", "clock-skew", "key-lifetime"} {
		if !wasFlagSet(flags, required) {
			return bookstore.CreateOptions{}, commandError{"book.option_required", errors.New("book init requires an explicit --" + required)}
		}
	}
	options := bookstore.CreateOptions{Name: *name, Governance: *governance, Profile: bookstore.Profile{DisplayName: *profile}}
	for _, field := range []struct {
		text string
		out  *int64
	}{{*checkpoint, &options.CheckpointMaxAgeSeconds}, {*record, &options.MaxRecordLifetimeSeconds}, {*skew, &options.MaxFutureSkewSeconds}, {*key, &options.KeyLifetimeSeconds}} {
		seconds, err := bookDuration(field.text)
		if err != nil {
			return bookstore.CreateOptions{}, err
		}
		*field.out = seconds
	}
	return options, nil
}

func bookDuration(value string) (int64, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 || duration%time.Second != 0 {
		return 0, commandError{"book.duration_invalid", errors.New("book durations must use whole nonnegative seconds, such as 15m or 24h")}
	}
	return int64(duration / time.Second), nil
}

func wasFlagSet(flags *flag.FlagSet, name string) bool {
	found := false
	flags.Visit(func(candidate *flag.Flag) { found = found || candidate.Name == name })
	return found
}

func bookCommandError(err error) error {
	switch {
	case errors.Is(err, statestore.ErrCommitOutcomeUnknown), errors.Is(err, addressbook.ErrCommitUnknown):
		return commandError{"book.commit_unknown", errors.Join(errors.New("book publication outcome is uncertain; read the protected inventory before retrying"), configstore.ErrCommitOutcomeUnknown)}
	case errors.Is(err, bookstore.ErrRevisionConflict):
		return commandError{"book.revision_conflict", errors.New("books revision changed; read local book list again")}
	case errors.Is(err, bookstore.ErrUnknownBook):
		return commandError{"book.unknown", errors.New("book ID was not found")}
	case errors.Is(err, addressbook.ErrQuarantined):
		return commandError{"book.quarantined", errors.New("a signed record is isolated by a verified conflict; inspect its fork evidence")}
	case errors.Is(err, bookstore.ErrInvalid):
		return commandError{"book.invalid", errors.New("check book policy, profile and key lifetime values")}
	case errors.Is(err, bookstore.ErrLimit):
		return commandError{"book.limit", errors.New("book resource limit was reached")}
	case errors.Is(err, bookstore.ErrRecoveryRequired):
		return commandError{"book.recovery_required", errors.New("read the protected inventory to finish its committed recovery before previewing")}
	default:
		return commandError{"book.unavailable", errors.New("protected book state could not be verified; preserve it for recovery")}
	}
}
