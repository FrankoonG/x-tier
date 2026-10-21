package cli

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/enrollment"
)

func localBookEnrollment(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.enrollment_arguments", errors.New("use local book enrollment prepare --book-id <id> --group <name> --lifetime <duration>, list, show <request-id>, or cancel <request-id>")}
	}
	if len(args) == 0 {
		return invalid()
	}
	switch args[0] {
	case "accept":
		return acceptBookEnrollment(g, manager, args[1:], now, out)
	case "list":
		if len(args) != 1 {
			return invalid()
		}
		view, err := manager.JoinRequests(g.ctx, now)
		if err != nil {
			return enrollmentCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.Revision, "requests": view.Requests})
	case "show":
		if len(args) != 2 {
			return invalid()
		}
		view, err := manager.JoinRequest(g.ctx, args[1], now)
		if err != nil {
			return enrollmentCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "request": view})
	case "prepare", "cancel":
	default:
		return invalid()
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the books revision reported by local book list or enrollment list")}
	}
	var result bookstore.JoinRequestResult
	var err error
	if args[0] == "cancel" {
		if len(args) != 2 {
			return invalid()
		}
		result, err = manager.CancelJoin(g.ctx, g.revision, args[1], now, g.dryRun)
	} else {
		flags := flag.NewFlagSet("book enrollment prepare", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		book := flags.String("book-id", "", "")
		group := flags.String("group", "", "")
		lifetime := flags.String("lifetime", "", "")
		proofFile := flags.String("proof-file", "", "")
		profile := flags.String("display-name", "", "")
		keyLifetime := flags.String("key-lifetime", "", "")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *book == "" || *group == "" || *lifetime == "" {
			return invalid()
		}
		seconds, e := bookDuration(*lifetime)
		if e != nil {
			return e
		}
		if *proofFile != "" || *profile != "" || *keyLifetime != "" {
			if *proofFile == "" || *profile == "" || *keyLifetime == "" {
				return invalid()
			}
			keySeconds, e := bookDuration(*keyLifetime)
			if e != nil {
				return e
			}
			proof, e := configstore.ReadProtectedFile(*proofFile, bookstore.MaxInitialCheckpointProofBytes)
			if e != nil {
				return commandError{"book.enrollment_proof_file", errors.New("cannot read protected initial checkpoint proof")}
			}
			defer clear(proof)
			result, err = manager.PrepareOperationalJoin(g.ctx, g.revision, *book, *group, proof, bookstore.Profile{DisplayName: *profile}, seconds, keySeconds, now, g.dryRun)
		} else {
			result, err = manager.PrepareJoin(g.ctx, g.revision, *book, *group, seconds, now, g.dryRun)
		}
	}
	if err != nil {
		return enrollmentCommandError(err)
	}
	if err = writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "result": result}); err != nil {
		if !g.dryRun {
			return appliedCommandError{err: err}
		}
		return err
	}
	return nil
}

func enrollmentCommandError(err error) error {
	var rejected *enrollment.Error
	if errors.As(err, &rejected) {
		return commandError{"book.enrollment_" + string(rejected.Reason), rejected}
	}
	return bookCommandError(err)
}
