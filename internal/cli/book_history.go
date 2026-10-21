package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func localBookHistory(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.history_arguments", errors.New("use local book history export <book-id> [--source-revision <n> --cursor <n>], apply <book-id> --file <control-bundle.json>, renew-member <book-id> --node <node-id> --grant <grant-id> --lifetime <duration>, or renew-admission <book-id>")}
	}
	if len(args) < 2 {
		return invalid()
	}
	action, book := args[0], args[1]
	flags := flag.NewFlagSet("book history "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, node, grant, lifetime string
	var cursor int
	sourceRevision := int64(-1)
	switch action {
	case "export":
		flags.Int64Var(&sourceRevision, "source-revision", -1, "")
		flags.IntVar(&cursor, "cursor", 0, "")
	case "apply":
		flags.StringVar(&file, "file", "", "")
	case "renew-member":
		flags.StringVar(&node, "node", "", "")
		flags.StringVar(&grant, "grant", "", "")
		flags.StringVar(&lifetime, "lifetime", "", "")
	case "renew-admission":
	default:
		return invalid()
	}
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
		return invalid()
	}
	if action == "export" {
		if sourceRevision >= 0 || wasFlagSet(flags, "cursor") {
			if sourceRevision < 0 || cursor < 0 {
				return invalid()
			}
			page, err := manager.ExportControlHistory(g.ctx, book, sourceRevision, cursor)
			if err != nil {
				return bookHistoryError(err)
			}
			return writeOutput(g, out, map[string]any{"ok": true, "history_page": page})
		}
		bundle, err := manager.ExportGovernance(g.ctx, book)
		if err != nil {
			return bookHistoryError(err)
		}
		wire, err := json.Marshal(bundle)
		if err != nil {
			return bookHistoryError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "control_bundle": bundle, "bundle_wire_base64url": base64.RawURLEncoding.EncodeToString(wire)})
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the current books revision")}
	}
	var result any
	var changed bool
	var err error
	switch action {
	case "apply":
		if file == "" {
			return invalid()
		}
		raw, readErr := configstore.ReadProtectedFile(file, bookstore.MaxSyncedStateBytes)
		if readErr != nil {
			return commandError{"book.history_file", errors.New("cannot read protected signed control history input")}
		}
		defer clear(raw)
		bundle, decodeErr := bookstore.DecodeControlBundle(raw)
		if decodeErr != nil || bundle.BookID != book {
			return commandError{"book.history_invalid", errors.New("control bundle must match this book and the exact supported wire format")}
		}
		var applied bookstore.GovernanceResult
		applied, err = manager.ApplyControlBundle(g.ctx, g.revision, book, bundle, now, g.dryRun)
		result, changed = applied, applied.Changed
	case "renew-member":
		subject, parseErr := identity.ParseNodeID(node)
		if parseErr != nil || grant == "" {
			return invalid()
		}
		seconds, parseErr := bookDuration(lifetime)
		if parseErr != nil || seconds < 1 {
			return invalid()
		}
		var renewed bookstore.GovernanceResult
		renewed, err = manager.RenewMembership(g.ctx, g.revision, book, subject, grant, seconds, now, g.dryRun)
		result, changed = renewed, renewed.Changed
	case "renew-admission":
		var renewed bookstore.AdmissionRenewalResult
		renewed, err = manager.RenewAdmission(g.ctx, g.revision, book, now, g.dryRun)
		result, changed = renewed, renewed.Changed
	}
	if err != nil {
		return bookHistoryError(err)
	}
	if err := writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "result": result}); err != nil {
		if changed && !g.dryRun {
			return appliedCommandError{err: err}
		}
		return err
	}
	return nil
}

func bookHistoryError(err error) error {
	if errors.Is(err, bookstore.ErrControlHistoryRequired) {
		return commandError{"book.history_required", errors.New("retained signed history does not connect to the accepted checkpoint; obtain missing signed predecessors through trusted control")}
	}
	if errors.Is(err, bookstore.ErrCarrierCredential) {
		return commandError{"book.renewal_not_authorized", errors.New("a fresh signed membership renewal and covering checkpoint are required")}
	}
	return governanceCommandError(err)
}
