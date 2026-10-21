package cli

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func localBookInvite(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.invite_arguments", errors.New("use local book invite list <book>, show/revoke <book> <invite-id>, or issue <book> --join-file <file> --node-id <id> --helper-inbound <id> --lifetime <duration> --bootstrap-file <file>")}
	}
	if len(args) < 2 {
		return invalid()
	}
	action, id := args[0], args[1]
	switch action {
	case "result":
		if len(args) != 3 {
			return invalid()
		}
		view, err := manager.ReadAdmissionResult(g.ctx, id, args[2])
		if err != nil {
			return enrollmentCommandError(err)
		}
		return writeOutput(g, out, view)
	case "list":
		if len(args) != 2 {
			return invalid()
		}
		view, err := manager.ListInvites(g.ctx, id, now)
		if err != nil {
			return enrollmentCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "invitations": view})
	case "show":
		if len(args) != 3 {
			return invalid()
		}
		view, err := manager.ShowInvite(g.ctx, id, args[2], now)
		if err != nil {
			return enrollmentCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "invitation": view})
	case "issue", "revoke":
	default:
		return invalid()
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the books inventory revision")}
	}
	var result bookstore.InviteResult
	var err error
	if action == "revoke" {
		if len(args) != 3 {
			return invalid()
		}
		result, err = manager.RevokeInvite(g.ctx, g.revision, id, args[2], now, g.dryRun)
	} else {
		flags := flag.NewFlagSet("book invite issue", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		joinFile := flags.String("join-file", "", "")
		node := flags.String("node-id", "", "")
		inbound := flags.String("helper-inbound", "", "")
		lifetime := flags.String("lifetime", "", "")
		secretFile := flags.String("bootstrap-file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *joinFile == "" || *node == "" || *inbound == "" || *lifetime == "" || *secretFile == "" {
			return invalid()
		}
		intended, e := identity.ParseNodeID(*node)
		if e != nil {
			return invalid()
		}
		seconds, e := bookDuration(*lifetime)
		if e != nil {
			return e
		}
		if seconds < 1 || seconds > 3600 {
			return invalid()
		}
		join, e := configstore.ReadProtectedFile(*joinFile, 8<<10)
		if e != nil {
			return commandError{"book.invite_file", errors.New("cannot read protected join request")}
		}
		defer clear(join)
		secret, e := configstore.ReadProtectedFile(*secretFile, 16<<10)
		if e != nil {
			return commandError{"book.invite_file", errors.New("cannot read protected bootstrap payload")}
		}
		defer clear(secret)
		result, err = manager.IssueInvite(g.ctx, g.revision, id, bookstore.InviteIssueOptions{JoinWire: join, IntendedNode: intended, HelperInbound: *inbound, ExpiresAt: now.Add(time.Duration(seconds) * time.Second), Bootstrap: secret}, now, g.dryRun)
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
