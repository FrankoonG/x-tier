package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// BookPresenceRuntime obtains the runtime identity and public capabilities from
// the owning daemon. No CLI JSON or option can assert a runtime instance ID.
type BookPresenceRuntime interface {
	PublishBookPresence(context.Context, int64, string, int64, bool) (bookstore.DirectoryResult, error)
}

type bookPresenceRuntimeKey struct{}

func WithBookPresenceRuntime(ctx context.Context, runtime BookPresenceRuntime) context.Context {
	return context.WithValue(ctx, bookPresenceRuntimeKey{}, runtime)
}

// BookPresenceCommand identifies the daemon-owned operation. It handles its
// own book-security barrier; an outer barrier would hide the sync listener
// before the daemon captures the truthful public advertisement.
func BookPresenceCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "book" && args[2] == "presence" && args[3] == "publish"
}

func localBookPresence(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.presence_arguments", errors.New("use local book presence publish <book-id> --lifetime <1s..5m> with --revision <books-revision>")}
	}
	if len(args) < 2 || args[0] != "publish" {
		return invalid()
	}
	flags := flag.NewFlagSet("book presence publish", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	lifetime := flags.String("lifetime", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || !wasFlagSet(flags, "lifetime") {
		return invalid()
	}
	seconds, err := bookDuration(*lifetime)
	if err != nil || seconds < 1 || seconds > bookstore.MaxPresenceLifetimeSeconds {
		return invalid()
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the books revision reported by local book list")}
	}
	runtime, ok := g.ctx.Value(bookPresenceRuntimeKey{}).(BookPresenceRuntime)
	if !g.daemon || !ok {
		return commandError{"book.presence_daemon_required", errors.New("presence publication requires the owning daemon's observed runtime")}
	}
	result, err := runtime.PublishBookPresence(g.ctx, g.revision, args[1], seconds, g.dryRun)
	if err != nil {
		if result.Changed && !g.dryRun {
			return appliedCommandError{err: directoryCommandError(err)}
		}
		return directoryCommandError(err)
	}
	return writeDirectoryResult(g, out, result)
}

func localBookDirectory(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.directory_arguments", errors.New("use local book directory list|export <book-id>, show <book-id> <node-id>, or apply <book-id> --file <bundle.json> with --revision <books-revision>")}
	}
	if len(args) < 2 || manager == nil {
		return invalid()
	}
	action, bookID := args[0], args[1]
	switch action {
	case "list", "show":
		if action == "list" && len(args) != 2 || action == "show" && len(args) != 3 {
			return invalid()
		}
		var node identity.NodeID
		if action == "show" {
			var err error
			node, err = identity.ParseNodeID(args[2])
			if err != nil {
				return invalid()
			}
		}
		view, err := manager.Directory(g.ctx, bookID, now)
		if err != nil {
			return directoryCommandError(err)
		}
		if action == "show" {
			filtered := make([]bookstore.DirectoryRecordView, 0, 2)
			for _, record := range view.Records {
				if record.NodeID == node {
					filtered = append(filtered, record)
				}
			}
			if len(filtered) == 0 {
				return commandError{"book.directory_node_unknown", errors.New("node has no accepted directory records in this book")}
			}
			view.Records = filtered
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "directory": view})
	case "export":
		if len(args) != 2 {
			return invalid()
		}
		bundle, err := manager.ExportDirectory(g.ctx, bookID, now)
		if err != nil {
			return directoryCommandError(err)
		}
		wire, err := json.Marshal(bundle)
		if err != nil {
			return directoryCommandError(err)
		}
		// Preserve exact bytes for import; normal CLI pretty-printing is only
		// for the outer read DTO, never the canonical bundle transport.
		return writeOutput(g, out, map[string]any{"ok": true, "directory_bundle": bundle, "bundle_wire_base64url": base64.RawURLEncoding.EncodeToString(wire)})
	case "apply":
		if g.revision < 0 {
			return commandError{"book.revision_required", errors.New("use --revision with the books revision reported by local book list")}
		}
		flags := flag.NewFlagSet("book directory apply", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *file == "" {
			return invalid()
		}
		wire, err := configstore.ReadProtectedFile(*file, bookstore.MaxDirectoryBundleBytes)
		if err != nil {
			return commandError{"book.directory_file", errors.New("cannot read the protected public directory bundle file")}
		}
		defer clear(wire)
		bundle, err := bookstore.DecodeDirectoryBundle(wire)
		if err != nil || bundle.BookID != bookID {
			return commandError{"book.directory_bundle_invalid", errors.New("directory bundle must use the exact supported public wire format and match the requested book")}
		}
		result, err := manager.ApplyDirectory(g.ctx, g.revision, bookID, bundle, now, g.dryRun)
		if err != nil {
			return directoryCommandError(err)
		}
		return writeDirectoryResult(g, out, result)
	default:
		return invalid()
	}
}

func writeDirectoryResult(g globals, out io.Writer, result bookstore.DirectoryResult) error {
	if err := writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "result": result}); err != nil {
		if result.Changed && !g.dryRun {
			return appliedCommandError{err: err}
		}
		return err
	}
	return nil
}

func directoryCommandError(err error) error {
	switch {
	case errors.Is(err, addressbook.ErrSignature):
		return commandError{"book.directory_signature_invalid", errors.New("directory record signature is invalid")}
	case errors.Is(err, addressbook.ErrEncoding), errors.Is(err, addressbook.ErrSchema):
		return commandError{"book.directory_record_invalid", errors.New("directory record is not a supported canonical public record")}
	case errors.Is(err, addressbook.ErrAuthority):
		return commandError{"book.directory_not_authorized", errors.New("current membership and operational signing authority are required")}
	case errors.Is(err, addressbook.ErrSequenceJump), errors.Is(err, addressbook.ErrPredecessor):
		return commandError{"book.directory_version_invalid", errors.New("directory version exceeds the accepted update bound or contradicts its predecessor")}
	case errors.Is(err, addressbook.ErrTombstoned):
		return commandError{"book.directory_deleted", errors.New("a deleted directory stream cannot be revived by an ordinary update")}
	case errors.Is(err, addressbook.ErrLimit):
		return commandError{"book.directory_limit", errors.New("directory resource limit was reached")}
	default:
		return governanceCommandError(err)
	}
}
