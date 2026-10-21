package cli

import (
	"context"
	"errors"
	"flag"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"io"
)

type BookSyncRuntime interface {
	BookSyncStatus(context.Context) (any, error)
	PullBook(context.Context, int64, string, string, string, string) (bookstore.SyncResult, error)
}
type bookSyncRuntimeKey struct{}

func WithBookSyncRuntime(ctx context.Context, runtime BookSyncRuntime) context.Context {
	return context.WithValue(ctx, bookSyncRuntimeKey{}, runtime)
}
func bookSyncCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "book" && args[2] == "sync" && args[3] == "pull"
}
func localBookSync(g globals, args []string, out io.Writer) error {
	runtime, ok := g.ctx.Value(bookSyncRuntimeKey{}).(BookSyncRuntime)
	if !g.daemon || !ok {
		return commandError{"book.sync_daemon_required", errors.New("book synchronization requires the owning daemon")}
	}
	if len(args) == 1 && args[0] == "status" {
		view, err := runtime.BookSyncStatus(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "sync": view})
	}
	invalid := func() error {
		return commandError{"book.sync_arguments", errors.New("use local book sync pull <book-id> --peer <node-id> --target <IP:port> --inbound <resource-id> with --revision <books-revision>")}
	}
	if len(args) < 2 || args[0] != "pull" || g.dryRun || g.revision < 0 {
		return invalid()
	}
	flags := flag.NewFlagSet("book sync pull", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	peer := flags.String("peer", "", "")
	target := flags.String("target", "", "")
	inbound := flags.String("inbound", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *peer == "" || *target == "" || *inbound == "" {
		return invalid()
	}
	result, err := runtime.PullBook(g.ctx, g.revision, args[1], *peer, *target, *inbound)
	if err != nil {
		if result.Changed {
			return appliedCommandError{err: err}
		}
		return governanceCommandError(err)
	}
	if err = writeOutput(g, out, map[string]any{"ok": true, "scope": "authenticated-book-sync", "result": result}); err != nil {
		return appliedCommandError{err: err}
	}
	return nil
}

// BookSyncCommand reports `local book sync pull`. Like presence publish, the
// daemon takes the book security barrier itself, so callers must not take it
// around this command as well.
func BookSyncCommand(args []string) bool { return bookSyncCommand(args) }
