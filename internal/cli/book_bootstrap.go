package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// BootstrapRuntime is installed only by the owning daemon. A remote command
// cannot construct this context capability or run as an offline second owner.
type BootstrapRuntime interface {
	RunBootstrap(context.Context, string, []byte, []byte, string, string) (bootstrapauth.Outcome, error)
	BookBootstrapStatus(context.Context) (any, error)
}
type bootstrapRuntimeKey struct{}

func bootstrapExchangeCommand(args []string) bool {
	return len(args) >= 4 && args[0] == "local" && args[1] == "book" && args[2] == "bootstrap" && args[3] == "exchange"
}

func WithBootstrapRuntime(ctx context.Context, runtime BootstrapRuntime) context.Context {
	return context.WithValue(ctx, bootstrapRuntimeKey{}, runtime)
}

func localBookBootstrap(g globals, args []string, out io.Writer) error {
	if !g.daemon {
		return commandError{"book.bootstrap_daemon_required", errors.New("bootstrap network operations require the owning daemon")}
	}
	runtime, ok := g.ctx.Value(bootstrapRuntimeKey{}).(BootstrapRuntime)
	if !ok || runtime == nil {
		return commandError{"book.bootstrap_unavailable", errors.New("daemon bootstrap runtime is unavailable")}
	}
	if len(args) == 1 && args[0] == "status" {
		status, err := runtime.BookBootstrapStatus(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "bootstrap": status})
	}
	if len(args) < 2 || args[0] != "exchange" {
		return commandError{"book.bootstrap_arguments", errors.New("use local book bootstrap status, or exchange <request-id> --proof-file <file> --invite-file <file> --target <IP:port> --helper-inbound <id>")}
	}
	flags := flag.NewFlagSet("book bootstrap exchange", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	proofFile := flags.String("proof-file", "", "")
	inviteFile := flags.String("invite-file", "", "")
	target := flags.String("target", "", "")
	inbound := flags.String("helper-inbound", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *proofFile == "" || *inviteFile == "" || *target == "" || *inbound == "" || g.dryRun {
		return commandError{"book.bootstrap_arguments", errors.New("bootstrap exchange requires proof, invite, target and helper inbound; dry-run cannot perform private-key proof")}
	}
	proof, err := configstore.ReadProtectedFile(*proofFile, 2<<20)
	if err != nil {
		return commandError{"book.bootstrap_file", errors.New("cannot read protected checkpoint proof")}
	}
	defer clear(proof)
	invite, err := configstore.ReadProtectedFile(*inviteFile, 16<<10)
	if err != nil {
		return commandError{"book.bootstrap_file", errors.New("cannot read protected invitation")}
	}
	defer clear(invite)
	result, err := runtime.RunBootstrap(g.ctx, args[1], proof, invite, *target, *inbound)
	if result.State == "commit-unknown" {
		return commandError{"book.bootstrap_commit_unknown", errors.Join(configstore.ErrCommitOutcomeUnknown, errors.New("sponsor consumption requires protected read-back before retry"))}
	}
	if err != nil {
		if result.State == "membership-prepared" {
			return commandError{"book.bootstrap_install_failed", errors.New("sponsor consumed the invitation; read its saved admission result and run local book enrollment accept to finish local installation")}
		}
		return commandError{"book.bootstrap_failed", errors.New("bootstrap authentication or consumption did not complete")}
	}
	if result.State != "membership-prepared" && result.State != "joined" {
		return commandError{"book.bootstrap_rejected", errors.New("sponsor rejected the bootstrap request")}
	}
	if err = writeOutput(g, out, map[string]any{"ok": true, "bootstrap": result, "membership_wire_base64url": base64.RawURLEncoding.EncodeToString(result.Membership), "book_installed": result.State == "joined", "mutation_outcome": controlapi.MutationOutcomeApplied}); err != nil {
		return commandError{"book.bootstrap_commit_unknown", errors.Join(configstore.ErrCommitOutcomeUnknown, errors.New("sponsor consumed the invitation but its result could not be delivered"))}
	}
	return nil
}
