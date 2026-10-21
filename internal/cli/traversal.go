package cli

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/traversalquic"
)

type TraversalRuntime interface {
	PrepareTraversal(context.Context, traversalquic.PrepareRequest) (traversalquic.ManualView, error)
	AcceptTraversal(context.Context, traversalquic.AcceptRequest) (traversalquic.ManualView, error)
	TraversalStatus(context.Context) ([]traversalquic.ManualView, error)
	RemoveTraversal(context.Context, string) error
}
type traversalRuntimeKey struct{}

func WithTraversalRuntime(ctx context.Context, runtime TraversalRuntime) context.Context {
	return context.WithValue(ctx, traversalRuntimeKey{}, runtime)
}
func localTraversal(g globals, args []string, out io.Writer) error {
	invalid := func() error {
		return commandError{"traversal.arguments", errors.New("use local traversal prepare <id> --book <id> --peer <node-id> --inbound <grant-resource> --action forward|relay --source <IP> --interface <index> --output <protected-file>; accept <id> --book <id> --peer <node-id> --peer-file <protected-file> [--source <IP> --interface <index> --output <accept-file>]; status; remove <id>")}
	}
	runtime, ok := g.ctx.Value(traversalRuntimeKey{}).(TraversalRuntime)
	if !g.daemon || !ok {
		return commandError{"traversal.daemon_required", errors.New("traversal sockets require the owning daemon")}
	}
	if len(args) == 0 {
		return invalid()
	}
	if args[0] == "status" && len(args) == 1 {
		views, err := runtime.TraversalStatus(g.ctx)
		if err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "sessions": views})
	}
	if g.dryRun || len(args) < 2 {
		return invalid()
	}
	if args[0] == "remove" && len(args) == 2 {
		if err := runtime.RemoveTraversal(g.ctx, args[1]); err != nil {
			return err
		}
		return writeOutput(g, out, map[string]any{"ok": true, "removed": args[1]})
	}
	flags := flag.NewFlagSet("traversal", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	book := flags.String("book", "", "")
	peer := flags.String("peer", "", "")
	inbound := flags.String("inbound", "", "")
	action := flags.String("action", "", "")
	source := flags.String("source", "", "")
	index := flags.Int("interface", 0, "")
	port := flags.Uint("port", 0, "")
	output := flags.String("output", "", "")
	peerFile := flags.String("peer-file", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || *book == "" || *peer == "" || *port > 65535 {
		return invalid()
	}
	var view traversalquic.ManualView
	var err error
	switch args[0] {
	case "prepare":
		if *inbound == "" || *action == "" || *source == "" || *index <= 0 || *output == "" || *peerFile != "" {
			return invalid()
		}
		view, err = runtime.PrepareTraversal(g.ctx, traversalquic.PrepareRequest{ID: args[1], BookID: *book, PeerID: *peer, InboundID: *inbound, Action: *action, SourceIP: *source, OutputFile: *output, InterfaceIndex: *index, Port: uint16(*port)})
	case "accept":
		if *peerFile == "" || *inbound != "" || *action != "" {
			return invalid()
		}
		view, err = runtime.AcceptTraversal(g.ctx, traversalquic.AcceptRequest{ID: args[1], BookID: *book, PeerID: *peer, PeerFile: *peerFile, OutputFile: *output, SourceIP: *source, InterfaceIndex: *index, Port: uint16(*port)})
	default:
		return invalid()
	}
	if err != nil {
		return err
	}
	if err := writeOutput(g, out, map[string]any{"ok": true, "session": view, "private_file": *output}); err != nil {
		return appliedCommandError{err}
	}
	return nil
}
