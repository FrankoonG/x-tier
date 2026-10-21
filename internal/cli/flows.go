package cli

import (
	"context"
	"errors"
	"flag"
	"io"
)

type FlowRuntime interface {
	FlowStatus(context.Context, int, int) (any, error)
}
type flowRuntimeKey struct{}

func WithFlowRuntime(ctx context.Context, r FlowRuntime) context.Context {
	return context.WithValue(ctx, flowRuntimeKey{}, r)
}
func localFlow(g globals, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "list" || g.dryRun {
		return commandError{"flow.arguments", errors.New("use local flow list [--cursor <n>] [--limit 1..64]")}
	}
	flags := flag.NewFlagSet("flow list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cursor := flags.Int("cursor", 0, "")
	limit := flags.Int("limit", 32, "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *cursor < 0 || *limit < 1 || *limit > 64 {
		return errors.New("flow: invalid page")
	}
	runtime, ok := g.ctx.Value(flowRuntimeKey{}).(FlowRuntime)
	if !ok || !g.daemon {
		return errors.New("flow: owning daemon required")
	}
	page, err := runtime.FlowStatus(g.ctx, *cursor, *limit)
	if err != nil {
		return err
	}
	return writeOutput(g, out, map[string]any{"ok": true, "flows": page})
}
