package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// `xtierctl --target <node-id> …` is remote full control (14 §11.3, WP2.10):
// the local daemon checks that this node has full control of the target and
// forwards the request over the realm channel; the target runs it. Like the
// panel, the CLI then speaks the typed /v1/domain/* routes, never the
// command endpoint, which is local-only (11 §14.2). The common reads have
// their usual names; any route the target accepts remotely is reachable as
// `api <METHOD> <path>` with the JSON body from --file or standard input.
// Commands that are local-only by nature (realm membership, identity, SSH
// remote, Web account, backup) are refused before anything is sent.

const targetUsage = "with --target use: local status | local inbound list | local settings show | api <METHOD> <path> [--file <file>]"

// maxTargetBodyBytes bounds a request body read for `api`; it equals the
// control server's request limit.
const maxTargetBodyBytes = 1 << 20

// targetCall is one parsed remote command.
type targetCall struct {
	method, path string
	body         []byte
	mutating     bool
}

func targetCommandError(code, message string) error {
	return commandError{code, errors.New(message)}
}

// parseTargetCall maps a command line to the domain route it calls on the
// target.
func parseTargetCall(args []string, stdin io.Reader) (targetCall, error) {
	joined := strings.Join(args, " ")
	switch joined {
	case "local status":
		return targetCall{method: http.MethodGet, path: controlapi.DomainLocalPath}, nil
	case "local inbound list":
		return targetCall{method: http.MethodGet, path: controlapi.DomainInboundsPath}, nil
	case "local settings show":
		return targetCall{method: http.MethodGet, path: controlapi.DomainSettingsPath}, nil
	}
	if len(args) == 0 {
		return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
	}
	switch args[0] {
	case "api":
		return parseTargetAPICall(args[1:], stdin)
	case "realm", "remote", "web", "backup", "state", "migrate", "migration", "config":
		return targetCall{}, targetCommandError("remote.target_forbidden", "this command only runs on this node")
	case "local":
		if len(args) > 1 && (args[1] == "identity" || args[1] == "config" || args[1] == "remote") {
			return targetCall{}, targetCommandError("remote.target_forbidden", "this command only runs on this node")
		}
	}
	return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
}

func parseTargetAPICall(args []string, stdin io.Reader) (targetCall, error) {
	if len(args) < 2 {
		return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
	}
	method, path := strings.ToUpper(args[0]), args[1]
	flags := flag.NewFlagSet("api", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "request body file")
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 {
		return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
	}
	route, ok := controlapi.LookupDomainRoute(path, method)
	if !ok {
		return targetCall{}, targetCommandError("remote.route_unknown", "no domain route "+method+" "+path)
	}
	if !route.RemoteCallable() {
		return targetCall{}, targetCommandError("remote.target_forbidden", "this route cannot be called on another node")
	}
	call := targetCall{method: method, path: route.Path, mutating: route.Mutating}
	if method == http.MethodGet {
		if *file != "" {
			return targetCall{}, targetCommandError("remote.body_forbidden", "a read carries no body")
		}
		return call, nil
	}
	var source io.Reader = stdin
	if *file != "" {
		opened, err := os.Open(*file)
		if err != nil {
			return targetCall{}, targetCommandError("remote.body_unreadable", "the request body file cannot be read")
		}
		defer opened.Close()
		source = opened
	}
	body, err := io.ReadAll(io.LimitReader(source, maxTargetBodyBytes+1))
	if err != nil || len(body) > maxTargetBodyBytes || !json.Valid(body) {
		return targetCall{}, targetCommandError("remote.body_invalid", "the request body must be one JSON value of at most 1 MiB")
	}
	call.body = body
	return call, nil
}

// runTargetCommand runs one command on another node through the local
// daemon.
func runTargetCommand(g globals, daemon bool, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if daemon {
		return writeCommandError(g, stdout, stderr, targetCommandError("remote.local_process_required", "a target node can only be named by a local xtierctl process"))
	}
	if g.offline {
		return writeCommandError(g, stdout, stderr, targetCommandError("remote.daemon_required", "remote full control needs the running daemon"))
	}
	if g.dryRun {
		return writeCommandError(g, stdout, stderr, targetCommandError("remote.dry_run_in_body", "with --target, put \"dry_run\": true in the request body"))
	}
	target, err := identity.ParseNodeID(g.target)
	if err != nil {
		return writeCommandError(g, stdout, stderr, targetCommandError("remote.target_invalid", "the target is not a node ID"))
	}
	configPath, err := configstore.CanonicalPath(g.configPath)
	if err != nil {
		return writeCommandError(g, stdout, stderr, err)
	}
	token, err := readConfigStoreToken(configPath, statestore.ControlToken)
	if err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"control.token_unavailable", err})
	}
	ctx := g.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return RunTarget(ctx, RealmConnection{Control: g.control, Token: token, JSON: g.json}, target, args, stdin, stdout, stderr)
}

// RunTarget runs one command on target through the daemon at conn and
// returns the exit code. The target's answer is printed as it came.
func RunTarget(ctx context.Context, conn RealmConnection, target identity.NodeID, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	g := globals{json: conn.JSON}
	call, err := parseTargetCall(args, stdin)
	if err != nil {
		return writeCommandError(g, stdout, stderr, err)
	}
	status, body, err := controlapi.AuthenticatedTargetRequestTokenContext(ctx, conn.Control, conn.Token, call.method, call.path, target, call.body)
	if err != nil {
		if call.mutating {
			requestID := mutationRequestID(json.RawMessage(call.body))
			if controlapi.CommandMayHaveApplied(err) {
				return writeIndeterminateMutation(g, stdout, stderr, requestID, err)
			}
			return writeRejectedMutation(g, stdout, stderr, requestID, err)
		}
		return writeCommandError(g, stdout, stderr, err)
	}
	if status != http.StatusOK {
		return writeRealmFailure(g, stdout, stderr, body)
	}
	if err := writeRealmBody(conn.JSON, body, stdout); err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"remote.output_failed", err})
	}
	var outcome struct {
		Outcome controlapi.MutationOutcome `json:"outcome"`
	}
	if call.mutating && json.Unmarshal(body, &outcome) == nil && outcome.Outcome == controlapi.MutationOutcomeIndeterminate {
		return controlapi.IndeterminateExitCode
	}
	return 0
}
