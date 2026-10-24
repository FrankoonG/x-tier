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

const targetUsage = "with --target use: daemon status | local status | local inbound list | local inbound add|update|remove|enable|disable <id> [flags] | " +
	"local rule list | local rule put <id> --file <file> | local rule remove|enable|disable <id> | " +
	"local route list | local route explain <id> | local route put <id> --file <file> | local route remove|enable|disable <id> | " +
	"local settings show | local settings set [flags] | local transit show | local transit set --file <file> | transit | api <METHOD> <path> [--file <file>]"

// maxTargetBodyBytes bounds a request body read for `api`; it equals the
// control server's request limit.
const maxTargetBodyBytes = 1 << 20

// targetCall is one parsed remote command. create, when set, is the body
// sent again when the target has no object of that ID to replace (a put).
type targetCall struct {
	method, path string
	body, create []byte
	mutating     bool
}

func targetCommandError(code, message string) error {
	return commandError{code, errors.New(message)}
}

// parseTargetCall maps a command line to the domain route it calls on the
// target. revision is the --revision of a mutation (the target's own).
func parseTargetCall(args []string, stdin io.Reader, revision int64) (targetCall, error) {
	joined := strings.Join(args, " ")
	switch joined {
	case "local status":
		return targetCall{method: http.MethodGet, path: controlapi.DomainLocalPath}, nil
	case "local inbound list":
		return targetCall{method: http.MethodGet, path: controlapi.DomainInboundsPath}, nil
	case "local settings show":
		return targetCall{method: http.MethodGet, path: controlapi.DomainSettingsPath}, nil
	case "transit":
		return targetCall{method: http.MethodGet, path: controlapi.DomainTransitPath}, nil
	}
	if len(args) == 0 {
		return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
	}
	if call, ok, err := parseTargetLocalCall(args, revision); ok || err != nil {
		return call, err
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
		if len(args) > 3 && args[1] == "inbound" {
			return parseTargetInboundCall(args[2:], revision)
		}
	}
	return targetCall{}, targetCommandError("remote.target_unsupported", targetUsage)
}

// parseTargetInboundCall maps `local inbound add|update|remove|enable|disable
// <id> [flags]` to the inbound routes, with the flags of the local command.
// A native block file is read here and sent as the request's native block.
func parseTargetInboundCall(args []string, revision int64) (targetCall, error) {
	usage := targetCommandError("remote.target_unsupported", targetUsage)
	action, id := args[0], args[1]
	if !configstore.ValidInboundID(id) {
		return targetCall{}, targetCommandError("config.inbound_id_invalid", "check the inbound ID")
	}
	meta := func() controlapi.DomainMutationRequest {
		requestID, _ := controlapi.NewRequestID()
		if revision < 0 {
			revision = 0
		}
		return controlapi.DomainMutationRequest{APIVersion: controlapi.DomainAPIVersion, Revision: revision, RequestID: requestID}
	}
	encode := func(method, path string, body any) (targetCall, error) {
		raw, err := json.Marshal(body)
		if err != nil {
			return targetCall{}, usage
		}
		return targetCall{method: method, path: path, body: raw, mutating: true}, nil
	}
	flags := flag.NewFlagSet("inbound "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch action {
	case "remove":
		if len(args) != 2 {
			return targetCall{}, usage
		}
		return encode(http.MethodDelete, controlapi.DomainInboundsPath, controlapi.InboundRemoveRequest{DomainMutationRequest: meta(), ID: id})
	case "enable", "disable":
		reason := flags.String("reason", "", "")
		if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
			return targetCall{}, usage
		}
		return encode(http.MethodPatch, controlapi.DomainInboundStatePath, controlapi.InboundStateRequest{DomainMutationRequest: meta(), ID: id, Enabled: action == "enable", Reason: *reason})
	case "add", "update":
	default:
		return targetCall{}, usage
	}
	name := flags.String("name", "", "")
	protocol := flags.String("protocol", "", "")
	purpose := flags.String("purpose", "", "")
	listen := flags.String("listen", "", "")
	managed := flags.Bool("managed-users", false, "")
	certificate := flags.String("certificate", "", "")
	nativeFile := flags.String("native-file", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
		return targetCall{}, usage
	}
	visited := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	var native *controlapi.NativeInboundInput
	if visited["native-file"] {
		payload, err := configstore.ReadProtectedFile(*nativeFile, 768<<10)
		if err != nil {
			return targetCall{}, targetCommandError("config.inbound_native_file_invalid", "the native block file cannot be read")
		}
		defer clear(payload)
		native = &controlapi.NativeInboundInput{}
		decoder := json.NewDecoder(strings.NewReader(string(payload)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(native) != nil {
			return targetCall{}, targetCommandError("config.inbound_native_invalid", "the native block file is not a native block")
		}
	}
	if action == "add" {
		return encode(http.MethodPost, controlapi.DomainInboundsPath, controlapi.InboundCreateRequest{DomainMutationRequest: meta(), ID: id, Name: *name,
			Protocol: *protocol, Purpose: *purpose, Listen: *listen, CertificateID: *certificate, ManagedUsers: *managed, Native: native})
	}
	update := controlapi.InboundUpdateRequest{DomainMutationRequest: meta(), ID: id, Native: native}
	set := func(flagName string, value *string) *string {
		if visited[flagName] {
			return value
		}
		return nil
	}
	update.Name, update.Protocol, update.Purpose = set("name", name), set("protocol", protocol), set("purpose", purpose)
	update.Listen, update.CertificateID = set("listen", listen), set("certificate", certificate)
	if visited["managed-users"] {
		update.ManagedUsers = managed
	}
	return encode(http.MethodPatch, controlapi.DomainInboundsPath, update)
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
	return RunTarget(ctx, RealmConnection{Control: g.control, Token: token, JSON: g.json, Revision: g.revision}, target, args, stdin, stdout, stderr)
}

// targetObjectUnknown reports an answer refusing a replacement because the
// target has no object of that ID.
func targetObjectUnknown(body []byte) bool {
	var failure controlapi.DomainError
	if json.Unmarshal(body, &failure) != nil {
		return false
	}
	return failure.Outcome != controlapi.MutationOutcomeIndeterminate &&
		(failure.ErrorCode == "config.rule_unknown" || failure.ErrorCode == "config.route_intent_unknown")
}

// RunTarget runs one command on target through the daemon at conn and
// returns the exit code. The target's answer is printed as it came.
func RunTarget(ctx context.Context, conn RealmConnection, target identity.NodeID, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	g := globals{json: conn.JSON}
	call, err := parseTargetCall(args, stdin, conn.Revision)
	if err != nil {
		return writeCommandError(g, stdout, stderr, err)
	}
	status, body, err := controlapi.AuthenticatedTargetRequestTokenContext(ctx, conn.Control, conn.Token, call.method, call.path, target, call.body)
	if err == nil && status != http.StatusOK && call.create != nil && targetObjectUnknown(body) {
		// Nothing of that ID to replace: create it, as the local put does.
		call.body = call.create
		status, body, err = controlapi.AuthenticatedTargetRequestTokenContext(ctx, conn.Control, conn.Token, call.method, call.path, target, call.body)
	}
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
