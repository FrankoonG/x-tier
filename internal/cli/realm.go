package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// `xtierctl realm …` (14 §11.3) is a client of the daemon's typed realm
// routes, the same ones the panel calls, so both get the same answers from
// the same configops operations. It does not go through the command
// endpoint: that endpoint caches requests and responses, and the join and
// token commands carry the realm key. A token is read only from standard
// input or --file, never from the command line (shell history, process
// list), and written only to standard output or a new 0600 file.
//
// Inside the daemon (the command endpoint, reached over SSH by `remote`)
// only the realm reads run; SSH remote never exports a token or changes a
// membership or the tree (14 WP2.7).

const maxRealmTokenBytes = 64 << 10

const realmUsage = "use realm list | show <realm> | create --name <name> | rename <realm> --name <name> | token <realm> [--out <file>] | " +
	"join [--file <file>] [--dry-run] | leave <realm> [--force] | kick <realm> <node-id>... | rotate <realm> | members <realm> | " +
	"events <realm> | credentials <realm> [--inbound <id>] | tree [<realm>] | adopt <parent-realm> [--file <file>] [--dry-run] | " +
	"release <parent-realm> <child-realm> | detach <realm> | mark-last-layer <parent-realm> <child-realm>... | " +
	"unmark-last-layer <parent-realm> <child-realm>..."

type realmRuntimeKey struct{}

// WithRealmRuntime gives daemon-side realm reads the daemon's realm service.
func WithRealmRuntime(ctx context.Context, runtime configops.RealmRuntime) context.Context {
	return context.WithValue(ctx, realmRuntimeKey{}, runtime)
}

func realmUsageError() error {
	return commandError{"realm.arguments", errors.New(realmUsage)}
}

// RealmConnection is how a realm command reaches the local daemon.
type RealmConnection struct {
	Control string
	Token   string
	JSON    bool
	DryRun  bool
	// Revision is sent with mutations; realm operations do not change the
	// configuration revision, so it is informational.
	Revision int64
}

func runRealmClient(g globals, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if g.offline {
		return writeCommandError(g, stdout, stderr, commandError{"realm.daemon_required", errors.New("realm commands need the running daemon")})
	}
	token, err := readConfigStoreToken(g.configPath, statestore.ControlToken)
	if err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"control.token_unavailable", err})
	}
	ctx := g.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return RunRealm(ctx, RealmConnection{Control: g.control, Token: token, JSON: g.json, DryRun: g.dryRun, Revision: g.revision}, args, stdin, stdout, stderr)
}

// realmCall is one parsed realm command: the route, its body and what to do
// with the answer.
type realmCall struct {
	method, path string
	body         any
	mutating     bool
	token        bool
	out          string
	secretBody   []byte
}

func parseRealmCall(conn RealmConnection, args []string, stdin io.Reader) (realmCall, error) {
	if len(args) == 0 {
		return realmCall{}, realmUsageError()
	}
	action, rest := args[0], args[1:]
	flags := flag.NewFlagSet("realm "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	positional := func(n int) ([]string, error) {
		if len(rest) < n {
			return nil, realmUsageError()
		}
		if err := flags.Parse(rest[n:]); err != nil {
			return nil, realmUsageError()
		}
		return rest[:n], nil
	}
	request := func() controlapi.DomainMutationRequest {
		id, _ := controlapi.NewRequestID()
		revision := conn.Revision
		if revision < 0 {
			revision = 0
		}
		return controlapi.DomainMutationRequest{APIVersion: controlapi.DomainAPIVersion, Revision: revision, DryRun: conn.DryRun, RequestID: id}
	}
	read := func(path string, realmArg string) realmCall {
		return realmCall{method: http.MethodPost, path: path, body: controlapi.RealmRequest{APIVersion: controlapi.DomainAPIVersion, Realm: realmArg}}
	}
	switch action {
	case "list":
		if len(rest) != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodGet, path: controlapi.DomainRealmsPath}, nil
	case "show", "members", "events":
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		path := map[string]string{"show": controlapi.DomainRealmShowPath, "members": controlapi.DomainRealmMembersPath, "events": controlapi.DomainRealmEventsPath}[action]
		return read(path, p[0]), nil
	case "credentials":
		inbound := flags.String("inbound", "", "")
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmCredentialsPath,
			body: controlapi.RealmCredentialsRequest{APIVersion: controlapi.DomainAPIVersion, Realm: p[0], InboundID: *inbound}}, nil
	case "tree":
		if len(rest) > 1 {
			return realmCall{}, realmUsageError()
		}
		body := controlapi.RealmTreeRequest{APIVersion: controlapi.DomainAPIVersion}
		if len(rest) == 1 {
			body.Tree = rest[0]
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmTreePath, body: body}, nil
	case "create":
		name := flags.String("name", "", "")
		if _, err := positional(0); err != nil || flags.NArg() != 0 || *name == "" {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmCreatePath, mutating: true,
			body: controlapi.RealmCreateRequest{DomainMutationRequest: request(), Name: *name}}, nil
	case "rename":
		name := flags.String("name", "", "")
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 || *name == "" {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmRenamePath, mutating: true,
			body: controlapi.RealmRenameRequest{DomainMutationRequest: request(), Realm: p[0], Name: *name}}, nil
	case "token":
		out := flags.String("out", "", "")
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 || conn.DryRun {
			return realmCall{}, realmUsageError()
		}
		call := realmCall{method: http.MethodPost, path: controlapi.DomainRealmTokenPath, token: true,
			body: controlapi.RealmTokenRequest{APIVersion: controlapi.DomainAPIVersion, Realm: p[0]}}
		if *out != "" {
			absolute, err := filepath.Abs(*out)
			if err != nil {
				return realmCall{}, commandError{"realm.out_invalid", errors.New("the output path is invalid")}
			}
			call.out = filepath.Clean(absolute)
			// Refuse before the export, not after: no token is fetched for
			// a file that cannot be created (the write is exclusive anyway).
			if _, err := os.Lstat(call.out); !errors.Is(err, os.ErrNotExist) {
				return realmCall{}, commandError{"realm.out_unwritable", errors.New("the token file must not exist yet")}
			}
		}
		return call, nil
	case "join":
		file := flags.String("file", "", "")
		dryRun := flags.Bool("dry-run", false, "")
		if err := flags.Parse(rest); err != nil {
			// Never echo an unknown argument: it may be a pasted token.
			return realmCall{}, realmUsageError()
		}
		if flags.NArg() != 0 {
			return realmCall{}, commandError{"realm.token_argument_forbidden", errors.New("a token is read from standard input or --file, never from the command line")}
		}
		text, err := readRealmToken(*file, stdin)
		if err != nil {
			return realmCall{}, err
		}
		join := controlapi.RealmJoinRequest{DomainMutationRequest: request(), Token: controlapi.SecretText(text)}
		join.DryRun = join.DryRun || *dryRun
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmJoinPath, mutating: !join.DryRun, body: join, secretBody: text}, nil
	case "leave":
		force := flags.Bool("force", false, "")
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmLeavePath, mutating: true,
			body: controlapi.RealmLeaveRequest{DomainMutationRequest: request(), Realm: p[0], Force: *force}}, nil
	case "kick":
		if len(rest) < 2 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmKickPath, mutating: true,
			body: controlapi.RealmKickRequest{DomainMutationRequest: request(), Realm: rest[0], Nodes: rest[1:]}}, nil
	case "rotate":
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmRotatePath, mutating: true,
			body: controlapi.RealmRotateRequest{DomainMutationRequest: request(), Realm: p[0]}}, nil
	case "adopt":
		return parseRealmAdopt(flags, rest, request(), stdin)
	case "release":
		p, err := positional(2)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmReleasePath, mutating: true,
			body: controlapi.RealmReleaseRequest{DomainMutationRequest: request(), Parent: p[0], Child: p[1]}}, nil
	case "detach":
		p, err := positional(1)
		if err != nil || flags.NArg() != 0 {
			return realmCall{}, realmUsageError()
		}
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmDetachPath, mutating: true,
			body: controlapi.RealmDetachRequest{DomainMutationRequest: request(), Realm: p[0]}}, nil
	case "mark-last-layer", "unmark-last-layer":
		if len(rest) < 2 {
			return realmCall{}, realmUsageError()
		}
		mark := action == "mark-last-layer"
		return realmCall{method: http.MethodPost, path: controlapi.DomainRealmLastLayerPath, mutating: true,
			body: controlapi.RealmLastLayerRequest{DomainMutationRequest: request(), Parent: rest[0], Children: rest[1:], LastLayer: &mark}}, nil
	}
	return realmCall{}, realmUsageError()
}

// parseRealmAdopt reads `realm adopt <parent-realm> [--file <file>]
// [--dry-run]`, flags before or after the parent. The token comes from
// standard input or the file only: a token in place of an argument is
// refused without being sent or echoed.
func parseRealmAdopt(flags *flag.FlagSet, rest []string, request controlapi.DomainMutationRequest, stdin io.Reader) (realmCall, error) {
	file := flags.String("file", "", "")
	dryRun := flags.Bool("dry-run", false, "")
	parent, args := "", rest
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		parent, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil {
		// Never echo an unknown argument: it may be a pasted token.
		return realmCall{}, realmUsageError()
	}
	extra := flags.Args()
	if parent == "" && len(extra) > 0 {
		parent, extra = extra[0], extra[1:]
	}
	forbidden := commandError{"realm.token_argument_forbidden", errors.New("a token is read from standard input or --file, never from the command line")}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(parent)), realmkey.TokenPrefix) || len(extra) != 0 {
		return realmCall{}, forbidden
	}
	if parent == "" {
		return realmCall{}, realmUsageError()
	}
	text, err := readRealmToken(*file, stdin)
	if err != nil {
		return realmCall{}, err
	}
	adopt := controlapi.RealmAdoptRequest{DomainMutationRequest: request, Parent: parent, Token: controlapi.SecretText(text)}
	adopt.DryRun = adopt.DryRun || *dryRun
	return realmCall{method: http.MethodPost, path: controlapi.DomainRealmAdoptPath, mutating: !adopt.DryRun, body: adopt, secretBody: text}, nil
}

// readRealmToken reads a token from a protected file or standard input.
func readRealmToken(file string, stdin io.Reader) ([]byte, error) {
	var text []byte
	var err error
	if file != "" {
		text, err = configstore.ReadProtectedFile(file, maxRealmTokenBytes)
		if err != nil {
			return nil, commandError{"realm.token_unreadable", errors.New("cannot read the protected token file")}
		}
	} else {
		if stdin == nil {
			return nil, commandError{"realm.token_unreadable", errors.New("no token on standard input")}
		}
		text, err = io.ReadAll(io.LimitReader(stdin, maxRealmTokenBytes+1))
		if err != nil || len(text) > maxRealmTokenBytes {
			clear(text)
			return nil, commandError{"realm.token_unreadable", errors.New("cannot read the token from standard input")}
		}
	}
	trimmed := bytes.TrimSpace(text)
	if len(trimmed) == 0 {
		clear(text)
		return nil, commandError{"realm.token_unreadable", errors.New("the token is empty")}
	}
	out := bytes.Clone(trimmed)
	clear(text)
	return out, nil
}

// RunRealm runs one realm command against the daemon's typed routes and
// returns the exit code. The daemon's answer is printed as it came, so the
// CLI and the API agree by construction.
func RunRealm(ctx context.Context, conn RealmConnection, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	g := globals{json: conn.JSON}
	call, err := parseRealmCall(conn, args, stdin)
	if err != nil {
		return writeCommandError(g, stdout, stderr, err)
	}
	defer clear(call.secretBody)
	var payload []byte
	if call.body != nil {
		payload, err = json.Marshal(call.body)
		if err != nil {
			return writeCommandError(g, stdout, stderr, commandError{"realm.request_invalid", errors.New("the request does not encode")})
		}
		defer clear(payload)
	}
	status, body, err := controlapi.AuthenticatedRequestTokenContext(ctx, conn.Control, conn.Token, call.method, call.path, payload)
	if err != nil {
		if call.mutating {
			requestID := mutationRequestID(call.body)
			if controlapi.CommandMayHaveApplied(err) {
				return writeIndeterminateMutation(g, stdout, stderr, requestID, err)
			}
			return writeRejectedMutation(g, stdout, stderr, requestID, err)
		}
		return writeCommandError(g, stdout, stderr, err)
	}
	if call.token {
		defer clear(body)
	}
	if status != http.StatusOK {
		return writeRealmFailure(g, stdout, stderr, body)
	}
	if call.token {
		return writeRealmToken(g, call.out, body, stdout, stderr)
	}
	if err := writeRealmBody(conn.JSON, body, stdout); err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"realm.output_failed", err})
	}
	var outcome struct {
		Outcome controlapi.MutationOutcome `json:"outcome"`
		Result  struct {
			Blocked bool `json:"blocked"`
		} `json:"result"`
	}
	decoded := json.Unmarshal(body, &outcome) == nil
	if call.mutating && decoded && outcome.Outcome == controlapi.MutationOutcomeIndeterminate {
		return controlapi.IndeterminateExitCode
	}
	if decoded && outcome.Result.Blocked {
		// A preview whose checks block (an adoption's): the change would
		// be refused, so a script must not read success.
		return 1
	}
	return 0
}

func mutationRequestID(body any) string {
	raw, _ := json.Marshal(body)
	var meta controlapi.DomainMutationRequest
	_ = json.Unmarshal(raw, &meta)
	return meta.RequestID
}

// writeRealmBody prints a domain answer: as received with --json, indented
// otherwise.
func writeRealmBody(compact bool, body []byte, out io.Writer) error {
	if compact {
		_, err := out.Write(append(bytes.TrimRight(body, "\n"), '\n'))
		return err
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, bytes.TrimSpace(body), "", "  "); err != nil {
		return err
	}
	indented.WriteByte('\n')
	_, err := out.Write(indented.Bytes())
	return err
}

func writeRealmFailure(g globals, stdout, stderr io.Writer, body []byte) int {
	var failure controlapi.DomainError
	if err := json.Unmarshal(body, &failure); err != nil || failure.ErrorCode == "" {
		return writeCommandError(g, stdout, stderr, commandError{"control.response_invalid", errors.New("the daemon answer was not a domain error")})
	}
	exit := 1
	if failure.Outcome == controlapi.MutationOutcomeIndeterminate {
		exit = controlapi.IndeterminateExitCode
	}
	if g.json {
		_ = writeRealmBody(true, body, stdout)
		return exit
	}
	fmt.Fprintf(stderr, "%s: %s\n", failure.ErrorCode, sanitizeErrorMessage(failure.Message))
	return exit
}

// writeRealmToken prints the token, or writes it to a new 0600 file and
// prints only where it went.
func writeRealmToken(g globals, out string, body []byte, stdout, stderr io.Writer) int {
	var response controlapi.RealmTokenResponse
	if err := json.Unmarshal(body, &response); err != nil || !response.OK || len(response.Token) == 0 {
		return writeCommandError(g, stdout, stderr, commandError{"control.response_invalid", errors.New("the daemon answer carried no token")})
	}
	defer response.Token.Clear()
	if out != "" {
		line := append(bytes.Clone(response.Token), '\n')
		defer clear(line)
		if err := statestore.WriteSecretExportExclusive(out, line); err != nil {
			return writeCommandError(g, stdout, stderr, commandError{"realm.out_unwritable", errors.New("the token file could not be created; it must not exist yet")})
		}
		return writeRealmTokenNotice(g, response, out, stdout)
	}
	if g.json {
		_ = writeRealmBody(true, body, stdout)
		return 0
	}
	line := append(bytes.Clone(response.Token), '\n')
	defer clear(line)
	if _, err := stdout.Write(line); err != nil {
		return 1
	}
	return 0
}

func writeRealmTokenNotice(g globals, response controlapi.RealmTokenResponse, out string, stdout io.Writer) int {
	notice := map[string]any{"ok": true, "realm_id": response.Realm, "epoch": response.Epoch, "written": out}
	if g.json {
		_ = json.NewEncoder(stdout).Encode(notice)
		return 0
	}
	fmt.Fprintf(stdout, "token of %s (epoch %d) written to %s\n", response.Realm, response.Epoch, out)
	return 0
}

// dispatchRealmDaemon runs the realm reads inside the daemon, for the command
// endpoint and SSH remote. Exports and membership changes are refused here.
func dispatchRealmDaemon(g globals, args []string, out io.Writer) error {
	if len(args) == 0 {
		return realmUsageError()
	}
	switch args[0] {
	case "token", "join", "create", "rename", "leave", "kick", "rotate", "adopt", "release", "detach", "mark-last-layer", "unmark-last-layer":
		return commandError{"realm.local_process_required", errors.New("realm changes and token exports run only from the local xtierctl process")}
	}
	var runtime configops.RealmRuntime
	if g.ctx != nil {
		runtime, _ = g.ctx.Value(realmRuntimeKey{}).(configops.RealmRuntime)
	}
	conn := RealmConnection{}
	call, err := parseRealmCall(conn, args, nil)
	if err != nil {
		return err
	}
	view, err := runRealmRead(g, runtime, call)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(view)
	if err != nil {
		return err
	}
	payload := map[string]any{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return err
	}
	payload["ok"] = true
	return writeOutput(g, out, payload)
}

func runRealmRead(g globals, runtime configops.RealmRuntime, call realmCall) (any, error) {
	parse := func(text string) (realm.RealmID, error) { return configops.ParseRealmID(text) }
	switch body := call.body.(type) {
	case nil:
		return configops.ListRealms(runtime)
	case controlapi.RealmRequest:
		id, err := parse(body.Realm)
		if err != nil {
			return nil, err
		}
		switch call.path {
		case controlapi.DomainRealmShowPath:
			return configops.ShowRealm(runtime, id)
		case controlapi.DomainRealmEventsPath:
			return configops.RealmEvents(runtime, id)
		case controlapi.DomainRealmMembersPath:
			cfg, err := loadConfig(g)
			if err != nil {
				return nil, err
			}
			return configops.RealmMembers(runtime, cfg, id)
		}
	case controlapi.RealmCredentialsRequest:
		id, err := parse(body.Realm)
		if err != nil {
			return nil, err
		}
		return configops.RealmCredentials(runtime, id, body.InboundID)
	case controlapi.RealmTreeRequest:
		tree := realm.TreeID("")
		if body.Tree != "" {
			id, err := parse(body.Tree)
			if err != nil {
				return nil, err
			}
			tree = realm.TreeOf(id)
		}
		return configops.RealmTrees(runtime, tree)
	}
	return nil, realmUsageError()
}
