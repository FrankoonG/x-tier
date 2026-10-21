package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/remotecontrol"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// RunControlStdio is an early, local-process CLI entry, before generic offline
// store setup/dispatch. Its inherited stdin/stdout are owned by this invocation.
// It forwards one validated request using the target's existing protected token.
func RunControlStdio(ctx context.Context, args []string, stdin io.ReadCloser, stdout io.WriteCloser, stderr io.Writer) int {
	flags := flag.NewFlagSet("control stdio", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "")
	scope := flags.String("scope", "", "")
	control := flags.String("control", controlapi.DefaultAddr, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *configPath == "" {
		_, _ = io.WriteString(stderr, "control stdio arguments are invalid\n")
		return 2
	}
	allow := strings.Split(*scope, ",")
	if remotecontrol.ValidateScopes(allow) != nil {
		_, _ = io.WriteString(stderr, "control stdio requires explicit SSH operation scope\n")
		return 2
	}
	canonical, err := configstore.CanonicalPath(*configPath)
	if err != nil {
		return 2
	}
	store, err := statestore.Open(canonical)
	if err != nil {
		_, _ = io.WriteString(stderr, "control stdio protected state is unavailable\n")
		return 1
	}
	defer store.Close()
	execute := func(ctx context.Context, request controlapi.Request) (controlapi.Response, error) {
		cfg, err := configstore.LoadStoreExisting(store)
		if err != nil {
			return controlapi.Response{}, errors.New("remote target configuration unavailable")
		}
		if err := validateRemoteTargetScope(request, allow, cfg); err != nil {
			return controlapi.Response{}, err
		}
		token, err := controlapi.ReadStoreToken(store, statestore.ControlToken)
		if err != nil {
			return controlapi.Response{}, errors.New("remote local control token unavailable")
		}
		response, err := controlapi.ExecuteTokenContext(ctx, *control, token, request)
		if err != nil {
			return controlapi.Response{}, err
		}
		return filterRemoteNodeRead(request, request.OperatorScopes, cfg, response)
	}
	if err := remotecontrol.ServeStdio(ctx, stdin, stdout, allow, execute); err != nil {
		_, _ = io.WriteString(stderr, "control stdio exchange failed\n")
		return 1
	}
	return 0
}

type remoteScopesKey struct{}
type scopedCommandKey struct{}

// WithRemoteScopes attaches an already authenticated local-control restriction.
// A missing optional field keeps ordinary local CLI authority; an explicitly
// supplied empty/invalid set fails closed when the command is checked.
func WithRemoteScopes(ctx context.Context, scopes []string) context.Context {
	if scopes == nil {
		return ctx
	}
	return context.WithValue(ctx, remoteScopesKey{}, append([]string{}, scopes...))
}
func WithScopedCommand(ctx context.Context, args []string) context.Context {
	return context.WithValue(ctx, scopedCommandKey{}, append([]string(nil), args...))
}

// CheckTargetScope must run inside the existing config CAS callback before any
// mutation, as well as on a detached config for reads/dry-run. Caller-supplied
// resource labels never replace this target-local purpose lookup.
func CheckTargetScope(ctx context.Context, cfg configstore.Config) error {
	if ctx == nil {
		return remotecontrol.ErrCommand
	}
	allow, present := ctx.Value(remoteScopesKey{}).([]string)
	if !present {
		return nil
	}
	if remotecontrol.ValidateScopes(allow) != nil {
		return remotecontrol.ErrCommand
	}
	args, ok := ctx.Value(scopedCommandKey{}).([]string)
	if !ok {
		return remotecontrol.ErrCommand
	}
	operation, err := remotecontrol.Classify(args)
	if err != nil {
		return err
	}
	required := operation.Scope
	if len(args) == 3 && args[0] == "local" && (args[1] == "inbound" && (args[2] == "list" || args[2] == "protocols") || args[1] == "xray" && args[2] == "profiles") {
		if remotecontrol.HasScope(allow, "node.read") || remotecontrol.HasScope(allow, "user.read") {
			return nil
		}
		return remotecontrol.ErrCommand
	}
	if len(args) >= 3 && args[0] == "local" && args[1] == "inbound" && operation.Mutation {
		if len(args) < 4 {
			return remotecontrol.ErrCommand
		}
		resource, action := args[3], args[2]
		before, _, exists := configstore.FindInbound(cfg.NodeInbound, resource)
		if !exists {
			for _, in := range cfg.NodeInbound {
				if in.Kind == resource && in.ID == "" {
					before, exists = in, true
					break
				}
			}
		}
		purpose := ""
		if exists {
			purpose = before.Purpose
		}
		if purpose == "user" {
			required = "user.write"
		}
		if !exists && action == "add" {
			if remoteFlag(args[4:], "purpose") == "user" {
				required = "user.write"
			}
		}
		if !remotecontrol.HasScope(allow, required) {
			return remotecontrol.ErrCommand
		}
		desired := remoteFlag(args[4:], "purpose")
		if action == "add" && desired == "" {
			return remotecontrol.ErrCommand
		}
		if action == "set" && !exists && desired == "" {
			if resource == "node-vless" {
				desired = "node"
			} else {
				desired = "user"
			}
		}
		if desired != "" {
			scope := "node.write"
			if desired == "user" {
				scope = "user.write"
			} else if desired != "node" {
				return remotecontrol.ErrCommand
			}
			if !remotecontrol.HasScope(allow, scope) {
				return remotecontrol.ErrCommand
			}
		}
		return nil
	}
	if len(args) >= 4 && args[0] == "local" && args[1] == "xray" && args[2] == "profile" {
		if (args[3] == "add" || args[3] == "remove") && len(args) < 5 {
			return remotecontrol.ErrCommand
		}
		userScope := "user.read"
		if operation.Mutation {
			userScope = "user.write"
		}
		if existing, ok := cfg.XrayProfiles[operation.Resource]; ok && existing.Kind != "vless" {
			required = userScope
		} else if !ok && args[3] == "add" && remoteFlag(args[5:], "kind") != "vless" {
			required = userScope
		}
		if !remotecontrol.HasScope(allow, required) {
			return remotecontrol.ErrCommand
		}
		if args[3] == "add" {
			kind := remoteFlag(args[5:], "kind")
			scope := "node.write"
			if kind != "vless" {
				scope = "user.write"
			}
			if !remotecontrol.HasScope(allow, scope) {
				return remotecontrol.ErrCommand
			}
		}
		if args[3] == "validate" && operation.Resource == "" && !remotecontrol.HasScope(allow, "user.read") {
			return remotecontrol.ErrCommand
		}
		return nil
	}
	return func() error {
		if !remotecontrol.HasScope(allow, required) {
			return remotecontrol.ErrCommand
		}
		return nil
	}()
}

func validateRemoteTargetScope(request controlapi.Request, allow []string, cfg configstore.Config) error {
	effective, err := remotecontrol.EffectiveScopes(allow, request.OperatorScopes)
	if err != nil {
		return err
	}
	return CheckTargetScope(WithScopedCommand(WithRemoteScopes(context.Background(), effective), request.Args), cfg)
}
func remoteFlag(args []string, name string) string {
	value := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		// Mirror flag.FlagSet's one/two-dash forms and stop at the first
		// positional argument. Looking past that point can let an ignored flag
		// hide an earlier effective purpose/kind expansion.
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			break
		}
		arg = strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		flagName, current, inline := strings.Cut(arg, "=")
		if inline {
			if flagName == name {
				value = current
			}
			continue
		}
		boolean := flagName == "managed-users" || flagName == "nested" || flagName == "allow-insecure-plaintext" || flagName == "revoke-egress-grant"
		if boolean {
			continue
		}
		if i+1 >= len(args) {
			break
		}
		i++
		if flagName == name {
			value = args[i]
		}
	}
	return value
}

func filterRemoteNodeRead(request controlapi.Request, allow []string, cfg configstore.Config, response controlapi.Response) (controlapi.Response, error) {
	if response.ExitCode != 0 {
		return response, nil
	}
	args := request.Args
	if len(args) < 2 || args[0] != "local" {
		return response, nil
	}
	filterInbound := args[1] == "status" || len(args) == 3 && args[1] == "inbound" && args[2] == "list"
	filterProfiles := len(args) == 3 && args[1] == "xray" && args[2] == "profiles"
	if !filterInbound && !filterProfiles {
		return response, nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal([]byte(response.Stdout), &doc) != nil {
		return controlapi.Response{}, remotecontrol.ErrProtocol
	}
	if filterInbound {
		var entries []map[string]json.RawMessage
		if json.Unmarshal(doc["inbounds"], &entries) != nil {
			return controlapi.Response{}, remotecontrol.ErrProtocol
		}
		kept := []map[string]json.RawMessage{}
		for _, entry := range entries {
			var purpose string
			_ = json.Unmarshal(entry["purpose"], &purpose)
			if purpose == "node" && remotecontrol.HasScope(allow, "node.read") || purpose == "user" && remotecontrol.HasScope(allow, "user.read") {
				kept = append(kept, entry)
			}
		}
		doc["inbounds"], _ = json.Marshal(kept)
	}
	if filterProfiles {
		var profiles map[string]map[string]json.RawMessage
		if json.Unmarshal(doc["xray_profiles"], &profiles) != nil {
			return controlapi.Response{}, remotecontrol.ErrProtocol
		}
		for id, profile := range profiles {
			var kind string
			_ = json.Unmarshal(profile["kind"], &kind)
			if kind == "vless" && !remotecontrol.HasScope(allow, "node.read") || kind != "vless" && !remotecontrol.HasScope(allow, "user.read") {
				delete(profiles, id)
			}
		}
		doc["xray_profiles"], _ = json.Marshal(profiles)
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return controlapi.Response{}, remotecontrol.ErrProtocol
	}
	response.Stdout = string(raw) + "\n"
	return response, nil
}

func localRemote(g globals, args []string, out io.Writer) error {
	if len(args) == 0 {
		return commandError{"remote.arguments", remotecontrol.ErrProfile}
	}
	action := args[0]
	if action == "list" || action == "show" {
		cfg, err := loadConfig(g)
		if err != nil {
			return err
		}
		ids := []string{}
		for name := range cfg.RemoteNodes {
			ids = append(ids, name)
		}
		sort.Strings(ids)
		profiles := []remotecontrol.PublicProfile{}
		if action == "show" {
			if len(args) != 2 {
				return remotecontrol.ErrProfile
			}
			p, ok := cfg.RemoteNodes[args[1]]
			if !ok {
				return remotecontrol.ErrProfile
			}
			profiles = append(profiles, p.Public())
		} else {
			if len(args) != 1 {
				return remotecontrol.ErrProfile
			}
			for _, id := range ids {
				profiles = append(profiles, cfg.RemoteNodes[id].Public())
			}
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision": cfg.Revision, "remote_nodes": profiles})
	}
	if action == "remove" {
		if len(args) != 2 {
			return remotecontrol.ErrProfile
		}
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			if _, ok := cfg.RemoteNodes[args[1]]; !ok {
				return nil, remotecontrol.ErrProfile
			}
			delete(cfg.RemoteNodes, args[1])
			return map[string]any{"removed": args[1]}, nil
		})
	}
	if action != "put" {
		return remotecontrol.ErrProfile
	}
	flags := flag.NewFlagSet("remote put", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("profile-file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
		return remotecontrol.ErrProfile
	}
	raw, err := configstore.ReadProtectedFile(*file, 32<<10)
	if err != nil {
		return commandError{"remote.profile_file", remotecontrol.ErrProfile}
	}
	defer clear(raw)
	if configstore.ValidateJSONObject(raw) != nil {
		return remotecontrol.ErrProfile
	}
	var profile remotecontrol.Profile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&profile) != nil || decoder.Decode(new(any)) != io.EOF || remotecontrol.ValidateProfile(profile) != nil {
		return remotecontrol.ErrProfile
	}
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		if cfg.RemoteNodes == nil {
			cfg.RemoteNodes = map[string]remotecontrol.Profile{}
		}
		cfg.RemoteNodes[profile.Name] = profile
		if err := remotecontrol.ValidateProfiles(cfg.RemoteNodes); err != nil {
			return nil, err
		}
		return map[string]any{"remote_node": profile.Public()}, nil
	})
}

// runRemoteCommand must execute in the local CLI process, not in xtierd's
// command dispatcher. Request ID and target revision are chosen once here.
func runRemoteCommand(g globals, args []string, stdout, stderr io.Writer) ExecutionResult {
	fail := func(err error) ExecutionResult {
		return ExecutionResult{ExitCode: writeCommandError(g, stdout, stderr, commandError{"remote.command_failed", err})}
	}
	if g.daemon || len(args) < 4 || args[0] != "exec" {
		return fail(remotecontrol.ErrCommand)
	}
	name := args[1]
	flags := flag.NewFlagSet("remote exec", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	requestID := flags.String("request-id", "", "")
	separator := -1
	for i, arg := range args[2:] {
		if arg == "--" {
			separator = i + 2
			break
		}
	}
	if separator < 0 || flags.Parse(args[2:separator]) != nil || flags.NArg() != 0 {
		return fail(remotecontrol.ErrCommand)
	}
	canonical, err := configstore.CanonicalPath(g.configPath)
	if err != nil {
		return fail(remotecontrol.ErrProfile)
	}
	cfg, err := configstore.LoadExisting(canonical)
	if err != nil {
		return fail(remotecontrol.ErrProfile)
	}
	profile, ok := cfg.RemoteNodes[name]
	if !ok {
		return fail(remotecontrol.ErrProfile)
	}
	if *requestID == "" {
		*requestID, err = controlapi.NewRequestID()
		if err != nil {
			return fail(remotecontrol.ErrProtocol)
		}
	}
	request := controlapi.Request{Args: append([]string(nil), args[separator+1:]...), JSON: g.json, DryRun: g.dryRun, Revision: g.revision, RequestID: *requestID}
	if _, err := remotecontrol.ValidateCommand(request, profile.Allow); err != nil {
		return fail(err)
	}
	client, err := remotecontrol.NewClient(profile, remotecontrol.Options{CheckFile: func(path string, max int64) error {
		raw, err := configstore.ReadProtectedFile(path, max)
		clear(raw)
		return err
	}})
	if err != nil {
		return fail(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.Close(ctx)
	}()
	response, err := client.Execute(g.ctx, request)
	if err != nil {
		if errors.Is(err, remotecontrol.ErrIndeterminate) {
			code := writeIndeterminateMutation(g, stdout, stderr, *requestID, errors.New("remote operation outcome is unknown; reconcile the same request ID"))
			return ExecutionResult{ExitCode: code, Outcome: controlapi.MutationOutcomeIndeterminate}
		}
		return fail(err)
	}
	if response.Stdout != "" {
		if _, err := io.WriteString(stdout, response.Stdout); err != nil {
			return ExecutionResult{ExitCode: controlapi.IndeterminateExitCode, Outcome: controlapi.MutationOutcomeIndeterminate}
		}
	}
	if response.Stderr != "" {
		_, _ = io.WriteString(stderr, response.Stderr)
	}
	return ExecutionResult{ExitCode: response.ExitCode, Applied: response.Applied, Outcome: response.Outcome}
}

// Retain explicit pipe ownership in the public CLI entry; callers normally use
// os.Stdin/os.Stdout. This assertion also documents the native process boundary.
var _ io.ReadCloser = (*os.File)(nil)
