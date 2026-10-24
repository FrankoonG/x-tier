package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/route"
)

// The commands --target maps besides inbounds (14 §11.3: --target is a
// global flag): the daemon's status, rules, routes, settings and the transit
// setting, each to the typed route the panel uses for it. A put that
// replaces a rule or route is sent as a replacement first and as a creation
// when the target has none of that ID, as the local command does.

// parseTargetLocalCall maps `daemon status` and `local rule|route|settings|
// transit …`; false when args is none of them.
func parseTargetLocalCall(args []string, revision int64) (targetCall, bool, error) {
	usage := targetCommandError("remote.target_unsupported", targetUsage)
	if len(args) == 2 && args[0] == "daemon" && args[1] == "status" {
		return targetCall{method: http.MethodGet, path: controlapi.DomainStatusPath}, true, nil
	}
	if len(args) < 3 || args[0] != "local" {
		return targetCall{}, false, nil
	}
	meta := func() controlapi.DomainMutationRequest {
		requestID, _ := controlapi.NewRequestID()
		return controlapi.DomainMutationRequest{APIVersion: controlapi.DomainAPIVersion, Revision: max(revision, 0), RequestID: requestID}
	}
	encode := func(method, path string, body any, mutating bool) (targetCall, bool, error) {
		raw, err := json.Marshal(body)
		if err != nil {
			return targetCall{}, true, usage
		}
		return targetCall{method: method, path: path, body: raw, mutating: mutating}, true, nil
	}
	read := func(path string, id string) (targetCall, bool, error) {
		return encode(http.MethodPost, path, controlapi.DomainIDRequest{APIVersion: controlapi.DomainAPIVersion, ID: id}, false)
	}
	sub, action, rest := args[1], args[2], args[3:]
	switch sub + " " + action {
	case "rule list":
		if len(rest) != 0 {
			return targetCall{}, true, usage
		}
		return targetCall{method: http.MethodGet, path: controlapi.DomainRulesPath}, true, nil
	case "route list":
		if len(rest) != 0 {
			return targetCall{}, true, usage
		}
		return targetCall{method: http.MethodGet, path: controlapi.DomainRouteIntentsPath}, true, nil
	case "route explain":
		if len(rest) != 1 {
			return targetCall{}, true, usage
		}
		return read(controlapi.DomainRouteIntentExplainPath, rest[0])
	case "settings show":
		if len(rest) != 0 {
			return targetCall{}, true, usage
		}
		return targetCall{method: http.MethodGet, path: controlapi.DomainSettingsPath}, true, nil
	case "transit show":
		if len(rest) != 0 {
			return targetCall{}, true, usage
		}
		return targetCall{method: http.MethodGet, path: controlapi.DomainSettingsPath}, true, nil
	case "rule remove", "route remove":
		if len(rest) != 1 {
			return targetCall{}, true, usage
		}
		path := controlapi.DomainRulesPath
		if sub == "route" {
			path = controlapi.DomainRouteIntentsPath
		}
		return encode(http.MethodDelete, path, controlapi.DomainIDMutationRequest{DomainMutationRequest: meta(), ID: rest[0]}, true)
	case "rule enable", "rule disable", "route enable", "route disable":
		if len(rest) != 1 {
			return targetCall{}, true, usage
		}
		path := controlapi.DomainRuleStatePath
		if sub == "route" {
			path = controlapi.DomainRouteIntentStatePath
		}
		return encode(http.MethodPatch, path, controlapi.DomainStateRequest{DomainMutationRequest: meta(), ID: rest[0], Enabled: action == "enable"}, true)
	case "rule put", "route put":
		return parseTargetPut(sub, rest, meta)
	case "settings set":
		return parseTargetSettings(rest, meta)
	case "transit set":
		flags := flag.NewFlagSet("transit set", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		file := flags.String("file", "", "")
		if flags.Parse(rest) != nil || flags.NArg() != 0 || *file == "" {
			return targetCall{}, true, usage
		}
		raw, err := configstore.ReadProtectedFile(*file, 4<<10)
		if err != nil {
			return targetCall{}, true, targetCommandError("transit.file", "cannot read the protected transit setting file")
		}
		transit, err := configstore.DecodeTransitConfig(raw)
		if err != nil {
			return targetCall{}, true, err
		}
		encoded, err := json.Marshal(transit)
		if err != nil {
			return targetCall{}, true, usage
		}
		return encode(http.MethodPatch, controlapi.DomainSettingsPath, controlapi.SettingsUpdateRequest{DomainMutationRequest: meta(),
			Settings: controlapi.SettingsPatch{Transit: encoded}}, true)
	}
	return targetCall{}, false, nil
}

// parseTargetPut maps `local rule|route put <id> --file <file>`: the file is
// the local command's, sent as a replacement whose creation retry the call
// carries.
func parseTargetPut(sub string, args []string, meta func() controlapi.DomainMutationRequest) (targetCall, bool, error) {
	usage := targetCommandError("remote.target_unsupported", targetUsage)
	if len(args) < 1 {
		return targetCall{}, true, usage
	}
	id := args[0]
	flags := flag.NewFlagSet(sub+" put", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *file == "" {
		return targetCall{}, true, usage
	}
	raw, err := configstore.ReadProtectedFile(*file, 64<<10)
	if err != nil {
		return targetCall{}, true, targetCommandError(sub+".file", "cannot read the protected "+sub+" file")
	}
	defer clear(raw)
	strict := func(v any) error {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(v); err != nil {
			return err
		}
		return decoder.Decode(new(json.RawMessage))
	}
	bodies := func(replace, create any) (targetCall, bool, error) {
		first, err := json.Marshal(replace)
		if err != nil {
			return targetCall{}, true, usage
		}
		second, err := json.Marshal(create)
		if err != nil {
			return targetCall{}, true, usage
		}
		path := controlapi.DomainRulesPath
		if sub == "route" {
			path = controlapi.DomainRouteIntentsPath
		}
		return targetCall{method: http.MethodPut, path: path, body: first, create: second, mutating: true}, true, nil
	}
	if sub == "rule" {
		var rule configstore.RoutingRule
		if err := strict(&rule); err != io.EOF || rule.ID != id {
			return targetCall{}, true, targetCommandError("rule.arguments", "the file is not the rule "+id)
		}
		input := controlapi.RoutingRuleInput{ID: rule.ID, Name: rule.Name, Enabled: rule.Enabled, Priority: rule.Priority, Type: rule.Type,
			Targets: rule.Targets, Ingress: rule.Ingress, Users: rule.Users, Networks: rule.Networks, Action: rule.Action, RouteIntentID: rule.RouteIntentID}
		return bodies(controlapi.RulePutRequest{DomainMutationRequest: meta(), Rule: input},
			controlapi.RulePutRequest{DomainMutationRequest: meta(), Create: true, Rule: input})
	}
	var intent configstore.RouteIntent
	if err := strict(&intent); err != io.EOF || intent.ID != id {
		return targetCall{}, true, targetCommandError("route.arguments", "the file is not the route "+id)
	}
	input := controlapi.RouteIntentInput{ID: intent.ID, Name: intent.Name, Enabled: intent.Enabled, TerminalNodeID: intent.TerminalNodeID,
		Networks: intent.Networks, Strategy: string(intent.Strategy)}
	for _, path := range intent.Paths {
		hops := make([]controlapi.RouteHopInput, 0, len(path.Hops))
		for _, hop := range path.Hops {
			hops = append(hops, controlapi.RouteHopInput{NodeID: hop.NodeID})
		}
		input.Paths = append(input.Paths, controlapi.RoutePathInput{ID: path.ID, Hops: hops})
	}
	if input.Strategy == "" {
		input.Strategy = string(route.StrategySelector)
	}
	return bodies(controlapi.RouteIntentPutRequest{DomainMutationRequest: meta(), RouteIntent: input},
		controlapi.RouteIntentPutRequest{DomainMutationRequest: meta(), Create: true, RouteIntent: input})
}

// parseTargetSettings maps `local settings set` with the local command's
// flags.
func parseTargetSettings(args []string, meta func() controlapi.DomainMutationRequest) (targetCall, bool, error) {
	usage := targetCommandError("remote.target_unsupported", targetUsage)
	flags := flag.NewFlagSet("settings set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	logLevel := flags.String("log-level", "", "")
	maxPathHops := flags.Int("max-path-hops", 0, "")
	maxResponseNodes := flags.Int("max-response-nodes", 0, "")
	maxResponseBytes := flags.Int("max-response-bytes", 0, "")
	maxCacheEntries := flags.Int("max-cache-entries", 0, "")
	maxFetchFanOut := flags.Int("max-fetch-fan-out", 0, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return targetCall{}, true, usage
	}
	patch := controlapi.SettingsPatch{}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "log-level":
			patch.LogLevel = logLevel
		case "max-path-hops":
			patch.MaxPathHops = maxPathHops
		case "max-response-nodes":
			patch.MaxResponseNodes = maxResponseNodes
		case "max-response-bytes":
			patch.MaxResponseBytes = maxResponseBytes
		case "max-cache-entries":
			patch.MaxCacheEntries = maxCacheEntries
		case "max-fetch-fan-out":
			patch.MaxFetchFanOut = maxFetchFanOut
		}
	})
	raw, err := json.Marshal(controlapi.SettingsUpdateRequest{DomainMutationRequest: meta(), Settings: patch})
	if err != nil {
		return targetCall{}, true, usage
	}
	return targetCall{method: http.MethodPatch, path: controlapi.DomainSettingsPath, body: raw, mutating: true}, true, nil
}
