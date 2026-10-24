package remotecontrol

import (
	"errors"
	"strings"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

var ErrCommand = errors.New("remotecontrol: operation is outside the configured SSH scope")
var ErrProtocol = errors.New("remotecontrol: invalid single-command stdio frame")

type Operation struct {
	Scope    string
	Mutation bool
	Resource string
}

func has(allow []string, scope string) bool {
	for _, item := range allow {
		if item == scope {
			return true
		}
	}
	return false
}

// Classify never accepts a raw shell command, global CLI flag prefix, recursive
// remote command, backup, Web credential, private certificate export or token.
// Target resource kind (node/user inbound/profile) is checked again by the
// remote CLI against its own protected configuration before daemon dispatch.
func Classify(args []string) (Operation, error) {
	if len(args) == 0 || len(args) > 128 {
		return Operation{}, ErrCommand
	}
	for _, arg := range args {
		if !validText(arg, 16384) {
			return Operation{}, ErrCommand
		}
	}
	if len(args) >= 2 && args[0] == "realm" {
		return classifyRealm(args)
	}
	if len(args) < 2 || args[0] != "local" {
		return Operation{}, ErrCommand
	}
	if args[1] == "status" && len(args) == 2 {
		return Operation{Scope: "node.read"}, nil
	}
	if args[1] == "reload" && len(args) == 2 {
		return Operation{Scope: "node.write", Mutation: true}, nil
	}
	if len(args) < 3 {
		return Operation{}, ErrCommand
	}
	sub, action := args[1], args[2]
	op := Operation{}
	switch sub {
	case "identity":
		switch action {
		case "show":
			op.Scope = "node.read"
		case "init", "rename":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "settings":
		switch action {
		case "show", "validate":
			op.Scope = "node.read"
		case "set":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "transit":
		switch action {
		case "show":
			op.Scope = "node.read"
		case "set":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "inbound":
		switch action {
		case "list", "protocols":
			op.Scope = "node.read"
		case "set", "add", "update", "enable", "disable", "remove":
			op.Scope = "node.write"
			op.Mutation = true
			if len(args) > 3 {
				op.Resource = args[3]
			}
		default:
			return op, ErrCommand
		}
	case "user":
		switch action {
		case "list", "show", "sessions", "usage":
			op.Scope = "user.read"
		case "put", "enable", "disable", "remove", "kick", "reset-traffic":
			op.Scope = "user.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "vpn":
		switch action {
		case "list", "show", "status", "capabilities":
			op.Scope = "user.read"
		case "put", "enable", "disable", "remove":
			op.Scope = "user.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "flow":
		if action != "list" {
			return op, ErrCommand
		}
		op.Scope = "node.read"
	case "rule", "dns", "route", "geodata":
		switch action {
		case "list", "show", "explain", "preview", "manifest":
			op.Scope = "policy.read"
		case "put", "set", "reset", "apply", "enable", "disable", "remove", "unbind", "import", "prune":
			op.Scope = "policy.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "certificate":
		switch action {
		case "list", "show":
			op.Scope = "cert.read"
		case "generate", "import", "remove", "bind", "unbind":
			op.Scope = "cert.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	default:
		return op, ErrCommand
	}
	return op, nil
}

// classifyRealm admits the realm reads to SSH remote as node reads and
// nothing else: exporting a token would carry the realm key out over a
// channel that is not the reviewed exit, and joining, leaving, kicking,
// rotating, creating or renaming would change the target's realm membership,
// which no remote path may do (11 §13.2, §14.2). An unknown realm command
// fails closed like every other unknown command.
func classifyRealm(args []string) (Operation, error) {
	switch args[1] {
	case "list", "show", "members", "events", "credentials", "tree":
		return Operation{Scope: "node.read"}, nil
	default:
		return Operation{}, ErrCommand
	}
}

func ValidateCommand(req controlapi.Request, allow []string) (Operation, error) {
	var scopeErr error
	allow, scopeErr = EffectiveScopes(allow, req.OperatorScopes)
	if scopeErr != nil {
		return Operation{}, scopeErr
	}
	if ValidateScopes(allow) != nil || len(req.RequestID) != 32 || strings.ToLower(req.RequestID) != req.RequestID || req.Revision < -1 || req.Revision >= 1<<53 {
		return Operation{}, ErrCommand
	}
	for _, c := range req.RequestID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return Operation{}, ErrCommand
		}
	}
	op, err := Classify(req.Args)
	if err != nil {
		return op, err
	}
	// Resource-sensitive inbound commands may require user.* instead;
	// this is resolved only on the target, never from a caller's assertion.
	if !has(allow, op.Scope) {
		if req.Args[1] == "inbound" && has(allow, strings.Replace(op.Scope, "node.", "user.", 1)) {
		} else {
			return op, ErrCommand
		}
	}
	if op.Mutation && !req.DryRun && req.Revision < 0 {
		return op, ErrCommand
	}
	return op, nil
}

// EffectiveScopes allows a request to narrow the fixed SSH profile/stdio scope,
// never widen it. Nil means use the explicitly configured server scope.
func EffectiveScopes(allow, requested []string) ([]string, error) {
	if ValidateScopes(allow) != nil {
		return nil, ErrCommand
	}
	if requested == nil {
		return normalizedScopes(allow), nil
	}
	if ValidateScopes(requested) != nil {
		return nil, ErrCommand
	}
	for _, scope := range requested {
		if !has(allow, scope) {
			return nil, ErrCommand
		}
	}
	return normalizedScopes(requested), nil
}

func HasScope(allow []string, scope string) bool { return has(allow, scope) }
