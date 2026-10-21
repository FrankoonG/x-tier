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
	if args[0] == "path" && len(args) >= 3 && (args[1] == "compile" || args[1] == "explain") {
		return Operation{Scope: "node.read"}, nil
	}
	if len(args) < 2 || args[0] != "local" {
		return Operation{}, ErrCommand
	}
	if args[1] == "status" && len(args) == 2 || args[1] == "peers" && len(args) == 2 || args[1] == "topology" && len(args) == 2 {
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
	case "peer":
		if action == "egress" {
			return op, ErrCommand
		}
		if action == "trust" {
			if len(args) < 4 {
				return op, ErrCommand
			}
			switch args[3] {
			case "list", "explain":
				op.Scope = "node.read"
			case "set", "revoke":
				op.Scope = "node.write"
				op.Mutation = true
			default:
				return op, ErrCommand
			}
		} else {
			switch action {
			case "add", "set", "enable", "disable", "remove":
				op.Scope = "node.write"
				op.Mutation = true
			default:
				return op, ErrCommand
			}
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
	case "xray":
		if action == "profiles" {
			op.Scope = "node.read"
			break
		}
		if action != "profile" || len(args) < 4 {
			return op, ErrCommand
		}
		switch args[3] {
		case "validate":
			op.Scope = "node.read"
		case "add", "remove":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
		if len(args) > 4 {
			op.Resource = args[4]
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
	case "forward", "node-security":
		switch action {
		case "list", "show", "status":
			op.Scope = "node.read"
		case "put", "remove", "enable", "disable":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "traversal":
		switch action {
		case "status":
			op.Scope = "node.read"
		case "prepare", "accept", "remove":
			op.Scope = "node.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "rule", "dns", "route", "geodata", "egress":
		switch action {
		case "list", "show", "explain", "preview", "manifest":
			op.Scope = "policy.read"
		case "put", "set", "reset", "apply", "enable", "disable", "remove", "unbind", "import", "prune":
			op.Scope = "policy.write"
			op.Mutation = true
		default:
			return op, ErrCommand
		}
	case "book":
		if action == "bootstrap" {
			return op, ErrCommand
		}
		switch action {
		case "list", "show", "export":
			op.Scope = "book.read"
		case "init", "publish-profile", "rotate-keys":
			op.Scope = "book.write"
			op.Mutation = true
		case "sync":
			if len(args) < 4 {
				return op, ErrCommand
			}
			switch args[3] {
			case "status":
				op.Scope = "book.read"
			case "pull":
				op.Scope = "book.write"
				op.Mutation = true
			default:
				return op, ErrCommand
			}
		case "governance", "enrollment", "invite", "directory", "presence", "auth", "history":
			if len(args) < 4 {
				return op, ErrCommand
			}
			switch args[3] {
			case "list", "show", "result", "export", "proof-export", "proof-check", "explain":
				op.Scope = "book.read"
			case "init", "publish", "checkpoint", "apply", "trust-publish", "prepare", "cancel", "accept", "issue", "revoke", "rotate", "renew-member", "renew-admission":
				op.Scope = "book.write"
				op.Mutation = true
			default:
				return op, ErrCommand
			}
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
	// Resource-sensitive inbound/profile commands may require user.* instead;
	// this is resolved only on the target, never from a caller's assertion.
	if !has(allow, op.Scope) {
		if (req.Args[1] == "inbound" || req.Args[1] == "xray") && has(allow, strings.Replace(op.Scope, "node.", "user.", 1)) {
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
