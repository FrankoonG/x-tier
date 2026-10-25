package route

import "fmt"

// Public codes of route planning (13 §7.3). A CompileError carries one of
// them, the path it refers to and, when one hop is at fault, that hop.
const (
	CodePathsEmpty            = "route.paths_empty"
	CodeTooManyPaths          = "route.too_many_paths"
	CodeStrategyInvalid       = "route.strategy_invalid"
	CodePathInvalid           = "route.path_invalid"
	CodePathTooLong           = "route.path_too_long"
	CodePathCycle             = "route.path_cycle"
	CodeHopUnknown            = "route.hop_unknown"
	CodePathCrossesTrees      = "route.path_crosses_trees"
	CodeHopTierDenied         = "route.hop_tier_denied"
	CodeHopRelayDisabled      = "route.hop_relay_disabled"
	CodeTerminalTierDenied    = "route.terminal_tier_denied"
	CodeTerminalNotRendr      = "route.terminal_not_rendr"
	CodeHandoffInvalid        = "route.handoff_invalid"
	CodePathsTerminalMismatch = "route.paths_terminal_mismatch"
	CodeHopNoUsableInbound    = "route.hop_no_usable_inbound"
	// CodeNoPath: nothing reaches the terminal of an automatic path, neither
	// directly nor through a transit node (13 §4.2, 15 transit/no-path).
	CodeNoPath = "route.no_path"
	// CodeHopRelayTierDenied: a relay hop holds neither full control nor
	// direct forward over the hop after it, so it cannot prove where it
	// would send the bytes (13 §5.4, 14 WP5.2). The error names the relay.
	CodeHopRelayTierDenied = "route.hop_relay_tier_denied"
)

type CompileError struct {
	Code string
	// Path is the ID of the path at fault, empty for a route-level error.
	Path string
	// Node is the hop at fault, empty when no single hop is.
	Node NodeID
	// Reason is the public code of what refused the hop when that was not
	// this node: a transit node's refusal of the target (13 §5.2), for
	// route.no_path. Empty otherwise.
	Reason  string
	Details string
}

// PathError says why one path of a route cannot be used (13 §7.2:
// which hop, and why): the route code, the hop at fault and, when a
// transit node refused that hop, its code.
type PathError struct {
	Code   string `json:"code"`
	Node   NodeID `json:"node_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func (e *CompileError) Error() string {
	text := e.Code
	if e.Path != "" {
		text += ": path " + e.Path
	}
	if e.Node != "" {
		text += ": hop " + string(e.Node)
	}
	return text + ": " + e.Details
}

func (e *CompileError) PublicErrorCode() string { return e.Code }

func errf(code, path string, node NodeID, format string, args ...any) error {
	return &CompileError{Code: code, Path: path, Node: node, Details: fmt.Sprintf(format, args...)}
}
