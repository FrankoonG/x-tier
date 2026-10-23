package controlapi

import (
	"context"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// ParseTargetNode reads the TargetNodeHeader values of a request: none means
// this node; otherwise exactly one canonical NodeID (14 WP2.10).
func ParseTargetNode(values []string) (identity.NodeID, bool, error) {
	switch len(values) {
	case 0:
		return "", false, nil
	case 1:
		node, err := identity.ParseNodeID(values[0])
		if err != nil {
			return "", true, fmt.Errorf("control.target_node_invalid")
		}
		return node, true, nil
	default:
		return "", true, fmt.Errorf("control.target_node_invalid")
	}
}

// AuthenticatedTargetRequestTokenContext is AuthenticatedRequestTokenContext
// for a request this node's daemon forwards to another node through remote
// full control: it carries TargetNodeHeader. The local daemon decides whether
// the route may be called remotely and whether it has full control of target.
func AuthenticatedTargetRequestTokenContext(ctx context.Context, addr, token, method, path string, target identity.NodeID, body []byte) (int, []byte, error) {
	if _, err := identity.ParseNodeID(string(target)); err != nil {
		return 0, nil, fmt.Errorf("control.target_node_invalid")
	}
	return authenticatedRequest(ctx, addr, token, method, path, string(target), body)
}
