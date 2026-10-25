package route

import (
	"errors"
	"fmt"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// ErrHandoffRefused reports a hand-off request the hand-off rules of
// 12 §10.2 refuse. Its text names the rule only: the node that asked is
// told nothing beyond a refused session (12 §10.3).
var ErrHandoffRefused = errors.New("route: hand-off refused")

// CheckHandoff applies the hand-off rules of 12 §10.2 (13 §8.2 step 1) at
// the rendr terminal of a session whose business OPEN carries exit. tree is
// this node's snapshot of the tree the session's account belongs to and
// self this node's realm in it; principal is what the account resolves to
// now. The hand-off is allowed only when all of these hold:
//
//  1. principal is a current grant account of self in tree, granted to a
//     descendant realm Z;
//  2. tier(Z, realm of exit[0]) is via_forward, and
//  3. the first-hop realm of that via-forward is self.
//
// Rules 2 and 3 are applied to every node of exit, not only the first: the
// nodes after exit[0] are carried on with this node's tier too, so a node Z
// may not use through self (a realm under self's last layer that Z does
// not reach, a sibling) is refused wherever it stands. Each hand-off thus
// moves strictly up the tree, to realms above self's last-layer mark,
// which is why no visited list or hop count is carried (13 §8.2).
//
// A realm principal never hands off: its tier towards anything is at least
// this node's, so it nests end to end instead. Nor does a grant from
// another tree, or one for a realm this node does not recognise.
func CheckHandoff(tree realm.TreeSnapshot, self realm.RealmID, principal realm.Principal, exit []identity.NodeID) error {
	refuse := func(rule string) error { return fmt.Errorf("%w: %s", ErrHandoffRefused, rule) }
	if len(exit) == 0 {
		return refuse("no hand-off requested")
	}
	if principal.Class != realm.ClassGrant || principal.Validate() != nil {
		return refuse("the principal is not a grant account")
	}
	if principal.Realm != self || principal.Tree != realm.TreeOf(self) || tree.Tree != principal.Tree {
		return refuse("the grant is not this node's in this tree")
	}
	evaluator, err := realm.NewEvaluator(tree)
	if err != nil {
		return refuse("the tree is invalid")
	}
	for index, node := range exit {
		if slices.Contains(exit[:index], node) {
			return refuse("a node is repeated")
		}
		target, ok := tree.RealmOf(node)
		if !ok {
			return refuse("a node is not in the tree")
		}
		decision := evaluator.Evaluate(principal.Grantee, target)
		if decision.Tier != realm.TierViaForward {
			return refuse("the grantee does not reach a node via-forward")
		}
		if decision.FirstHopRealm != self {
			return refuse("this node's realm is not the grantee's first hop")
		}
	}
	return nil
}
