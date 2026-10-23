package configops

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// A node in two realms of the tree blocks with the nodes named (10 §3.3),
// and claims nothing about the checks before it, which the realm channel
// may not have reached; an error that is not a check is not a preview.
func TestAdoptCheckListNamesTheConflictingNodes(t *testing.T) {
	nodes := []identity.NodeID{"node-a", "node-b"}
	checks, ok := adoptCheckList(fmt.Errorf("adopt: %w", &realmstate.TreeConflictError{Nodes: nodes}))
	if !ok {
		t.Fatal("a tree conflict is not a check")
	}
	var states []string
	for _, c := range checks {
		states = append(states, c.Check+"="+c.State)
	}
	want := []string{"not_held=unchecked", "token_current=unchecked", "top_level=unchecked", "no_cycle=unchecked", "one_realm_per_node=blocked", "tree_limit=unchecked"}
	if !slices.Equal(states, want) || !slices.Equal(checks[4].Nodes, nodes) || checks[4].ErrorCode != CodeRealmTreeConflict {
		t.Fatalf("checks=%v %+v", states, checks[4])
	}
	checks, ok = adoptCheckList(fmt.Errorf("adopt: %w", realmstate.ErrRealmFull))
	if !ok || checks[4].State != CheckPass || checks[5].State != CheckBlocked || checks[5].ErrorCode != CodeRealmFull {
		t.Fatalf("full=%+v", checks)
	}
	if _, ok := adoptCheckList(errors.New("the seed hung up")); ok {
		t.Fatal("a transport error became a check")
	}
}
