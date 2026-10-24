package controlserver

import (
	"encoding/json"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// realmRefusal codes err as the realm operations do.
func realmRefusal(err error) error { return publicerr.Wrap(configops.RealmErrorCode(err), err) }

// An adoption refused because nodes would be in two realms of one tree
// names them in its answer, applied or previewed alike (10 §3.3); other
// refusals name none.
func TestTreeConflictRefusalNamesItsNodes(t *testing.T) {
	nodes := []identity.NodeID{"xtier-v2-ed25519-aaaa", "xtier-v2-ed25519-bbbb"}
	err := realmRefusal(&realmstate.TreeConflictError{Nodes: nodes})
	for _, result := range []domainResult{domainMutationErrorResult(err, 0, false, nil), domainErrorResult(err, 0)} {
		var answer controlapi.DomainError
		if json.Unmarshal(result.body, &answer) != nil || answer.ErrorCode != configops.CodeRealmTreeConflict ||
			len(answer.Nodes) != 2 || answer.Nodes[0] != string(nodes[0]) || answer.Nodes[1] != string(nodes[1]) {
			t.Fatalf("answer = %s", result.body)
		}
	}
	var answer controlapi.DomainError
	if json.Unmarshal(domainMutationErrorResult(realmRefusal(realmstate.ErrTreeCycle), 0, false, nil).body, &answer) != nil || answer.Nodes != nil {
		t.Fatalf("a cycle names nodes: %+v", answer)
	}
}
