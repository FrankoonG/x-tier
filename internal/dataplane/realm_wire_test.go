package dataplane

import (
	"maps"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// The principal table the data plane applies is the one the inbound
// compiler publishes: its keys and route kinds must pass the plane's own
// validation, with the current realm account and a stale account of the
// superseded epoch on the same node listener.
func TestRoutesApplyTheCompiledNodePrincipals(t *testing.T) {
	tree := realmtest.New(t)
	tree.Realm("P", 3)
	tree.Kick("p1", "p3")
	node := tree.NodeConfig("p1")
	compiled, err := xrayconfig.CompileWith(node.Config, xrayconfig.CompileOptions{
		Realms: &xrayconfig.NodeRealms{Node: node.NodeID, Keys: node.KeyRing, Realms: []realm.RealmID{node.Realm}},
		Now:    tree.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	classes := map[realm.PrincipalClass]int{}
	for _, principal := range compiled.NodePrincipals {
		classes[principal.Class]++
	}
	if classes[realm.ClassRealm] != 1 || classes[realm.ClassStale] != 1 {
		t.Fatalf("compiled principal classes = %v, want one realm and one stale account", classes)
	}
	routes, err := routesFrom(compiled, 1, nil)
	if err != nil {
		t.Fatalf("the plane refused the compiled principal table: %v", err)
	}
	if !maps.Equal(routes.nodePrincipals, compiled.NodePrincipals) {
		t.Fatal("the plane did not apply the compiled principal table")
	}
	for key := range compiled.NodePrincipals {
		tag, _ := accountKeyParts(key)
		if !isNodeRoute(routes, tag) || !hasPrincipalForTag(routes, tag) {
			t.Fatalf("node listener %q is not a node route with principals", tag)
		}
	}
}
