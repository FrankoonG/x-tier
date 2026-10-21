package controlserver

import (
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"testing"
)

func TestCommandIdentityIncludesOperatorScopes(t *testing.T) {
	a := controlapi.Request{Args: []string{"local", "status"}, OperatorScopes: []string{"node.read"}}
	b := a
	b.OperatorScopes = []string{"node.write"}
	if sameRequest(a, b) {
		t.Fatal("request cache ignored operator scope change")
	}
	b = a
	b.OperatorScopes = nil
	if sameRequest(a, b) {
		t.Fatal("scoped cached result was reused by unscoped request")
	}
	if !sameRequest(a, a) {
		t.Fatal("unchanged scopes lost request identity")
	}
}
