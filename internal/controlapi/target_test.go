package controlapi

import (
	"bytes"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
)

func TestParseTargetNodeAcceptsOneCanonicalNodeID(t *testing.T) {
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	id := string(node.NodeID())
	if got, present, err := ParseTargetNode(nil); err != nil || present || got != "" {
		t.Fatalf("no header: %q %v %v", got, present, err)
	}
	if got, present, err := ParseTargetNode([]string{id}); err != nil || !present || string(got) != id {
		t.Fatalf("one node: %q %v %v", got, present, err)
	}
	for _, values := range [][]string{{""}, {"node-elsewhere"}, {id, id}, {id + ","}, {" " + id}} {
		if _, present, err := ParseTargetNode(values); err == nil || !present {
			t.Fatalf("%q accepted", values)
		}
	}
}
