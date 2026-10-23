package configops_test

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configops/realmfake"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// grantState is a member's realm state with the forward grants its realm's
// ancestors issued it (realmtest.Tree.KeyRing).
type grantState struct {
	configops.RealmState
	ring *realmkey.KeyRing
}

func (s grantState) KeyRing() *realmkey.KeyRing { return s.ring }

// grantRuntime answers with that state and the tree as its directory.
type grantRuntime struct {
	*realmfake.Runtime
	state    grantState
	snapshot realm.TreeSnapshot
}

func (r grantRuntime) RealmState() configops.RealmState { return r.state }

func (r grantRuntime) RealmDirectory(realm.TreeID) (realmdir.View, bool) {
	return realmdir.View{Tree: r.snapshot}, true
}

// The credentials view lists the forward grants a member holds over each
// ancestor that recognises its realm (11 §7), active while issued for the
// epochs the directory names and stale once either realm moved on (it then
// waits for a renewed grant, 11 §10.4). It names realms and epochs only.
func TestCredentialsListTheForwardGrantsHeld(t *testing.T) {
	tree := realmtest.New(t)
	p := tree.Realm("P", 2)
	c := tree.Realm("C", 1, realmtest.Parent(p))
	rt := grantRuntime{Runtime: realmfake.New(t, tree, "c1"), state: grantState{RealmState: tree.Node("c1").Store, ring: tree.KeyRing("c1")},
		snapshot: tree.Snapshot("c1")}
	credentials, err := configops.RealmCredentials(rt, c.ID, "")
	if err != nil || len(credentials.ForwardGrants) != 1 {
		t.Fatalf("credentials=%+v err=%v", credentials, err)
	}
	grant := credentials.ForwardGrants[0]
	if grant.Ancestor != p.ID || grant.State != configops.GrantActive || grant.AncestorEpoch != p.Epoch() || grant.GranteeEpoch != c.Epoch() ||
		grant.TierView == nil || grant.Tier != string(realm.TierDirectForward) {
		t.Fatalf("grant=%+v", grant)
	}
	expectNoSecret(t, "credentials with grants", credentials, rt.Runtime)

	// P moves on (p1 kicks p2): c1's grant is for P's old epoch.
	tree.Kick("p1", "p2")
	rt.snapshot = tree.Snapshot("p1")
	credentials, err = configops.RealmCredentials(rt, c.ID, "")
	if err != nil || len(credentials.ForwardGrants) != 1 || credentials.ForwardGrants[0].State != configops.GrantStale {
		t.Fatalf("after P rotated: %+v err=%v", credentials, err)
	}
	// P's own member holds no grant over P.
	own := grantRuntime{Runtime: realmfake.New(t, tree, "p1"), state: grantState{RealmState: tree.Node("p1").Store, ring: tree.KeyRing("p1")},
		snapshot: tree.Snapshot("p1")}
	if credentials, err := configops.RealmCredentials(own, p.ID, ""); err != nil || len(credentials.ForwardGrants) != 0 {
		t.Fatalf("p1: %+v err=%v", credentials, err)
	}
}
