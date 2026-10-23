package daemon

import (
	"context"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// The tree operations reach the realm service and fail closed without it;
// a top-level realm has no parent to detach from and no child to mark or
// release, and the planner's ways are listed per tree once it runs.
func TestRealmTreeOperationsRunOnTheService(t *testing.T) {
	stranger, err := configops.ParseRealmID("realm-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	idle, _, _ := realmTestDaemon(t, false)
	if _, err := configops.DetachRealm(ctx, idle, stranger, true); publicerr.Code(err, "") != configops.CodeRealmUnavailable {
		t.Fatalf("detach without service: %v", err)
	}
	if err := idle.ReleaseRealm(ctx, stranger, stranger); err != configops.ErrRealmUnavailable {
		t.Fatalf("release without service: %v", err)
	}
	if idle.RealmWays() != nil {
		t.Fatal("ways without a planner")
	}

	d, _, _ := realmTestDaemon(t, true)
	if d.Realms() == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	created, err := configops.CreateRealm(ctx, d, "Home", false)
	if err != nil {
		t.Fatal(err)
	}
	home := created.RealmID
	if _, err := configops.DetachRealm(ctx, d, home, true); publicerr.Code(err, "") != configops.CodeRealmNoParent {
		t.Fatalf("detach preview of a top-level realm: %v", err)
	}
	if _, err := d.DetachRealm(ctx, home); configops.RealmErrorCode(err) != configops.CodeRealmNoParent {
		t.Fatalf("detach of a top-level realm: %v", err)
	}
	if _, err := configops.SetLastLayer(ctx, d, home, []string{string(stranger)}, true, true); publicerr.Code(err, "") != configops.CodeRealmNotChild {
		t.Fatalf("mark preview of a stranger: %v", err)
	}
	if err := d.SetLastLayer(ctx, home, []realm.RealmID{stranger}, true); configops.RealmErrorCode(err) != configops.CodeRealmNotChild {
		t.Fatalf("mark of a stranger: %v", err)
	}
	if err := d.ReleaseRealm(ctx, home, stranger); configops.RealmErrorCode(err) != configops.CodeRealmNotChild {
		t.Fatalf("release of a stranger: %v", err)
	}
	if ways := d.RealmWays(); ways == nil || len(ways) != 0 {
		t.Fatalf("ways of a planner with no targets: %v", ways)
	}
	list, err := configops.RealmTrees(d, home)
	if err != nil || len(list.Trees) != 1 || list.Trees[0].Top != home || len(list.Trees[0].Nodes) != 1 || !list.Trees[0].Nodes[0].Self {
		t.Fatalf("tree of a new realm: %+v err=%v", list, err)
	}
}
