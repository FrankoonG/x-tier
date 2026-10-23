package daemon

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// Without a realm service the daemon still is a RealmRuntime, and every
// realm operation fails closed with realm.unavailable.
func TestRealmRuntimeUnavailableWithoutService(t *testing.T) {
	d, _, _ := realmTestDaemon(t, false)
	var runtime configops.RealmRuntime = d
	if runtime.RealmState() != nil {
		t.Fatal("RealmState must be an untyped nil while the service is not running")
	}
	if _, err := configops.ListRealms(runtime); publicerr.Code(err, "") != configops.CodeRealmUnavailable {
		t.Fatalf("list without service: %v", err)
	}
	if _, err := configops.CreateRealm(context.Background(), runtime, "R", false); publicerr.Code(err, "") != configops.CodeRealmUnavailable {
		t.Fatalf("create without service: %v", err)
	}
	if _, err := d.RotateRealm(context.Background(), realm.RealmID("x")); err != configops.ErrRealmUnavailable {
		t.Fatalf("rotate without service: %v", err)
	}
}

// The control surface's operations reach the daemon's realm service: create,
// read back, rotate, and leave as the only member.
func TestRealmRuntimeRunsOperationsOnTheService(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	if d.Realms() == nil {
		t.Fatalf("realm service did not start: %v", d.RealmServiceError())
	}
	ctx := context.Background()
	created, err := configops.CreateRealm(ctx, d, "Home", false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := configops.ListRealms(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Realms) != 1 || list.Realms[0].RealmID != created.RealmID {
		t.Fatalf("realm list after create: %+v", list)
	}
	if _, ok := d.RealmDirectory(realm.TreeOf(created.RealmID)); !ok {
		t.Fatal("no directory view of the created realm")
	}
	if _, ok := d.RealmDirectory(realm.TreeID("unknown")); ok {
		t.Fatal("directory view of a tree this node is not in")
	}
	if err := d.RenameRealm(ctx, realm.RealmID("unknown"), "x"); configops.RealmErrorCode(err) != configops.CodeRealmUnknown {
		t.Fatalf("rename of an unknown realm: %v", err)
	}
	rotated, err := configops.RotateRealm(ctx, d, created.RealmID, false)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.ToEpoch != rotated.FromEpoch+1 || rotated.Pending == nil || *rotated.Pending != 0 {
		t.Fatalf("rotation of a single-member realm: %+v", rotated)
	}
	// The default configuration has no node inbound a token can describe.
	if _, _, err := configops.ExportToken(ctx, d, created.RealmID); publicerr.Code(err, "") != configops.CodeRealmNoSeedInbound {
		t.Fatalf("token export without a seed inbound: %v", err)
	}
	left, err := configops.LeaveRealm(ctx, d, created.RealmID, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if left.Leave != configops.LeaveDissolve || left.Realm != nil {
		t.Fatalf("leave as the only member: %+v", left)
	}
	if _, ok := d.RealmDirectory(realm.TreeOf(created.RealmID)); ok {
		t.Fatal("directory view kept after leaving")
	}
}

// A seed refusing by its summary rate reaches the control surface as
// realm.sync_busy: the wait stays in the diagnostic text, and the public
// message names a wait that is always enough.
func TestBusySeedMapsToSyncBusy(t *testing.T) {
	err := realmServiceError(&realmsync.SyncBusyError{RetryAfter: 7 * time.Second}, configops.ErrSeedUnreachable)
	if code := configops.RealmErrorCode(err); code != configops.CodeRealmSyncBusy {
		t.Fatalf("busy seed code %q (%v)", code, err)
	}
	if !strings.Contains(err.Error(), "retry in 7s") {
		t.Fatalf("busy seed error %q names no wait", err.Error())
	}
	bound := strconv.Itoa(int(realmsync.SummaryInterval/time.Second)) + " seconds"
	if message := publicerr.MessageCode(configops.CodeRealmSyncBusy); !strings.Contains(message, bound) {
		t.Fatalf("realm.sync_busy message %q does not name the %s bound", message, bound)
	}
}
