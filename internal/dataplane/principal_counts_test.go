package dataplane

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// What node accounts do on an inbound is counted by principal (12 §9.4, 15
// tier/attribution): carriers and realm-channel connections admitted and
// requests refused after Xray, per realm, class and grantee, never per
// handle or node; the counts outlive the connections.
func TestPrincipalCountsAttributeByRealmAndClass(t *testing.T) {
	member, grant, stale := memberPrincipal(2), grantPrincipal(2, 1), staleOf(memberPrincipal(1))
	plane, runtime, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant, stale),
	})
	plane.SetRealmHandler(func(context.Context, *RealmConn) error { return nil })
	holdCarrier(t, plane, runtime, mustHandle(t, grant), testSource)
	holdCarrier(t, plane, runtime, mustHandle(t, grant), testSource)
	if err := refusedCarrier(plane, mustHandle(t, stale), testSource); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("stale carrier = %v", err)
	}
	if err := serveRealm(plane, mustHandle(t, member), xraybridge.ServiceSync); err != nil {
		t.Fatal(err)
	}
	if err := serveRealm(plane, mustHandle(t, grant), xraybridge.ServiceControl); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("grant control = %v", err)
	}
	// An account no table knows is the bridge's refusal, not a principal's.
	if err := serveRealm(plane, mustHandle(t, memberPrincipal(9)), xraybridge.ServiceSync); !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
		t.Fatalf("unknown account = %v", err)
	}
	want := map[realm.PrincipalClass]PrincipalCount{
		realm.ClassGrant: {Carriers: 2, Refused: 1},
		realm.ClassRealm: {Connections: 1},
		realm.ClassStale: {Refused: 1},
	}
	counts := plane.PrincipalCounts()
	if len(counts) != len(want) {
		t.Fatalf("counts = %+v", counts)
	}
	for _, row := range counts {
		w, ok := want[row.Class]
		principal := map[realm.PrincipalClass]realm.Principal{realm.ClassGrant: grant, realm.ClassRealm: member, realm.ClassStale: stale}[row.Class]
		if !ok || row.Carriers != w.Carriers || row.Connections != w.Connections || row.Refused != w.Refused ||
			row.InboundTag != xrayconfig.NodeVLESSTag || row.Realm != principal.Realm || row.Grantee != principal.Grantee ||
			row.Tree != principal.Tree || row.Tier != principal.Tier {
			t.Fatalf("row %+v, want counts %+v for %+v", row, w, principal)
		}
	}
	if status := plane.Status(); len(status.PrincipalCounts) != len(counts) {
		t.Fatalf("status counts = %+v", status.PrincipalCounts)
	}
	for _, row := range counts {
		for _, handle := range []string{mustHandle(t, member), mustHandle(t, grant), mustHandle(t, stale)} {
			if strings.Contains(string(row.Realm)+string(row.Grantee)+row.InboundTag, handle) {
				t.Fatalf("a row names an account handle: %+v", row)
			}
		}
	}
}

func TestPrincipalCountRowsAreBounded(t *testing.T) {
	var c principalCounters
	for i := 0; i < maxPrincipalCountRows+10; i++ {
		c.carrier(strings.Repeat("t", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676)), memberPrincipal(2))
	}
	if n := len(c.snapshot()); n != maxPrincipalCountRows {
		t.Fatalf("rows = %d", n)
	}
}
