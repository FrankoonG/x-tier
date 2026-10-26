package realmsync

import (
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Expedite brings the exchange forward: a member behind a NAT whose paths
// fail catches up at once instead of at its next periodic pull.
func TestExpediteBringsTheExchangeForward(t *testing.T) {
	n, id, t1, r1, r2, a := fourMembers(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	// The loop's first round ran (a pulls at once when it starts); the next
	// pull is a minute away on the test clock.
	time.Sleep(200 * time.Millisecond)
	a.wait()
	kickWhileAway(t, n, id, t1, r1, r2, a)
	time.Sleep(200 * time.Millisecond)
	if got := a.info(t, id); got.Epoch != realm.FirstEpoch {
		t.Fatalf("a moved before anything asked it to: %+v", got)
	}
	a.svc.Expedite(realm.TreeOf(id))
	deadline := time.Now().Add(20 * time.Second)
	for {
		got := a.info(t, id)
		if got.Status == realmstate.StatusCurrent && got.Epoch == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a after Expedite: %+v", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An exchange that brought this node a rotation came before the other
// members' cards at the new epoch, so a second Expedite right after is
// honoured when the keys moved since the first; otherwise one per
// ExpediteInterval (15 load/rotate-under-load).
func TestExpediteAgainOnlyAfterTheKeysMoved(t *testing.T) {
	at := time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC)
	last := expedition{at: at, keys: 7}
	cases := []struct {
		name string
		ok   bool
		at   time.Time
		keys uint64
		want bool
	}{
		{"first", false, at, 7, true},
		{"too soon", true, at.Add(ExpediteInterval - time.Second), 7, false},
		{"keys moved", true, at.Add(time.Second), 8, true},
		{"interval passed", true, at.Add(ExpediteInterval), 7, true},
	}
	for _, c := range cases {
		if got := expediteDue(last, c.ok, c.at, c.keys); got != c.want {
			t.Errorf("%s: due %v, want %v", c.name, got, c.want)
		}
	}
}
