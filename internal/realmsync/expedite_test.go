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
