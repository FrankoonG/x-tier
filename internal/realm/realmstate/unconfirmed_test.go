package realmstate

import (
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// A member sealed a copy is given UnconfirmedGrace to take it from the
// record before the holders hand it the key; one that answered a hand-over
// is confirmed for good, and a copy seen again does not restart its clock.
func TestAnUnconfirmedMemberAwaitsAHandoverOnlyAfterTheGrace(t *testing.T) {
	node := identity.NodeID("xtier-v2-ed25519-" + "aaaa")
	other := identity.NodeID("xtier-v2-ed25519-" + "bbbb")
	as, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)
	e := &entry{}
	e.noteSeen(node, as, start)
	if e.awaitsHandover(node, as, start.Add(UnconfirmedGrace-time.Second)) {
		t.Fatal("handed over within the grace")
	}
	e.noteSeen(node, as, start.Add(time.Minute))
	if !e.awaitsHandover(node, as, start.Add(UnconfirmedGrace)) {
		t.Fatal("seeing the copy again restarted the grace")
	}
	if e.awaitsHandover(other, as, start.Add(time.Hour)) {
		t.Fatal("a member never sealed a copy awaits a hand-over")
	}
	e.Unconfirmed = withoutNode(e.Unconfirmed, node)
	e.noteSeen(node, as, start.Add(2*time.Hour))
	if e.awaitsHandover(node, as, start.Add(3*time.Hour)) {
		t.Fatal("a confirmed member was marked unconfirmed by a copy seen later")
	}
}
