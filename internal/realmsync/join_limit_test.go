package realmsync

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

func tokenOf(t *testing.T, sponsor *testNode, id realm.RealmID) realmkey.JoinToken {
	t.Helper()
	text, err := sponsor.svc.Token(id)
	if err != nil {
		t.Fatal(err)
	}
	return mustParse(t, text.Bytes())
}

// The panel previews a join, the operator reads it and applies a few
// seconds later: both reach the same seed with the same token account from
// the same source, inside one summary interval. The apply must go through.
func TestJoinPreviewThenApplyWithinTheSummaryInterval(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, a, created.ID)
	ctx := context.Background()
	if _, err := b.svc.Join(ctx, token, true); err != nil {
		t.Fatalf("preview: %v", err)
	}
	n.clock.Advance(3 * time.Second)
	result, err := b.svc.Join(ctx, token, false)
	if err != nil || result.Info == nil || result.Info.ID != created.ID {
		t.Fatalf("apply 3s after the preview: %+v, %v", result, err)
	}
}

// Previews in a loop use up the seed's summary bucket; the refusal is the
// specific busy error with the seed's wait, leaves no state behind, and
// the same request works once the wait has passed.
func TestRepeatedJoinPreviewsAreLimitedAndReportedAsBusy(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	created, err := a.svc.Create("R")
	if err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, a, created.ID)
	ctx := context.Background()
	for i := range SummaryBurst {
		if _, err := b.svc.Join(ctx, token, true); err != nil {
			t.Fatalf("preview %d: %v", i+1, err)
		}
	}
	n.clock.Advance(2 * time.Second)
	_, err = b.svc.Join(ctx, token, false)
	var busy *SyncBusyError
	if !errors.Is(err, ErrSyncBusy) || !errors.As(err, &busy) {
		t.Fatalf("join past the burst: %v, want ErrSyncBusy", err)
	}
	if busy.RetryAfter != SummaryInterval-2*time.Second {
		t.Fatalf("busy wait %v, want %v", busy.RetryAfter, SummaryInterval-2*time.Second)
	}
	if !strings.Contains(err.Error(), "retry in 8s") || strings.Contains(err.Error(), "XTJ1-") {
		t.Fatalf("busy error text %q", err.Error())
	}
	if _, ok := b.store.Realm(created.ID); ok || len(b.svc.Trees()) != 0 {
		t.Fatal("a refused join left state behind")
	}
	n.clock.Advance(busy.RetryAfter)
	result, err := b.svc.Join(ctx, token, false)
	if err != nil || result.Info == nil {
		t.Fatalf("join after the named wait: %+v, %v", result, err)
	}
}
