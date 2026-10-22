package addressbook

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Sync moves stream heads, so a receiver catches up from any later head
// within the authorizer's bound without the intermediate versions.
func TestHeadSnapshotCatchesUpWithoutHistory(t *testing.T) {
	f := newFixture(t)
	state := mustState(t, f.home)
	high := f.sign(t, f.header(t, MemberPresence, "", 200, Digest(strings.Repeat("a", 64))), `{"name":"current presence"}`)
	next, result, err := Apply(context.Background(), state, high.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != Applied || result.Fork {
		t.Fatal("bounded head snapshot rejected", err)
	}
	stale := f.sign(t, f.header(t, MemberPresence, "", 199, Digest(strings.Repeat("b", 64))), `{"name":"old"}`)
	if _, _, err = Apply(context.Background(), next, stale.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("snapshot downgraded watermark", err)
	}
	broken := f.sign(t, f.header(t, MemberPresence, "", 201, Digest(strings.Repeat("c", 64))), `{"name":"contradictory direct successor"}`)
	if _, result, err = Apply(context.Background(), next, broken.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); err != nil || !result.Fork {
		t.Fatal("known direct predecessor contradiction was not reported", err)
	}
	gap := f.sign(t, f.header(t, MemberPresence, "", 207, Digest(strings.Repeat("d", 64))), `{"name":"new presence"}`)
	if next, result, err = Apply(context.Background(), next, gap.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); err != nil || result.Fork {
		t.Fatal("gap with unknown predecessor misreported", err)
	}
	fork := f.sign(t, gap.Header(), `{"name":"equivocation"}`)
	if _, result, err = Apply(context.Background(), next, fork.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); err != nil || !result.Fork {
		t.Fatal("snapshot erased same-version fork", err)
	}
}

func TestHeadSnapshotCannotJumpBeyondAuthorizerOrEngineBound(t *testing.T) {
	f := newFixture(t)
	narrow := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		key, err := f.auth().Authorize(ctx, r)
		key.MaxSequenceAdvance = 10
		return key, err
	})
	r := f.sign(t, f.header(t, MemberProfile, "", 11, Digest(strings.Repeat("a", 64))), `{"name":"jump"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.home), r.Bytes(), narrow, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
		t.Fatal("authorizer bound ignored", err)
	}
	wide := AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		key, err := f.auth().Authorize(ctx, r)
		key.MaxSequenceAdvance = ^uint64(0)
		return key, err
	})
	h := f.header(t, MemberProfile, "", f.limits.MaxSequenceAdvance+1, Digest(strings.Repeat("a", 64)))
	r = f.sign(t, h, `{"name":"oversized jump"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.home), r.Bytes(), wide, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
		t.Fatal("engine bound ignored", err)
	}
}
