package addressbook

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func ownerSnapshotAuthority(f *fixture) Authorizer {
	return AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
		key, err := f.auth().Authorize(ctx, r)
		key.AllowOwnerSnapshots = true
		key.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
		return key, err
	})
}
func TestOwnerSnapshotCatchesUpWithoutInventingGovernanceCheckpoint(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	auth := ownerSnapshotAuthority(f)
	state := mustState(t, f.book)
	high := f.sign(t, f.header(t, NodePresence, "", 200, Digest(strings.Repeat("a", 64))), `{"name":"current full presence"}`)
	if _, _, err := Apply(context.Background(), state, high.Bytes(), f.auth(), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrPredecessor) {
		t.Fatal("ordinary authorizer was silently upgraded", err)
	}
	next, result, err := Apply(context.Background(), state, high.Bytes(), auth, fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != Applied {
		t.Fatal("bounded authorized owner snapshot rejected", err)
	}
	stale := f.sign(t, f.header(t, NodePresence, "", 199, Digest(strings.Repeat("b", 64))), `{"name":"old"}`)
	if _, _, err = Apply(context.Background(), next, stale.Bytes(), auth, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrStale) {
		t.Fatal("snapshot downgraded watermark", err)
	}
	broken := f.sign(t, f.header(t, NodePresence, "", 201, Digest(strings.Repeat("c", 64))), `{"name":"contradictory direct successor"}`)
	if _, _, err = Apply(context.Background(), next, broken.Bytes(), auth, fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrPredecessor) {
		t.Fatal("known direct predecessor contradiction ignored", err)
	}
	gap := f.sign(t, f.header(t, NodePresence, "", 207, Digest(strings.Repeat("d", 64))), `{"name":"new full presence"}`)
	if next, _, err = Apply(context.Background(), next, gap.Bytes(), auth, fixtureSchema(), f.now, f.limits); err != nil {
		t.Fatal(err)
	}
	fork := f.sign(t, gap.Header(), `{"name":"equivocation"}`)
	if _, result, err = Apply(context.Background(), next, fork.Bytes(), auth, fixtureSchema(), f.now, f.limits); err != nil || result.Outcome != ForkDetected {
		t.Fatal("snapshot erased same-version fork", err)
	}
}
func TestOwnerSnapshotCannotRelaxControlKeysOrJumpBeyondBound(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance + 100
	for _, kind := range []Kind{BookPolicy, BookCheckpoint, MembershipGrant} {
		resource := ""
		payload := `{"name":"not owner data"}`
		if kind == MembershipGrant {
			resource = "member"
			payload = `{"name":"not owner data","resource_id":"member"}`
		}
		r := f.sign(t, f.header(t, kind, resource, 1, ""), payload)
		if _, _, err := Apply(context.Background(), mustState(t, f.book), r.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("owner flag accepted governance/control kind", kind, err)
		}
	}
	h := f.header(t, NodeProfile, "", OwnerSnapshotMaxAdvance+1, Digest(strings.Repeat("a", 64)))
	r := f.sign(t, h, `{"name":"oversized jump"}`)
	if _, _, err := Apply(context.Background(), mustState(t, f.book), r.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
		t.Fatal("huge owner jump accepted", err)
	}
}
