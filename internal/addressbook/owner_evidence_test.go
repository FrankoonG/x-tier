package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func expiredOwnerPair(t *testing.T, f *fixture) (SignedRecord, SignedRecord) {
	t.Helper()
	h := f.header(t, NodePresence, "", 1, "")
	h.ValidUntil = uint64(f.now.Unix())
	return f.sign(t, h, `{"name":"first expired branch"}`), f.sign(t, h, `{"name":"contradictory expired branch"}`)
}

func TestOwnerEvidenceExpiredForkQuarantinesEmptyReceiver(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	first, second := expiredOwnerPair(t, f)
	state := mustState(t, f.book)
	if _, _, err := Apply(context.Background(), state, first.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrLifetime) {
		t.Fatal("ordinary apply admitted expired positive head", err)
	}
	next, result, err := ApplyOwnerEvidence(context.Background(), state, first.Bytes(), second.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != ForkDetected || result.Isolation != IsolateStream {
		t.Fatal("expired evidence did not quarantine", result, err)
	}
	view, ok := next.Lookup(first.Header().StreamID, f.now)
	if !ok || !view.Stale || !view.Fork || !view.Quarantined || state.Len() != 0 || next.Revision() != 2 {
		t.Fatal("negative evidence became usable or changed input", view)
	}
	snapshot, err := EncodeSnapshot(next, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	a, b, ok := restored.ForkEvidence(first.Header().StreamID)
	if !ok || !bytes.Equal(a, first.Bytes()) || !bytes.Equal(b, second.Bytes()) {
		t.Fatal("snapshot lost expired signed evidence")
	}
	again, result, err := ApplyOwnerEvidence(context.Background(), restored, second.Bytes(), first.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != Duplicate || again.Revision() != restored.Revision() {
		t.Fatal("reversed duplicate evidence changed state", err)
	}
	profile := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"unrelated profile"}`)
	if _, _, err := Apply(context.Background(), restored, profile.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); err != nil {
		t.Fatal("presence fork contaminated independent profile", err)
	}
}

func TestOwnerEvidencePreservesNewerHeadAndHistoricalPairAcrossRestart(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	first, second := expiredOwnerPair(t, f)
	newer := f.sign(t, f.header(t, NodePresence, "", 9, Digest(strings.Repeat("a", 64))), `{"name":"accepted newer head"}`)
	state, _, err := Apply(context.Background(), mustState(t, f.book), newer.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	next, result, err := ApplyOwnerEvidence(context.Background(), state, first.Bytes(), second.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != ForkDetected {
		t.Fatal(err)
	}
	view, _ := next.Lookup(newer.Header().StreamID, f.now)
	if view.Digest != newer.Digest() || view.Header.Sequence != 9 || !view.Quarantined || !view.Fork {
		t.Fatal("old evidence rewound or failed to taint newer head", view)
	}
	snapshot, err := EncodeSnapshot(next, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := restored.HeadWire(newer.Header().StreamID)
	a, b, ok := restored.ForkEvidence(newer.Header().StreamID)
	if !ok || !bytes.Equal(wire, newer.Bytes()) || !bytes.Equal(a, first.Bytes()) || !bytes.Equal(b, second.Bytes()) {
		t.Fatal("historical fork snapshot lost a head or witness")
	}
	later := f.sign(t, f.header(t, NodePresence, "", 10, newer.Digest()), `{"name":"clear taint"}`)
	if _, _, err := Apply(context.Background(), restored, later.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrQuarantined) {
		t.Fatal("normal head cleared historical quarantine", err)
	}
	projected, err := ProjectLocalStreams(mustState(t, f.book), restored, []Digest{newer.Header().StreamID}, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if a, b, ok := projected.ForkEvidence(newer.Header().StreamID); !ok || !bytes.Equal(a, first.Bytes()) || !bytes.Equal(b, second.Bytes()) {
		t.Fatal("local projection lost historical evidence")
	}
	if _, err := ProjectLocalStreams(projected, state, []Digest{newer.Header().StreamID}, f.limits); !errors.Is(err, ErrQuarantined) {
		t.Fatal("local projection cleared historical evidence", err)
	}
	if state.records[newer.Header().StreamID].hasFork() {
		t.Fatal("evidence mutated earlier immutable State")
	}
}

func TestOwnerEvidenceExpiredTombstoneNeverResurrects(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	h := f.header(t, NodePresence, "", 8, Digest(strings.Repeat("b", 64)))
	h.ValidUntil = uint64(f.now.Unix())
	tombstone := f.sign(t, h, `{"tombstone":true}`)
	state, result, err := ApplyOwnerEvidence(context.Background(), mustState(t, f.book), tombstone.Bytes(), nil, ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil || result.Outcome != Applied {
		t.Fatal("expired tombstone not retained", err)
	}
	view, _ := state.Lookup(h.StreamID, f.now)
	if !view.Tombstone || !view.Stale || view.Quarantined {
		t.Fatal("expired tombstone became positive evidence", view)
	}
	revive := f.sign(t, f.header(t, NodePresence, "", 9, tombstone.Digest()), `{"name":"revive"}`)
	if _, _, err := Apply(context.Background(), state, revive.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrTombstoned) {
		t.Fatal("later positive revived deletion", err)
	}
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	state, err = RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if view, _ := state.Lookup(h.StreamID, f.now.Add(time.Hour)); !view.Tombstone || !view.Stale {
		t.Fatal("restart lost permanent tombstone")
	}
}

func TestOwnerEvidenceRejectsMismatchedForgedOrUnapprovedInputs(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	first, second := expiredOwnerPair(t, f)
	ctx := context.Background()
	for name, build := range map[string]func() ([]byte, []byte, Authorizer){
		"ordinary-authorizer": func() ([]byte, []byte, Authorizer) { return first.Bytes(), second.Bytes(), f.auth() },
		"single-positive":     func() ([]byte, []byte, Authorizer) { return first.Bytes(), nil, ownerSnapshotAuthority(f) },
		"same-digest":         func() ([]byte, []byte, Authorizer) { return first.Bytes(), first.Bytes(), ownerSnapshotAuthority(f) },
		"other-stream": func() ([]byte, []byte, Authorizer) {
			r := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"other"}`)
			return first.Bytes(), r.Bytes(), ownerSnapshotAuthority(f)
		},
		"other-sequence": func() ([]byte, []byte, Authorizer) {
			h := first.Header()
			h.Sequence = 2
			h.PreviousDigest = first.Digest()
			r := f.sign(t, h, `{"name":"not a fork"}`)
			return first.Bytes(), r.Bytes(), ownerSnapshotAuthority(f)
		},
		"unaccepted-epoch": func() ([]byte, []byte, Authorizer) {
			h := second.Header()
			h.RealmEpoch = 2
			r := f.sign(t, h, `{"name":"unaccepted key"}`)
			return first.Bytes(), r.Bytes(), ownerSnapshotAuthority(f)
		},
		"future-issue": func() ([]byte, []byte, Authorizer) {
			h := f.header(t, NodePresence, "", 1, "")
			h.IssuedAt = uint64(f.now.Add(2 * time.Minute).Unix())
			h.ValidUntil = h.IssuedAt + 30
			r := f.sign(t, h, `{"name":"future"}`)
			return first.Bytes(), r.Bytes(), ownerSnapshotAuthority(f)
		},
		"wrong-signature": func() ([]byte, []byte, Authorizer) {
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{92}, 32))
			r, err := Sign(second.Header(), mustPayload(t, `{"name":"forgery"}`), testSigner(t, key), f.limits)
			if err != nil {
				t.Fatal(err)
			}
			return first.Bytes(), r.Bytes(), ownerSnapshotAuthority(f)
		},
		"revoked-authority": func() ([]byte, []byte, Authorizer) {
			return first.Bytes(), second.Bytes(), AuthorizerFunc(func(context.Context, AuthorizationRequest) (AuthorizedKey, error) {
				return AuthorizedKey{}, ErrAuthority
			})
		},
		"expired-key": func() ([]byte, []byte, Authorizer) {
			return first.Bytes(), second.Bytes(), AuthorizerFunc(func(ctx context.Context, r AuthorizationRequest) (AuthorizedKey, error) {
				key, err := ownerSnapshotAuthority(f).Authorize(ctx, r)
				key.ExpiresAt = uint64(f.now.Unix())
				return key, err
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b, auth := build()
			state := mustState(t, f.book)
			next, _, err := ApplyOwnerEvidence(ctx, state, a, b, auth, fixtureSchema(), f.now, f.limits)
			if err == nil || next.Len() != 0 || next.Revision() != 0 {
				t.Fatal("invalid evidence changed state", err)
			}
		})
	}
	for _, kind := range []Kind{BookPolicy, BookCheckpoint, NodeKeySet} {
		a := f.sign(t, f.header(t, kind, "", 1, ""), `{"name":"a"}`)
		b := f.sign(t, a.Header(), `{"name":"b"}`)
		if _, _, err := ApplyOwnerEvidence(ctx, mustState(t, f.book), a.Bytes(), b.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrAuthority) {
			t.Fatal("owner evidence relaxed governance kind", kind, err)
		}
	}
}

func TestOwnerEvidenceBoundsAndSnapshotWitnessIntegrity(t *testing.T) {
	f := newFixture(t)
	f.limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	h := f.header(t, NodePresence, "", OwnerSnapshotMaxAdvance+1, Digest(strings.Repeat("a", 64)))
	a, b := f.sign(t, h, `{"name":"a"}`), f.sign(t, h, `{"name":"b"}`)
	if _, _, err := ApplyOwnerEvidence(context.Background(), mustState(t, f.book), a.Bytes(), b.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits); !errors.Is(err, ErrSequenceJump) {
		t.Fatal("evidence bypassed owner jump bound", err)
	}
	first, second := expiredOwnerPair(t, f)
	newer := f.sign(t, f.header(t, NodePresence, "", 10, Digest(strings.Repeat("c", 64))), `{"name":"newer"}`)
	state, _, err := Apply(context.Background(), mustState(t, f.book), newer.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = ApplyOwnerEvidence(context.Background(), state, first.Bytes(), second.Bytes(), ownerSnapshotAuthority(f), fixtureSchema(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"identical-witness", "wrong-stream", "control-kind"} {
		t.Run(mutation, func(t *testing.T) {
			var doc stateDocument
			if err := json.Unmarshal(snapshot.Data, &doc); err != nil {
				t.Fatal(err)
			}
			entry := doc.Records[newer.Header().StreamID]
			switch mutation {
			case "identical-witness":
				entry.HistoricalFork.Second = entry.HistoricalFork.First
			case "wrong-stream":
				record := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"different stream"}`)
				entry.HistoricalFork.Second.Envelope = record.Bytes()
			case "control-kind":
				record := f.sign(t, f.header(t, BookCheckpoint, "", 1, ""), `{"name":"control"}`)
				entry.HistoricalFork.First.Envelope = record.Bytes()
			}
			doc.Records[newer.Header().StreamID] = entry
			raw, _ := json.Marshal(doc)
			raw, err = canonicalJSON(raw, f.limits.MaxSnapshotBytes, false)
			if err != nil {
				t.Fatal(err)
			}
			bad := Snapshot{Data: raw, Fence: snapshot.Fence}
			bad.Fence.Digest = snapshotDigest(raw)
			if _, err := RestoreSnapshot(bad, f.limits); err == nil {
				t.Fatal("internally inconsistent signed evidence witnesses restored")
			}
		})
	}
}

func TestOwnerEvidenceLegacySnapshotReadDoesNotRequireNewReservation(t *testing.T) {
	f := newFixture(t)
	record := f.sign(t, f.header(t, NodeProfile, "", 1, ""), `{"name":"legacy head"}`)
	state, _ := f.apply(t, mustState(t, f.book), record)
	snapshot, err := EncodeSnapshot(state, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	// The old encoding reserved one contradictory envelope. It remains a
	// readable v1 snapshot, but cannot publish another ordinary transition
	// under a budget which cannot retain the new two-witness evidence bound.
	f.limits.MaxSnapshotBytes = len(snapshot.Data) + f.limits.MaxEnvelopeBytes + 256
	restored, err := RestoreSnapshot(snapshot, f.limits)
	if err != nil {
		t.Fatal("legacy fenced snapshot became unreadable", err)
	}
	if view, _ := restored.Lookup(record.Header().StreamID, f.now); view.Digest != record.Digest() {
		t.Fatal("legacy restore changed record")
	}
	if _, err := EncodeSnapshot(restored, f.limits); !errors.Is(err, ErrLimit) {
		t.Fatal("new publication forgot larger evidence reservation", err)
	}
}
