package circuit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func replayManifest(t *testing.T) Manifest {
	t.Helper()
	a, _ := identity.NewNodeID(ed25519.PublicKey(bytes.Repeat([]byte{1}, 32)))
	b, _ := identity.NewNodeID(ed25519.PublicKey(bytes.Repeat([]byte{2}, 32)))
	now := uint64(time.Now().Unix())
	return Manifest{Version: 1, BookID: strings.Repeat("a", 64), Origin: a, Path: configstore.RoutePath{ID: "lane", Hops: []configstore.RouteHop{{NodeID: b.String(), InboundID: "entry", Locator: "127.0.0.1:443"}}, ExpectedRuntime: strings.Repeat("b", 32)}, Endpoint: "stream", Service: "rendr", Checkpoint: addressbook.Digest(strings.Repeat("c", 64)), Descriptor: strings.Repeat("d", 64), RequestID: strings.Repeat("e", 32), Nonce: strings.Repeat("f", 64), IssuedAt: now, Deadline: now + 30}
}

func TestReplayConsumptionSurvivesOwnerRecreationAndDoesNotGrantOtherHop(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	m := replayManifest(t)
	if err := NewReplay(store).Consume(ctx, m, 0); err != nil {
		t.Fatal(err)
	}
	if err := NewReplay(store).Consume(ctx, m, 0); !errors.Is(err, ErrReplay) {
		t.Fatal("restart accepted duplicate manifest", err)
	}
	if err := ValidateReplay(store); err != nil {
		t.Fatal(err)
	}
	m.Nonce = strings.Repeat("1", 64)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := NewReplay(store).Consume(cancelled, m, 0); err == nil {
		t.Fatal("canceled side effect consumed")
	}
	if err := NewReplay(store).Consume(ctx, m, 0); err != nil {
		t.Fatal(err)
	}
}
func TestManifestRejectsLoopsAndInjectedLocator(t *testing.T) {
	m := replayManifest(t)
	m.Path.Hops[0].NodeID = m.Origin.String()
	if _, err := m.Bytes(); err == nil {
		t.Fatal("loop accepted")
	}
	m = replayManifest(t)
	m.Path.Hops[0].Locator = "service.example:443"
	if _, err := m.Bytes(); err == nil {
		t.Fatal("unfrozen DNS locator accepted")
	}
}

func TestReplayFenceRejectsRollbackAndRestoredFloorRejectsOldSignedRequest(t *testing.T) {
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	r := NewReplay(store)
	m := replayManifest(t)
	if err := r.Consume(ctx, m, 0); err != nil {
		t.Fatal(err)
	}
	before, err := store.Read(statestore.CircuitReplay, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	m.Nonce = strings.Repeat("2", 64)
	if err := r.Consume(ctx, m, 0); err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(statestore.CircuitReplay, before); err != nil {
		t.Fatal(err)
	}
	// A current authenticated pending journal repairs the body without refunding
	// the second nonce. Removing that proof makes rollback unverifiable.
	if err := r.Consume(ctx, m, 0); !errors.Is(err, ErrReplay) {
		t.Fatal("pending commit replayed", err)
	}
	if err := configstore.WithStoreLock(store, func() error { return RaiseRestoredReplayFloor(ctx, store, time.Now()) }); err != nil {
		t.Fatal(err)
	}
	m.Nonce = strings.Repeat("3", 64)
	if err := r.Consume(ctx, m, 0); !errors.Is(err, ErrReplay) {
		t.Fatal("restore admitted pre-restore request", err)
	}
	current, err := store.Read(statestore.CircuitReplay, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var doc replayDocument
	if json.Unmarshal(current, &doc) != nil || doc.MinIssuedAt < uint64(time.Now().Unix()) {
		t.Fatal("restore floor not persisted")
	}
}
