package traversalstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/traversal"
)

func TestReplayStoreBindsIdentityAndRejectsForeignEnrollment(t *testing.T) {
	ctx := context.Background()
	state, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	store := Store{State: state}
	ledger, err := traversal.NewReplayLedger(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Claim(ctx, "ticket", strings.Repeat("a", 64), time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateStore(ctx, state); err != nil {
		t.Fatal(err)
	}
	after, err := store.Load(ctx)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("backup validation rewrote replay ledger", err)
	}
	if err := state.Replace(statestore.TraversalEnrollment, []byte(strings.Repeat("b", 32))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(ctx); err == nil {
		t.Fatal("foreign enrollment admitted old credentials")
	}
	if err := store.Save(ctx, before); err == nil {
		t.Fatal("save repaired foreign enrollment")
	}
}

func TestReplayStoreRejectsDuplicateOrCorruptJournalAtBoundary(t *testing.T) {
	ctx := context.Background()
	state, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	store := Store{State: state}
	if err := store.Save(ctx, empty); err != nil {
		t.Fatal(err)
	}
	id, err := state.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := json.Marshal(document{1, id, json.RawMessage(`{"version":1,"entries":null}`)})
	if err := state.Replace(statestore.TraversalJournal, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(ctx); !errors.Is(err, traversal.ErrInvalid) {
		t.Fatal("corrupt inner replay document accepted", err)
	}
}
