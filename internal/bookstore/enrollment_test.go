package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	enrollproto "github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestProtectedJoinRequestRestartExpiryAndCancellation(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	book := strings.Repeat("b", 64)
	preview, err := m.PrepareJoin(ctx, 0, book, "members", 3600, bookTestNow, true)
	if err != nil || preview.Request != nil || !preview.DryRun {
		t.Fatal("preview exposed or wrote pending identity", preview, err)
	}
	inventory, err := m.List(ctx, bookTestNow)
	if err != nil || inventory.Revision != 0 || len(inventory.Books) != 0 {
		t.Fatal("preview created membership", err)
	}
	prepared, err := m.PrepareJoin(ctx, 0, book, "members", 3600, bookTestNow, false)
	if err != nil || prepared.Request == nil {
		t.Fatal(err)
	}
	view := prepared.Request
	if view.State != "pending-invitation" || prepared.AfterRevision != 1 {
		t.Fatal("prepare falsely claimed admission", prepared)
	}
	wire, err := base64.RawURLEncoding.DecodeString(view.WireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	join, err := enrollproto.VerifyJoin(wire, addressbook.BookID(book), m.root.NodeID(), bookTestNow, enrollmentLimits())
	if err != nil {
		t.Fatal("public request invalid", err)
	}
	data, err := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	var saved inventoryStateForJoinTest
	if json.Unmarshal(data, &saved) != nil || len(saved.Joins[view.RequestID].Material) == 0 {
		t.Fatal("private enrollment key was not persisted")
	}
	key, err := enrollproto.ImportFromSecretStore(saved.Joins[view.RequestID].Material, join)
	if err != nil {
		t.Fatal("stored key doesn't match request", err)
	}
	key.Destroy()
	var material map[string]any
	_ = json.Unmarshal(saved.Joins[view.RequestID].Material, &material)
	public, _ := json.Marshal(prepared)
	if bytes.Contains(public, []byte(material["private_key"].(string))) {
		t.Fatal("mutation response leaked private enrollment key")
	}
	restarted, err := NewManager(store, m.root)
	if err != nil {
		t.Fatal(err)
	}
	read, err := restarted.JoinRequest(ctx, view.RequestID, bookTestNow)
	if err != nil || read.WireBase64URL != view.WireBase64URL {
		t.Fatal("restart changed public request", err)
	}
	expired, err := restarted.JoinRequest(ctx, view.RequestID, bookTestNow.Add(2*time.Hour))
	if err != nil || expired.State != "expired" || expired.WireBase64URL != "" {
		t.Fatal("expired request was refreshed/exported", expired, err)
	}
	if _, err = restarted.CancelJoin(ctx, 0, view.RequestID, bookTestNow, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("stale cancel changed request", err)
	}
	before, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if _, err = restarted.CancelJoin(ctx, 1, view.RequestID, bookTestNow, true); err != nil {
		t.Fatal(err)
	}
	after, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("preview canceled durable key")
	}
	canceled, err := restarted.CancelJoin(ctx, 1, view.RequestID, bookTestNow, false)
	if err != nil || canceled.Request.State != "canceled" || canceled.Request.WireBase64URL != "" {
		t.Fatal("cancellation failed", canceled, err)
	}
	current, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if json.Unmarshal(current, &saved) != nil || len(saved.Joins[view.RequestID].Material) != 0 || !saved.Joins[view.RequestID].Canceled {
		t.Fatal("cancel did not replace key with tombstone")
	}
	listed, err := restarted.JoinRequests(ctx, bookTestNow)
	if err != nil || len(listed.Requests) != 1 || listed.Requests[0].State != "canceled" {
		t.Fatal("cancel forgot request identity", listed, err)
	}
	if err = store.Replace(statestore.BookInventory, before); err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.JoinRequest(ctx, view.RequestID, bookTestNow); !errors.Is(err, ErrIntegrity) {
		// Exact fenced journal recovery is also valid, but it must restore the
		// cancellation, never the superseded private key.
		if err != nil {
			t.Fatal(err)
		}
		recovered, e := restarted.JoinRequest(ctx, view.RequestID, bookTestNow)
		if e != nil || recovered.State != "canceled" {
			t.Fatal("rollback revived canceled request", recovered, e)
		}
	}
}

type inventoryStateForJoinTest struct {
	Joins map[string]joinEntry `json:"join_requests"`
}

func TestJoinRequestAndBookMutationsShareCASWithoutImplicitMembership(t *testing.T) {
	m, store := bookTestManager(t)
	other, _ := NewManager(store, m.root)
	ctx := context.Background()
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, manager := range []*Manager{m, other} {
		wg.Add(1)
		go func(manager *Manager) {
			defer wg.Done()
			<-start
			_, err := manager.PrepareJoin(ctx, 0, strings.Repeat("c", 64), "members", 3600, bookTestNow, false)
			results <- err
		}(manager)
	}
	close(start)
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrRevisionConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("join prepare CAS split", success, conflict)
	}
	view, err := m.List(ctx, bookTestNow)
	if err != nil || view.Revision != 1 || len(view.Books) != 0 {
		t.Fatal("join request silently created a trusted book", view, err)
	}
	if _, err = m.Create(ctx, 0, bookTestOptions(), bookTestNow, false); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("book init ignored join revision", err)
	}
}

func TestCancelJoinAfterFenceRecoveryPreservesDestroyedKeyState(t *testing.T) {
	m, store := bookTestManager(t)
	ctx := context.Background()
	prepared, err := m.PrepareJoin(ctx, 0, strings.Repeat("d", 64), "members", 3600, bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	m.fault = func(stage string) error {
		if stage == "after-fence" {
			return errors.New("injected cancel crash")
		}
		return nil
	}
	if _, err = m.CancelJoin(ctx, 1, prepared.Request.RequestID, bookTestNow, false); !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
		t.Fatal("cancel crash did not report unknown outcome", err)
	}
	restarted, _ := NewManager(store, m.root)
	view, err := restarted.JoinRequest(ctx, prepared.Request.RequestID, bookTestNow)
	if err != nil || view.State != "canceled" {
		t.Fatal("cancel recovery revived key", view, err)
	}
	result, err := restarted.CancelJoin(ctx, 2, view.RequestID, bookTestNow, false)
	if err != nil || result.Changed || result.AfterRevision != 2 {
		t.Fatal("idempotent cancel changed state", result, err)
	}
}
