package userruntime

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestImportedUsageIsChargedAndCannotBeRefundedByReimport(t *testing.T) {
	ctx := context.Background()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := New(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.AdoptUsage(ctx, map[string]uint64{"alice": 100}); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(ctx); err != nil {
		t.Fatal(err)
	}
	m, err = New(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	if err = m.AdoptUsage(ctx, map[string]uint64{"alice": 0}); !errors.Is(err, ErrDenied) {
		t.Fatal("reimport replaced prior traffic", err)
	}
	if err = m.Apply(ctx, map[string]configstore.User{"alice": usageUser(100)}); err != nil {
		t.Fatal(err)
	}
	u := m.ledger.Users["alice"]
	if u.ImportedBytes != 100 || u.ChargedBytes() != 100 || u.UploadBytes != 0 || u.DownloadBytes != 0 || u.UncertainBytes != 0 {
		t.Fatal("legacy total provenance or charge lost", u)
	}
	if lease, err := m.Acquire(ctx, "alice", SessionInfo{InboundID: "entry", Network: "tcp", Target: "example.test:443"}); !errors.Is(err, ErrQuota) {
		if lease != nil {
			_ = lease.Close()
		}
		t.Fatal("imported quota did not block traffic", err)
	}
}

func TestUsageAdoptionBatchDoesNotPartiallyImport(t *testing.T) {
	ctx := context.Background()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m, err := New(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	if err = m.AdoptUsage(ctx, map[string]uint64{"alice": 5, "bad/id": 6}); err == nil {
		t.Fatal("invalid batch accepted")
	}
	if len(m.ledger.Users) != 0 || m.ledger.Revision != 0 {
		t.Fatal("invalid adoption published partial counters")
	}
	if err = m.AdoptUsage(ctx, map[string]uint64{"alice": 5}); err != nil {
		t.Fatal(err)
	}
	if err = m.AdoptUsage(ctx, map[string]uint64{"bob": 7, "alice": 2}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, exists := m.ledger.Users["bob"]; exists || m.ledger.Users["alice"].ImportedBytes != 5 {
		t.Fatal("conflicting adoption changed ledger")
	}
}
