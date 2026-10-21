package membership

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

func TestAcceptedControlHistoryIsBoundedDetachedAndPreservesCheckpointAncestry(t *testing.T) {
	f := newFixture(t)
	f.checkpoint()
	first, _ := f.state.Head(addressbook.BookCheckpoint, string(f.anchor.BookID), "")
	for range MaxControlHistoryRecords + 3 {
		f.checkpoint()
	}
	history := f.state.AcceptedHistory()
	if len(history) == 0 || len(history) > MaxControlHistoryRecords {
		t.Fatal("unbounded accepted history")
	}
	size := 0
	for _, record := range history {
		size += len(record.Wire) + 512
	}
	if size > MaxControlHistoryBytes {
		t.Fatal("history byte bound exceeded")
	}
	if f.state.CoversCheckpoint(first.Digest, first.Sequence) {
		t.Fatal("numeric sequence guessed compacted checkpoint ancestry")
	}
	latest, _ := f.state.Head(addressbook.BookCheckpoint, string(f.anchor.BookID), "")
	if !f.state.CoversCheckpoint(latest.Digest, latest.Sequence) {
		t.Fatal("current checkpoint not covered")
	}
	wanted := history[len(history)-2].Head
	if !f.state.CoversCheckpoint(wanted.Digest, wanted.Sequence) {
		t.Fatal("retained actual predecessor not covered")
	}
	copy := f.state.AcceptedHistory()
	copy[0].Wire[0] ^= 1
	if bytes.Equal(copy[0].Wire, f.state.AcceptedHistory()[0].Wire) {
		t.Fatal("history accessor mutated accepted wire")
	}
	raw, fence, err := EncodeLocalSnapshot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreLocalSnapshot(raw, fence, f.anchor, f.params)
	if err != nil {
		t.Fatal(err)
	}
	if !restored.CoversCheckpoint(wanted.Digest, wanted.Sequence) || len(restored.AcceptedHistory()) != len(history) {
		t.Fatal("restart lost accepted history/causality")
	}
}

func TestHistoricalCheckpointCannotCreateCurrentAuthorization(t *testing.T) {
	f := newFixture(t)
	f.checkpoint()
	previous := f.state
	f.checkpoint()
	head, _ := f.state.Head(addressbook.BookCheckpoint, string(f.anchor.BookID), "")
	wire, _ := f.state.Record(head)
	late := f.now.Add(31 * time.Minute)
	state, _, err := ApplyHistorical(context.Background(), previous, wire, late)
	if err != nil {
		t.Fatal("valid expired intermediate did not audit through predecessor", err)
	}
	if err := state.CheckpointReady(late); err == nil {
		t.Fatal("historical application refreshed checkpoint clock")
	}
	if d := Evaluate(state, Request{Subject: f.admin.NodeID(), Action: Membership}, late); d.State == Ready {
		t.Fatal("historical signature validation created current rights")
	}
}
