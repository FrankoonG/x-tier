package bookruntime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func reviewPresence(t *testing.T, f *nodeSyncFixture) bookstore.DirectoryResult {
	t.Helper()
	ctx := context.Background()
	view, err := f.managerA.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.managerA.PublishPresence(ctx, view.Revision, f.book, bookstore.Presence{Version: 1, NodeID: f.rootA.NodeID(), RuntimeInstanceID: strings.Repeat("a", 32), Inbounds: []bookstore.PresenceInbound{}}, 30, time.Now().UTC(), false)
	if err != nil || result.Published == nil {
		t.Fatal("signed presence fixture unavailable", err)
	}
	return result
}

func TestSyncedStateReviewRealTLSFetchPreservesControlCompatibility(t *testing.T) {
	f := realNodeSyncFixture(t)
	published := reviewPresence(t, f)
	ctx := context.Background()
	server := nodeListener(t, f.a, f.book, f.syncInbound, 2)
	client := startNodeService(t, ctx, f.b, NodeOptions{})
	before, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	state, err := client.FetchState(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, f.syncInbound)
	if err != nil || state.Format != bookstore.SyncedStateFormat || state.Control.BookID != f.book || state.Directory.BookID != f.book || state.Control.InventoryRevision != published.AfterRevision {
		t.Fatal("authenticated combined frame did not preserve coherent export", err)
	}
	found := false
	for _, record := range state.Directory.Records {
		found = found || record.Digest == published.Published.Digest
	}
	if !found {
		t.Fatal("FetchState lost signed directory presence")
	}
	control, err := client.Fetch(ctx, f.book, f.rootA.NodeID(), server.Status().Addr, f.syncInbound)
	if err != nil || !bytes.Equal(mustJSON(control), mustJSON(state.Control)) {
		t.Fatal("legacy Go Fetch API no longer returns control facts", err)
	}
	after, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil || after.Revision != before.Revision {
		t.Fatal("transport reception implicitly changed local books", err)
	}
	wrongBook := state
	wrongBook.Directory.BookID = strings.Repeat("f", 64)
	if err := validateSyncedExport(wrongBook, f.book); !errors.Is(err, ErrNodeProtocol) {
		t.Fatal("cross-book directory accepted by transport", err)
	}
	wrongFormat := state
	wrongFormat.Format = "current-control-facts-v1"
	if err := validateSyncedExport(wrongFormat, f.book); !errors.Is(err, ErrNodeProtocol) {
		t.Fatal("legacy root response silently reinterpreted", err)
	}
}

func TestSyncedStateReviewInvalidDirectorySignatureDoesNotCommitNewCheckpoint(t *testing.T) {
	f := realNodeSyncFixture(t)
	ctx := context.Background()
	published := reviewPresence(t, f)
	if _, err := f.managerA.PublishGovernance(ctx, published.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	state, err := f.managerA.ExportSyncedState(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	before, err := f.b.Read(statestore.BookInventory, bookstore.MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	local, err := f.managerB.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	bad := state.Directory
	bad.Records = append([]bookstore.PublicRecordExport(nil), state.Directory.Records...)
	changed := false
	for i, record := range bad.Records {
		if record.Kind != addressbook.NodePresence {
			continue
		}
		wire, err := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		if err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			addressbook.Header
			Payload   json.RawMessage `json:"canonical_payload"`
			Signature string          `json:"signature"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			t.Fatal("invalid fixture envelope")
		}
		envelope.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
		wire, err = addressbook.CanonicalPayload(mustJSON(envelope))
		if err != nil {
			t.Fatal(err)
		}
		bad.Records[i].WireBase64URL = base64.RawURLEncoding.EncodeToString(wire)
		changed = true
		break
	}
	if !changed {
		t.Fatal("missing presence for invalid-signature fixture")
	}
	if _, err := f.managerB.ApplySyncedState(ctx, local.Revision, f.book, state.Control, bad, time.Now().UTC()); !errors.Is(err, addressbook.ErrSignature) {
		t.Fatal("invalid signed directory accepted or hidden", err)
	}
	after, err := f.b.Read(statestore.BookInventory, bookstore.MaxInventoryBytes)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("new checkpoint leaked from rejected combined transaction", err)
	}
	result, err := f.managerB.ApplySyncedState(ctx, local.Revision, f.book, state.Control, state.Directory, time.Now().UTC())
	if err != nil || !result.Changed || result.AfterRevision != local.Revision+1 || result.Directory == nil || !result.Directory.Changed {
		t.Fatal("valid control+directory did not share one books CAS", result, err)
	}
}

func TestSyncedStateReviewOwnRootKeyForkSurvivesCombinedApply(t *testing.T) {
	f := realFixture(t)
	ctx := context.Background()
	root, err := identity.LoadStore(f.a)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.managerA.ExportGovernance(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, item := range control.Records {
		if item.Kind != addressbook.NodeKeySet {
			continue
		}
		wire, err := base64.RawURLEncoding.DecodeString(item.WireBase64URL)
		if err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			addressbook.Header
			Payload json.RawMessage `json:"canonical_payload"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			t.Fatal("invalid keyset fixture")
		}
		if envelope.LogicalOwner != root.NodeID().String() {
			continue
		}
		var original struct {
			KeySet nodekeys.PublicKeySet `json:"key_set"`
		}
		if json.Unmarshal(envelope.Payload, &original) != nil {
			t.Fatal("invalid keyset payload")
		}
		_, fork, err := nodekeys.Generate(root, nodekeys.GenerationOptions{BookID: f.book, Epoch: original.KeySet.Epoch, PreviousDigest: original.KeySet.PreviousDigest, NotBefore: time.Unix(int64(original.KeySet.NotBefore), 0), NotAfter: time.Unix(int64(original.KeySet.NotAfter), 0)})
		if err != nil {
			t.Fatal(err)
		}
		signer, err := addressbook.NewIdentitySigner(root)
		if err != nil {
			t.Fatal(err)
		}
		record, err := addressbook.Sign(envelope.Header, fork.Bytes(), signer, addressbook.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		control.Records[i] = bookstore.PublicRecordExport{Kind: addressbook.NodeKeySet, Digest: record.Digest(), WireBase64URL: base64.RawURLEncoding.EncodeToString(record.Bytes())}
		found = true
		break
	}
	if !found {
		t.Fatal("no own-root keyset")
	}
	// A verified control fork is the documented negative-evidence exception:
	// it must remain durable even when no positive directory can be applied.
	directory := bookstore.DirectoryBundle{Format: bookstore.DirectoryFormat, BookID: "wrong-book", Records: []bookstore.PublicRecordExport{}}
	result, err := f.managerA.ApplySyncedState(ctx, control.InventoryRevision, f.book, control, directory, time.Now().UTC())
	if err != nil || !result.Changed || !result.Quarantined || result.AfterRevision != control.InventoryRevision+1 {
		t.Fatal("valid own-root fork discarded by public-key replacement guard", result, err)
	}
	restarted, err := bookstore.NewManager(f.a, root)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := restarted.EvaluateGovernance(ctx, f.book, membership.Request{Subject: root.NodeID(), Action: membership.Membership}, time.Now().UTC())
	if err != nil || decision.State == membership.Ready {
		t.Fatal("own key fork failed to revoke readiness after restart", err)
	}
	if _, err := restarted.ExportGovernance(ctx, f.book); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("ordinary control export concealed committed key fork", err)
	}
}
