package bookstore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func TestRealCheckpointProofCanExceedOrdinaryCLIOutputBudget(t *testing.T) {
	m, _ := bookTestManager(t)
	ctx := context.Background()
	created := createTestBook(t, m)
	result, err := m.InitGovernance(ctx, 1, created.BookID, governanceTestOptions(), bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	resources := make([]string, 90)
	for i := range resources {
		resources[i] = fmt.Sprintf("resource-%03d-%s", i, strings.Repeat("x", 48))
	}
	for i := range 12 {
		id := fmt.Sprintf("large-%02d", i)
		grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ID: id, ResourceID: id, Issuer: m.root.NodeID(), Subject: m.root.NodeID(), Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{m.root.NodeID()}, Resources: resources, Operations: []membership.Operation{}}, PolicyEpoch: 1}
		raw, _ := json.Marshal(grant)
		result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.CapabilityGrant, raw, 300, bookTestNow, false)
		if err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	_, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, bookTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := m.ExportInitialCheckpointProof(ctx, created.BookID, bookTestNow)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	wireSize := base64.RawURLEncoding.EncodedLen(len(raw))
	if wireSize <= 128<<10 || len(raw) > MaxInitialCheckpointProofBytes {
		t.Fatalf("fixture did not exercise valid large proof: raw=%d encoded=%d", len(raw), wireSize)
	}
	if _, err = VerifyInitialCheckpointProof(ctx, created.BookID, raw, bookTestNow); err != nil {
		t.Fatal("large genuine proof did not verify", err)
	}
	t.Logf("genuine signed proof: %d bytes, %d base64url bytes", len(raw), wireSize)
}
