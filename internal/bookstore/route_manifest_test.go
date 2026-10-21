package bookstore

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

func TestRouteManifestSignatureBindsOriginKeyCheckpointAndLease(t *testing.T) {
	f := newAuthPairFixture(t)
	ctx := context.Background()
	origin, err := f.b.NodeSessionAuthority(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := f.a.NodeSessionAuthority(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deadline, err := origin.RouteManifestDeadline(now)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := canonicalPublic(map[string]any{"route": "direct", "origin": f.b.root.NodeID().String()})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := origin.SignRouteManifest(payload, deadline, now)
	if err != nil {
		t.Fatal(err)
	}
	cp, _ := origin.CurrentCheckpoint()
	verified, err := terminal.VerifyRouteManifest(wire, f.b.root.NodeID(), cp.Digest, now)
	if err != nil || verified.BookID() != f.book || verified.Origin() != f.b.root.NodeID() || !verified.ExpiresAt().Equal(deadline) {
		t.Fatal("signed manifest failed exact peer verification", err)
	}
	if _, err := json.Marshal(verified); !errors.Is(err, ErrRouteManifest) {
		t.Fatal("verified handle could be forged from JSON", err)
	}
	if _, err := terminal.VerifyRouteManifest(wire, f.a.root.NodeID(), cp.Digest, now); err == nil {
		t.Fatal("wrong origin accepted")
	}
	if _, err := terminal.VerifyRouteManifest(wire, f.b.root.NodeID(), cp.Digest, deadline); err == nil {
		t.Fatal("expired signed route accepted")
	}
	advanced, err := f.a.PublishGovernance(ctx, f.revisionA, f.book, addressbook.BookCheckpoint, nil, 120, now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revisionA = advanced.AfterRevision
	terminal, err = f.a.NodeSessionAuthority(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := terminal.VerifyRouteManifest(wire, f.b.root.NodeID(), cp.Digest, now); err != nil {
		t.Fatal("causally newer accepted view could not verify retained checkpoint", err)
	}
	var modified routeManifestWire
	if DecodeGovernanceJSON(wire, &modified) != nil {
		t.Fatal("manifest shape")
	}
	modified.Payload, _ = canonicalPublic(map[string]any{"route": "other"})
	forged, _ := canonicalPublic(modified)
	if _, err := terminal.VerifyRouteManifest(forged, f.b.root.NodeID(), cp.Digest, now); err == nil {
		t.Fatal("payload tamper kept origin signature valid")
	}
}
