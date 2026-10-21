package geoassets

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func TestPreviewGeodataBuildsFullDraftWithoutInitializingStore(t *testing.T) {
	m, store := openManager(t)
	counted := &injectedStore{Store: store}
	m.store = counted
	raw := siteBytes(t, "preview.test")
	metadata, provider, err := m.Preview(context.Background(), "geosite.dat", "geosite", raw, nil)
	if err != nil || !metadata.Changed || metadata.Digest != Digest(raw) {
		t.Fatal(metadata, err)
	}
	cfg := configstore.DefaultConfig()
	cfg.GeoData = map[string]string{"geosite.dat": metadata.Digest}
	cfg.Rules = map[string]configstore.RoutingRule{"geo": {Version: 1, ID: "geo", Name: "Geo preview", Enabled: true, Type: "domain", Targets: []string{"geosite:test"}, Action: "block"}}
	router, err := routingpolicy.Build(context.Background(), cfg, routingpolicy.Options{Assets: provider})
	if err != nil {
		t.Fatal("valid public candidate did not build native draft", err)
	}
	defer router.Close(context.Background())
	decision, err := router.Match(context.Background(), routingpolicy.Request{Network: "tcp", Host: "preview.test", Port: 443})
	if err != nil || !decision.Matched || decision.RuleID != "geo" {
		t.Fatal("draft did not use candidate asset", decision, err)
	}
	if counted.writes != 0 {
		t.Fatal("dry run wrote protected inventory")
	}
	if _, err := store.Read(statestore.GeodataBlob, maxInventoryBytes); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("dry run initialized geodata state", err)
	}
}

func TestPreviewCandidateIsDetachedAndOtherAssetsStillUseProtectedStore(t *testing.T) {
	m, store := openManager(t)
	counted := &injectedStore{Store: store}
	m.store = counted
	oldRaw, otherRaw := siteBytes(t, "old.test"), siteBytes(t, "other.test")
	old := stage(t, m, store, "geosite.dat", "geosite", oldRaw)
	other := stage(t, m, store, "other.dat", "geosite", otherRaw)
	before, err := store.Read(statestore.GeodataBlob, maxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	mapping := map[string]string{"geosite.dat": old.Digest, "other.dat": other.Digest}
	candidate := siteBytes(t, "replacement.test")
	want := bytes.Clone(candidate)
	metadata, provider, err := m.Preview(context.Background(), "geosite.dat", "geosite", candidate, mapping)
	if err != nil {
		t.Fatal(err)
	}
	candidate[0] ^= 1
	mapping["geosite.dat"] = "changed"
	got, err := provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes)
	if err != nil || !bytes.Equal(got, want) || Digest(got) != metadata.Digest {
		t.Fatal("candidate retained caller mutation", err)
	}
	got[0] ^= 1
	got, err = provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("returned bytes mutated preview", err)
	}
	got, err = provider.ReadAsset(context.Background(), "other.dat", MaxBlobBytes)
	if err != nil || !bytes.Equal(got, otherRaw) {
		t.Fatal("old asset bypassed protected source", err)
	}
	after, err := store.Read(statestore.GeodataBlob, maxInventoryBytes)
	if err != nil || !bytes.Equal(before, after) || counted.writes != 2 {
		t.Fatal("preview altered persisted blob inventory", err)
	}
	// A protected-store read failure still affects old assets; the preview may
	// not quietly freeze the whole old inventory or repair missing content.
	counted.badReadback = true
	if _, err := provider.ReadAsset(context.Background(), "other.dat", MaxBlobBytes); err == nil {
		t.Fatal("old asset was silently served from candidate memory")
	}
}

func TestPreviewRejectsMissingRuleTagEvenWhenAssetSchemaIsValid(t *testing.T) {
	m, store := openManager(t)
	raw, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "OTHER", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "example.test"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	metadata, provider, err := m.Preview(context.Background(), "geosite.dat", "geosite", raw, nil)
	if err != nil {
		t.Fatal("standalone valid asset rejected", err)
	}
	cfg := configstore.DefaultConfig()
	cfg.GeoData = map[string]string{"geosite.dat": metadata.Digest}
	cfg.Rules = map[string]configstore.RoutingRule{"geo": {Version: 1, ID: "geo", Name: "Geo", Enabled: true, Type: "domain", Targets: []string{"geosite:test"}, Action: "block"}}
	if router, err := routingpolicy.Build(context.Background(), cfg, routingpolicy.Options{Assets: provider}); err == nil {
		router.Close(context.Background())
		t.Fatal("dry-run only checked protobuf and ignored referenced tag")
	}
	if _, err := store.Read(statestore.GeodataBlob, maxInventoryBytes); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("failed draft build wrote geodata", err)
	}
}

func TestPreviewSharesStageCapacityAndExistingDigestSemantics(t *testing.T) {
	m, store := openManager(t)
	var raw []byte
	for i := 0; i < MaxBlobs; i++ {
		raw = siteBytes(t, string(rune('a'+i))+".test")
		stage(t, m, store, "geosite.dat", "geosite", raw)
	}
	metadata, _, err := m.Preview(context.Background(), "geosite.dat", "geosite", raw, nil)
	if err != nil || metadata.Changed {
		t.Fatal("known digest needed capacity or claimed a write", err)
	}
	if _, _, err := m.Preview(context.Background(), "geosite.dat", "geosite", siteBytes(t, "new-overflow.test"), nil); !errors.Is(err, ErrLimit) {
		t.Fatal("dry-run bypassed Stage capacity", err)
	}
	if _, _, err := m.Preview(context.Background(), "geosite.dat", "geoip", raw, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("preview used weaker kind validation", err)
	}
}
