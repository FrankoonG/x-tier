package geoassets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func siteBytes(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: name}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func openManager(t *testing.T) (*Manager, *statestore.Store) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	manager, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store
}
func stage(t *testing.T, m *Manager, store *statestore.Store, name, kind string, raw []byte) Metadata {
	t.Helper()
	var got Metadata
	err := configstore.WithStoreLock(store, func() error { var err error; got, err = m.Stage(context.Background(), name, kind, raw); return err })
	if err != nil {
		t.Fatal(err)
	}
	return got
}

type injectedStore struct {
	*statestore.Store
	writes       int
	afterReplace error
	badReadback  bool
	published    bool
}

func (s *injectedStore) Replace(object statestore.Object, raw []byte) error {
	s.writes++
	if err := s.Store.Replace(object, raw); err != nil {
		return err
	}
	s.published = true
	return s.afterReplace
}
func (s *injectedStore) Read(object statestore.Object, limit int64) ([]byte, error) {
	if s.badReadback && s.published {
		return nil, errors.New("synthetic readback unavailable")
	}
	return s.Store.Read(object, limit)
}

func TestProtectedGeoAssetsStageSnapshotAndSameHashDoNotRewrite(t *testing.T) {
	m, store := openManager(t)
	io := &injectedStore{Store: store}
	m.store = io
	raw := siteBytes(t, "example.test")
	first := stage(t, m, store, "geosite.dat", "geosite", raw)
	if !first.Changed || first.Digest != Digest(raw) || first.Entries != 1 || first.Bytes != len(raw) || first.Kind != "geosite" {
		t.Fatal("metadata lost exact content identity", first)
	}
	second := stage(t, m, store, "alias.dat", "geosite", raw)
	if second.Changed || second.Digest != first.Digest || io.writes != 1 {
		t.Fatal("same hash was rewritten")
	}
	mapping := map[string]string{"geosite.dat": first.Digest}
	provider, err := m.Provider(mapping)
	if err != nil {
		t.Fatal(err)
	}
	mapping["geosite.dat"] = strings.Repeat("0", 64)
	read, err := provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes)
	if err != nil || !bytes.Equal(raw, read) {
		t.Fatal("provider did not freeze mapping", err)
	}
	read[0] ^= 1
	again, err := provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("provider retained mutable bytes", err)
	}
	if _, err := provider.ReadAsset(context.Background(), "alias.dat", MaxBlobBytes); !errors.Is(err, ErrUnknown) {
		t.Fatal("provider read unconfigured alias", err)
	}
	if _, err := provider.ReadAsset(context.Background(), "geosite.dat", len(raw)-1); !errors.Is(err, ErrLimit) {
		t.Fatal("caller read cap ignored", err)
	}
	if _, err := provider.ReadAsset(context.Background(), "../geosite.dat", MaxBlobBytes); !errors.Is(err, ErrInvalid) {
		t.Fatal("path escaped frozen namespace", err)
	}
}

func TestGeoAssetsPreserveUnknownPublicationAndAllowExactReadback(t *testing.T) {
	for _, mode := range []string{"unknown-sync", "lost-readback"} {
		t.Run(mode, func(t *testing.T) {
			m, store := openManager(t)
			fault := &injectedStore{Store: store}
			if mode == "unknown-sync" {
				fault.afterReplace = statestore.ErrCommitOutcomeUnknown
			} else {
				fault.badReadback = true
			}
			m.store = fault
			raw := siteBytes(t, "unknown.test")
			err := configstore.WithStoreLock(store, func() error { _, err := m.Stage(context.Background(), "geosite.dat", "geosite", raw); return err })
			if !errors.Is(err, ErrCommitUnknown) || !errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				t.Fatal("unknown outcome collapsed", err)
			}
			fault.afterReplace = nil
			fault.badReadback = false
			reconciled := stage(t, m, store, "geosite.dat", "geosite", raw)
			if reconciled.Changed || fault.writes != 1 {
				t.Fatal("readback minted another publication")
			}
			provider, err := m.Provider(map[string]string{"geosite.dat": Digest(raw)})
			if err != nil {
				t.Fatal(err)
			}
			read, err := provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes)
			if err != nil || !bytes.Equal(raw, read) {
				t.Fatal(err)
			}
		})
	}
}

func TestGeoAssetsRejectTamperedHashesKindCrossStoreAndAmbiguousJSON(t *testing.T) {
	for _, mode := range []string{"payload", "kind", "hash", "store", "unknown-field", "duplicate-key"} {
		t.Run(mode, func(t *testing.T) {
			m, store := openManager(t)
			metadata := stage(t, m, store, "geosite.dat", "geosite", siteBytes(t, "valid.test"))
			value, err := m.load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			item := value.Blobs[metadata.Digest]
			switch mode {
			case "payload":
				item.Data = siteBytes(t, "tampered.test")
				value.Blobs[metadata.Digest] = item
			case "kind":
				item.Kind = "geoip"
				value.Blobs[metadata.Digest] = item
			case "hash":
				delete(value.Blobs, metadata.Digest)
				value.Blobs[strings.Repeat("a", 64)] = item
			case "store":
				value.StoreID = strings.Repeat("b", 32)
			}
			raw, _ := json.Marshal(value)
			if mode == "unknown-field" {
				raw = append([]byte(`{"extra":true,`), raw[1:]...)
			}
			if mode == "duplicate-key" {
				raw = append([]byte(`{"version":1,`), raw[1:]...)
			}
			if err := store.Replace(statestore.GeodataBlob, raw); err != nil {
				t.Fatal(err)
			}
			provider, err := m.Provider(map[string]string{"geosite.dat": metadata.Digest})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := provider.ReadAsset(context.Background(), "geosite.dat", MaxBlobBytes); !errors.Is(err, ErrIntegrity) {
				t.Fatal("tampered inventory read succeeded", mode, err)
			}
		})
	}
}

func TestGeoAssetsExplicitPruneAndCapacity(t *testing.T) {
	m, store := openManager(t)
	var keep string
	for i := 0; i < MaxBlobs; i++ {
		metadata := stage(t, m, store, "geosite.dat", "geosite", siteBytes(t, fmt.Sprintf("host%d.test", i)))
		if i == 0 {
			keep = metadata.Digest
		}
	}
	err := configstore.WithStoreLock(store, func() error {
		_, err := m.Stage(context.Background(), "geosite.dat", "geosite", siteBytes(t, "overflow.test"))
		return err
	})
	if !errors.Is(err, ErrLimit) {
		t.Fatal("inventory over capacity", err)
	}
	if err := configstore.WithStoreLock(store, func() error { _, err := m.Prune(context.Background(), []string{strings.Repeat("e", 64)}); return err }); !errors.Is(err, ErrUnknown) {
		t.Fatal("missing preserved digest allowed partial prune", err)
	}
	var result PruneResult
	err = configstore.WithStoreLock(store, func() error { var err error; result, err = m.Prune(context.Background(), []string{keep}); return err })
	if err != nil || !result.Changed || len(result.Removed) != MaxBlobs-1 || result.Retained != 1 {
		t.Fatal(result, err)
	}
	list, err := m.List(context.Background())
	if err != nil || len(list) != 1 || list[0].Digest != keep {
		t.Fatal(err)
	}
	stage(t, m, store, "geosite.dat", "geosite", siteBytes(t, "after-prune.test"))
}

func TestGeoAssetsPublicSchemaAndTraversalBoundaries(t *testing.T) {
	ipBytes, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if count, err := Validate(context.Background(), "geoip", ipBytes); err != nil || count != 1 {
		t.Fatal(err)
	}
	for _, name := range []string{"../geoip.dat", "C:\\geoip.dat", "/geoip.dat", "https://host/geoip.dat", "a..dat", strings.Repeat("x", 61) + ".dat"} {
		if ValidName(name) {
			t.Fatal("arbitrary host path accepted", name)
		}
	}
	for _, test := range []struct {
		kind string
		data []byte
	}{{"unknown", ipBytes}, {"geosite", ipBytes}, {"geoip", nil}, {"geosite", []byte("not protobuf")}} {
		if _, err := Validate(context.Background(), test.kind, test.data); err == nil {
			t.Fatal("wrong protobuf schema accepted")
		}
	}
	bad, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 33}}}}})
	if _, err := Validate(context.Background(), "geoip", bad); err == nil {
		t.Fatal("out-of-range CIDR accepted")
	}
	duplicate, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Value: "a"}}}, {Code: "test", Domain: []*geodata.Domain{{Value: "b"}}}}})
	if _, err := Validate(context.Background(), "geosite", duplicate); err == nil {
		t.Fatal("ambiguous case-folded asset tag accepted")
	}
	unknown := protowire.AppendTag(siteBytes(t, "valid.test"), 9, protowire.VarintType)
	unknown = protowire.AppendVarint(unknown, 1)
	if _, err := Validate(context.Background(), "geosite", unknown); err == nil {
		t.Fatal("unknown public list field accepted")
	}
}
