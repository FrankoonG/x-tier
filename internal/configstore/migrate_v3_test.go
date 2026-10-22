package configstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

// migrationSampleV2 is a schema 2 document using every section schema 3
// drops: peers with a child, Xray and carrier profiles, peer trust, egress
// grants, node-security, forwarding, the quarantine ledger, the node role, an
// exit peer, a peak route, and a user and a rule that depend on it.
func migrationSampleV2(t *testing.T) (payload []byte, local, remote string) {
	t.Helper()
	localID, remoteID := routeTestIdentity(t, 121), routeTestIdentity(t, 122)
	local, remote = localID.NodeID.String(), remoteID.NodeID.String()
	payload = []byte(fmt.Sprintf(`{
  "schema_version": 2,
  "revision": 12,
  "node": {"node_id": %[1]q, "public_key": %[3]q, "display_name": "A", "role": "thin", "rendr_capable": true},
  "system": {"log_level": "info", "max_nested_depth": 4},
  "node_inbound": [
    {"kind": "socks", "purpose": "user", "listen": "127.0.0.1:1080", "enabled": true, "xray_profile_id": "user-socks", "exit_peer": "peer-b"},
    {"kind": "node-vless", "purpose": "node", "listen": "127.0.0.1:2443", "enabled": true},
    {"id": "routed", "protocol": "socks", "purpose": "user", "listen": "127.0.0.1:1081", "enabled": true, "route_intent_id": "primary",
     "native": {"settings": {"auth": "password", "accounts": [{"user": "r", "pass": "routed-secret"}], "udp": false}}},
    {"id": "peaked", "protocol": "socks", "purpose": "user", "listen": "127.0.0.1:1082", "enabled": true, "route_intent_id": "burst",
     "native": {"settings": {"auth": "password", "accounts": [{"user": "p", "pass": "peaked-secret"}], "udp": false}}},
    {"id": "carrier-in", "carrier_profile_id": "trojan-plain", "protocol": "trojan", "purpose": "node", "listen": "127.0.0.1:2444", "enabled": false},
    {"id": "ss-node", "carrier_profile_id": "ss-plain", "protocol": "shadowsocks-2022", "purpose": "node", "listen": "127.0.0.1:2445", "enabled": false}
  ],
  "peers": [{
    "name": "peer-b", "node_id": %[2]q, "direction": "outbound", "addr": "10.0.0.2:2443", "xray_profile_id": "carrier",
    "nested_enabled": true, "enabled": true, "rendr_capable": true,
    "children": [{"name": "peer-c", "node_id": "node-c", "direction": "outbound", "nested_enabled": false, "enabled": true, "rendr_capable": true}]
  }],
  "xray_profiles": {
    "carrier": {"id": "carrier", "kind": "vless", "vless": {"uuid": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "transport": "tcp", "security": "none"}},
    "user-socks": {"id": "user-socks", "kind": "socks", "socks": {"username": "legacy-user", "password": "legacy-secret"}}
  },
  "carrier_profiles": {
    "trojan-plain": {"version": 1, "protocol": "trojan", "credential_mode": "pairwise",
      "inbound_stream_settings": {"network": "tcp", "security": "none"}, "outbound_stream_settings": {"network": "tcp", "security": "none"}},
    "ss-plain": {"version": 1, "protocol": "shadowsocks-2022", "credential_mode": "pairwise", "method": "2022-blake3-aes-128-gcm",
      "server_key": "AAAAAAAAAAAAAAAAAAAAAQ==",
      "inbound_stream_settings": {"network": "tcp", "security": "none"}, "outbound_stream_settings": {"network": "tcp", "security": "none"}}
  },
  "peer_trust": {"peer-b": {"peer_node_id": %[2]q, "allow": ["peer.read"], "audit": true}},
  "node_egress_grants": {%[2]q: {"source_node_id": %[2]q, "network": "tcp", "allow_cidrs": ["8.0.0.0/8"], "allow_ports": [{"from": 443, "to": 443}]}},
  "route_intents": {
    "primary": {"version": 1, "id": "primary", "name": "Exit B", "enabled": true, "terminal_node_id": %[2]q,
      "locator": "10.0.0.2:2443", "source_ip": "10.0.0.1", "networks": ["tcp"], "strategy": "selector"},
    "burst": {"version": 2, "id": "burst", "name": "Burst", "enabled": true, "terminal_node_id": %[2]q, "locator": "",
      "networks": ["tcp"], "strategy": "peak",
      "paths": [{"id": "a", "hops": [{"node_id": %[2]q, "inbound_id": "node-vless", "locator": "10.0.0.2:2443"}],
        "expected_runtime_instance_id": "0123456789abcdef0123456789abcdef"}],
      "peak_targets": ["a"]}
  },
  "users": {"alice": {"version": 1, "id": "alice", "username": "alice", "enabled": true, "inbound_ids": [], "route_intent_id": "burst", "credentials": {}}},
  "rules": {"to-burst": {"version": 1, "id": "to-burst", "name": "Burst", "enabled": true, "priority": 10, "type": "all", "targets": [], "action": "route", "route_intent_id": "burst"}},
  "node_security": {"b": {"version": 1, "mode": "direct-v1", "book_id": "aa", "peer_name": "peer-b", "enabled": true}},
  "forwarding": {"f1": {"enabled": true, "spec": {}, "manifest": {}}},
  "peer_credential_quarantines": [{"credential_fingerprint": "ab", "peer_node_ids": ["node-c"], "reason": "shared_vless_credential"}]
}
`, local, remote, localID.PublicKey))
	return payload, local, remote
}

func migrationSampleV1(t *testing.T) []byte {
	t.Helper()
	localID := routeTestIdentity(t, 123)
	return []byte(fmt.Sprintf(`{
  "schema_version": 1,
  "revision": 3,
  "node": {"node_id": %q, "public_key": %q, "role": "fat", "rendr_capable": true},
  "system": {"max_nested_depth": 7},
  "node_inbound": [
    {"kind": "socks", "purpose": "user", "listen": "127.0.0.1:1080", "enabled": true, "xray_profile_id": "s", "exit_peer": "peer-b"},
    {"kind": "node-vless", "purpose": "node", "listen": "127.0.0.1:2443", "enabled": true}
  ],
  "peers": [{"name": "peer-b", "node_id": "node-b", "direction": "bidirectional", "addr": "10.0.0.2:2443", "xray_profile_id": "v", "nested_enabled": false, "enabled": true, "rendr_capable": true}],
  "xray_profiles": {
    "v": {"id": "v", "kind": "vless", "vless": {"uuid": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "transport": "tcp", "security": "none"}},
    "s": {"id": "s", "kind": "socks", "socks": {"username": "u1", "password": "p1"}}
  },
  "peer_trust": {"peer-b": {"peer_node_id": "node-b", "allow": ["peer.read"], "audit": true}}
}
`, localID.NodeID.String(), localID.PublicKey))
}

func reportItem(report MigrationReport, code string) (MigrationItem, bool) {
	for _, item := range report.Items {
		if item.Code == code {
			return item, true
		}
	}
	return MigrationItem{}, false
}

func assertReportItem(t *testing.T, report MigrationReport, code string, count int, ids ...string) {
	t.Helper()
	item, ok := reportItem(report, code)
	if !ok {
		t.Fatalf("report lacks %s: %+v", code, report)
	}
	if item.Count != count || len(ids) != 0 && !slices.Equal(item.IDs, ids) || item.Message == "" {
		t.Fatalf("report item %s = %+v, want count %d ids %v", code, item, count, ids)
	}
}

func TestMigrateV2SampleDropsInterconnectAndKeepsUserFeatures(t *testing.T) {
	payload, _, remote := migrationSampleV2(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := writeFileAtomic(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, migrated, err := LoadOrMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !migrated || cfg.SchemaVersion != CurrentSchemaVersion || cfg.Revision != 13 {
		t.Fatalf("migration = schema %d revision %d migrated %v", cfg.SchemaVersion, cfg.Revision, migrated)
	}
	if cfg.System.MaxPathHops != 4 || cfg.Node.DisplayName != "A" {
		t.Fatalf("node-local settings were not carried: %+v %+v", cfg.System, cfg.Node)
	}

	inbounds := map[string]InboundConfig{}
	for _, in := range cfg.Inbounds {
		inbounds[EffectiveInboundID(in)] = in
	}
	socks := inbounds["socks"]
	if socks.ID != "socks" || socks.Protocol != "socks" || socks.Kind != "" || socks.Enabled || socks.DisabledCause != MigrationExitPeerRemovedCause ||
		socks.Native == nil || !bytes.Contains(socks.Native.Settings, []byte(`"legacy-user"`)) {
		t.Fatalf("legacy SOCKS listener = %+v", socks)
	}
	if node := inbounds["node-vless"]; node.Kind != "node-vless" || !node.Enabled {
		t.Fatalf("node listener = %+v", node)
	}
	if routed := inbounds["routed"]; routed.RouteIntentID != "primary" || !routed.Enabled {
		t.Fatalf("routed listener = %+v", routed)
	}
	if peaked := inbounds["peaked"]; peaked.RouteIntentID != "" || peaked.Enabled || peaked.DisabledCause != MigrationInboundRouteDroppedCause {
		t.Fatalf("peak-bound listener = %+v", peaked)
	}
	carrier := inbounds["carrier-in"]
	if carrier.Protocol != "trojan" || carrier.Purpose != "node" || carrier.Native == nil || !bytes.Contains(carrier.Native.StreamSettings, []byte(`"network"`)) {
		t.Fatalf("carrier listener = %+v", carrier)
	}
	if _, kept := inbounds["ss-node"]; kept {
		t.Fatal("shadowsocks 2022 node listener survived")
	}

	primary, ok := cfg.RouteIntents["primary"]
	if !ok || len(primary.Paths) != 1 || len(primary.Paths[0].Hops) != 1 || primary.Paths[0].Hops[0].NodeID != remote {
		t.Fatalf("direct route = %+v", primary)
	}
	if _, kept := cfg.RouteIntents["burst"]; kept {
		t.Fatal("peak route survived")
	}
	if alice := cfg.Users["alice"]; alice.Enabled || alice.RouteIntentID != "" {
		t.Fatalf("user of dropped route = %+v", alice)
	}
	if rule := cfg.Rules["to-burst"]; rule.Action != "block" || rule.RouteIntentID != "" {
		t.Fatalf("rule of dropped route = %+v", rule)
	}

	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, removed := range []string{"peers", "xray_profiles", "carrier_profiles", "peer_trust", "node_egress_grants", "node_security", "forwarding", "peer_credential_quarantines", "node_inbound", "max_nested_depth", "\"role\""} {
		if bytes.Contains(written, []byte(removed)) {
			t.Fatalf("migrated document still contains %s", removed)
		}
	}
	if !bytes.Contains(written, []byte(`"schema_version": 3`)) || !bytes.Contains(written, []byte(`"inbounds"`)) || !bytes.Contains(written, []byte(`"max_path_hops": 4`)) {
		t.Fatalf("migrated document shape: %s", written)
	}
	archived, err := readSecureFile(path + preMigrationConfigSuffix)
	if err != nil || !bytes.Equal(archived, payload) {
		t.Fatalf("pre-migration archive differs: err=%v", err)
	}

	warnings := PathMigrationWarnings(path)
	if !warnings.Found || warnings.Err != nil || warnings.Report.FromSchemaVersion != 2 || warnings.Report.ToSchemaVersion != 3 {
		t.Fatalf("warnings = %+v", warnings)
	}
	report := warnings.Report
	assertReportItem(t, report, MigrationPeersDropped, 2, "peer-b", "peer-c")
	assertReportItem(t, report, MigrationXrayProfilesDropped, 2, "carrier", "user-socks")
	assertReportItem(t, report, MigrationCarrierProfilesDropped, 2, "ss-plain", "trojan-plain")
	assertReportItem(t, report, MigrationPeerTrustDropped, 1)
	assertReportItem(t, report, MigrationNodeEgressGrantsDropped, 1)
	assertReportItem(t, report, MigrationNodeSecurityDropped, 1, "b")
	assertReportItem(t, report, MigrationForwardingDropped, 1, "f1")
	assertReportItem(t, report, MigrationCredentialLedgerDropped, 1)
	assertReportItem(t, report, MigrationNodeRoleDropped, 1)
	assertReportItem(t, report, MigrationInboundSOCKSConverted, 1, "socks")
	assertReportItem(t, report, MigrationInboundExitPeerRemoved, 1, "socks")
	assertReportItem(t, report, MigrationInboundCarrierMoved, 1, "carrier-in")
	assertReportItem(t, report, MigrationInboundDropped, 1, "ss-node")
	assertReportItem(t, report, MigrationRoutePeakDropped, 1, "burst")
	assertReportItem(t, report, MigrationRoutePathsReduced, 1, "primary")
	assertReportItem(t, report, MigrationInboundRouteUnbound, 1, "peaked")
	assertReportItem(t, report, MigrationUserRouteDisabled, 1, "alice")
	assertReportItem(t, report, MigrationRuleRouteBlocked, 1, "to-burst")
	raw, err := json.Marshal(warnings.Items())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"legacy-secret", "routed-secret", "66ad4540", "AAAAAAAAAAAAAAAAAAAAAQ"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("report exposed %s: %s", secret, raw)
		}
	}

	again, migratedAgain, err := LoadOrMigrate(path)
	if err != nil || migratedAgain || again.Revision != 13 {
		t.Fatalf("second load = revision %d migrated %v err %v", again.Revision, migratedAgain, err)
	}
}

func TestMigrateV1SampleThroughV2InStore(t *testing.T) {
	store := openConfigObjectStore(t)
	defer store.Close()
	payload := migrationSampleV1(t)
	if err := store.CreateConfigExclusive(payload); err != nil {
		t.Fatal(err)
	}
	cfg, migrated, err := LoadStoreOrMigrate(store, false)
	if err != nil {
		t.Fatal(err)
	}
	if !migrated || cfg.SchemaVersion != CurrentSchemaVersion || cfg.Revision != 4 || cfg.System.MaxPathHops != 7 {
		t.Fatalf("v1 migration = %+v migrated=%v", cfg, migrated)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("inbounds = %+v", cfg.Inbounds)
	}
	socks, _, ok := FindInbound(cfg.Inbounds, "socks")
	if !ok || socks.Enabled || socks.Protocol != "socks" || !bytes.Contains(socks.Native.Settings, []byte(`"u1"`)) {
		t.Fatalf("v1 SOCKS listener = %+v", socks)
	}
	archived, err := store.Read(statestore.PreMigrationConfig, maxConfigFileBytes)
	if err != nil || !bytes.Equal(archived, payload) {
		t.Fatalf("pre-migration object differs: err=%v", err)
	}
	warnings := StoreMigrationWarnings(store)
	if !warnings.Found || warnings.Err != nil || warnings.Report.FromSchemaVersion != 1 {
		t.Fatalf("warnings = %+v", warnings)
	}
	assertReportItem(t, warnings.Report, MigrationPeersDropped, 1, "peer-b")
	assertReportItem(t, warnings.Report, MigrationXrayProfilesDropped, 2, "s", "v")
	assertReportItem(t, warnings.Report, MigrationPeerTrustDropped, 1)
	assertReportItem(t, warnings.Report, MigrationNodeRoleDropped, 1)
	assertReportItem(t, warnings.Report, MigrationInboundExitPeerRemoved, 1, "socks")
	if _, again, err := LoadStoreOrMigrate(store, false); err != nil || again {
		t.Fatalf("second store load migrated=%v err=%v", again, err)
	}
}

func TestMigrateUnversionedDocumentAsV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	legacy := []byte(`{"revision":3,"node":{},"system":{"max_nested_depth":2},"peer_trust":{}}`)
	if err := writeFileAtomic(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, migrated, err := LoadOrMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !migrated || cfg.SchemaVersion != CurrentSchemaVersion || cfg.Revision != 4 || cfg.System.MaxPathHops != 2 {
		t.Fatalf("unversioned migration = %+v migrated=%v", cfg, migrated)
	}
	warnings := PathMigrationWarnings(path)
	if !warnings.Found || warnings.Report.FromSchemaVersion != 0 || !warnings.Report.Empty() {
		t.Fatalf("empty sections reported as dropped: %+v", warnings)
	}
}

func TestMigrationNeverWidensARuleWhoseListenersWereDropped(t *testing.T) {
	payload, _, _ := migrationSampleV2(t)
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	doc["rules"] = map[string]any{"ss-only": map[string]any{"version": 1, "id": "ss-only", "name": "SS", "enabled": true, "priority": 5, "type": "all", "targets": []any{}, "ingress": []any{"ss-node"}, "action": "block"}}
	changed, _ := json.Marshal(doc)
	cfg, report, err := decodeMigratableConfigWithReport(changed, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if rule := cfg.Rules["ss-only"]; rule.Enabled || len(rule.Ingress) != 0 {
		t.Fatalf("rule over a dropped listener = %+v", rule)
	}
	assertReportItem(t, report, MigrationRuleIngressDisabled, 1, "ss-only")
}

func TestMigrationRefusesHistoricalUnknownFields(t *testing.T) {
	for name, payload := range map[string]string{
		"v2 top":   `{"schema_version":2,"revision":1,"node":{},"system":{},"future":true}`,
		"v2 peer":  `{"schema_version":2,"revision":1,"node":{},"system":{},"peers":[{"name":"a","node_id":"b","direction":"outbound","nested_enabled":false,"enabled":false,"rendr_capable":false,"future":1}]}`,
		"v2 route": `{"schema_version":2,"revision":1,"node":{},"system":{},"route_intents":{"r":{"version":1,"id":"r","name":"r","enabled":false,"terminal_node_id":"x","locator":"","networks":["tcp"],"strategy":"selector","future":1}}}`,
		"v1 v2":    `{"schema_version":1,"revision":1,"node":{},"system":{},"route_intents":{}}`,
		"v2 v3":    `{"schema_version":2,"revision":1,"node":{},"system":{},"inbounds":[]}`,
		"v2 hops":  `{"schema_version":2,"revision":1,"node":{},"system":{"max_path_hops":3}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeMigratableConfig([]byte(payload), map[bool]int{true: 1, false: 2}[strings.HasPrefix(name, "v1")], true); err == nil || !IsContentError(err) {
				t.Fatalf("historical document with a foreign field = %v", err)
			}
		})
	}
}

func TestLastKnownGoodV2CheckpointRestoresAsV3(t *testing.T) {
	payload, _, _ := migrationSampleV2(t)
	t.Run("path", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		active := DefaultConfig()
		active.Revision = 20
		active.Node.DisplayName = "active"
		if err := Save(path, active); err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(LastKnownGoodPath(path), payload, 0o600); err != nil {
			t.Fatal(err)
		}
		checkpoint, err := LoadLastKnownGood(path)
		if err != nil || checkpoint.SchemaVersion != CurrentSchemaVersion || len(checkpoint.RouteIntents) != 1 {
			t.Fatalf("v2 checkpoint = %+v err=%v", checkpoint, err)
		}
		if err := os.WriteFile(path, []byte(`{"schema_version":3,"revision":21,"node":{},"system":{},"broken":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := RestorePinnedLastKnownGood(path, path, 21, false)
		if err != nil || result.AfterRevision != 22 {
			t.Fatalf("restore = %+v err=%v", result, err)
		}
		restored, err := LoadExisting(path)
		if err != nil || restored.Revision != 22 || restored.Node.DisplayName != "A" || restored.SchemaVersion != CurrentSchemaVersion {
			t.Fatalf("restored = %+v err=%v", restored, err)
		}
	})
	t.Run("store", func(t *testing.T) {
		store := openConfigObjectStore(t)
		defer store.Close()
		active := DefaultConfig()
		active.Revision = 30
		if err := SaveStore(store, active); err != nil {
			t.Fatal(err)
		}
		if err := store.Replace(statestore.LastKnownGood, payload); err != nil {
			t.Fatal(err)
		}
		if err := store.ReplaceConfig([]byte(`{"schema_version":3,"revision":31,"node":{},"system":{},"broken":true}`)); err != nil {
			t.Fatal(err)
		}
		result, err := RestoreStoreLastKnownGood(store, 31, false)
		if err != nil || result.AfterRevision != 32 {
			t.Fatalf("restore = %+v err=%v", result, err)
		}
		restored, err := LoadStoreExisting(store)
		if err != nil || restored.Revision != 32 || restored.Node.DisplayName != "A" {
			t.Fatalf("restored = %+v err=%v", restored, err)
		}
	})
}
