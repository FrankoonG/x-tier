package configstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestNodeEgressNetworksAreIndependentExplicitPermissions(t *testing.T) {
	cfg := validNodeEgressGrantConfig()
	if _, ok := LookupNodeEgressGrant(cfg.NodeEgressGrants, "node-a", "udp"); ok {
		t.Fatal("TCP grant implicitly authorized UDP")
	}
	tcp, _ := LookupNodeEgressGrant(cfg.NodeEgressGrants, "node-a", "tcp")
	udp := NodeEgressGrant{SourceNodeID: "node-a", Network: "udp", AllowPrivateCIDRs: []string{"10.50.0.0/16"}, AllowPorts: []EgressPortRange{{From: 53, To: 53}}}
	if err := PutNodeEgressGrant(cfg.NodeEgressGrants, udp); err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.NodeEgressGrants) != 2 || !reflect.DeepEqual(cfg.NodeEgressGrants["node-a"], tcp) || cfg.NodeEgressGrants["node-a/udp"].Network != "udp" {
		t.Fatal("network-specific grant overwrote the TCP permission")
	}
	if removed, err := RevokeNodeEgressGrants(cfg.NodeEgressGrants, "node-a", "udp"); err != nil || removed != 1 {
		t.Fatal("UDP-only revoke failed")
	}
	if _, ok := LookupNodeEgressGrant(cfg.NodeEgressGrants, "node-a", "tcp"); !ok {
		t.Fatal("UDP revoke removed TCP permission")
	}
	if err := PutNodeEgressGrant(cfg.NodeEgressGrants, udp); err != nil {
		t.Fatal(err)
	}
	if removed, err := RevokeNodeEgressGrants(cfg.NodeEgressGrants, "node-a", ""); err != nil || removed != 2 || len(cfg.NodeEgressGrants) != 0 {
		t.Fatal("source revoke did not remove both permissions")
	}
}

func TestCredentialRecoveryPreservesUDPGrantSourceWithoutRestoringAdmission(t *testing.T) {
	store, checkpoint, _ := prepareMissingCredentialLedgerRecovery(t, true)
	defer store.Close()
	checkpoint.Peers[0].Direction = route.DirectionBidirectional
	source := checkpoint.Peers[0].NodeID
	for _, network := range []string{"tcp", "udp"} {
		grant := NodeEgressGrant{SourceNodeID: source, Network: network, AllowPrivateCIDRs: []string{"10.0.0.0/8"}, AllowPorts: []EgressPortRange{{From: 53, To: 53}}}
		if err := PutNodeEgressGrant(checkpoint.NodeEgressGrants, grant); err != nil {
			t.Fatal(err)
		}
	}
	checkpointPayload, err := EncodeDocument(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(statestore.LastKnownGood, checkpointPayload); err != nil {
		t.Fatal(err)
	}
	installValidPreQuarantineRecoveryActive(t, store, checkpoint)
	plan, err := InspectStoreMissingCredentialLedgerRecovery(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverStoreMissingCredentialLedger(store, MissingCredentialLedgerRecoveryOptions{Confirmation: &plan.Confirmation}); err != nil {
		t.Fatal(err)
	}
	restored, err := LoadStoreExisting(store)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Peers[0].Enabled || !IsPeerCredentialQuarantined(restored.Peers[0]) {
		t.Fatal("grant recovery bypassed peer credential quarantine")
	}
	for _, network := range []string{"tcp", "udp"} {
		grant, ok := LookupNodeEgressGrant(restored.NodeEgressGrants, source, network)
		if !ok || grant.SourceNodeID != source {
			t.Fatal("recovery confused a grant key with source identity")
		}
	}
	if len(restored.NodeEgressGrants) != 2 {
		t.Fatal("recovery synthesized or dropped network permissions")
	}
}

func TestNodeEgressKeyCollisionCannotOverwriteOrBorrowAnotherSource(t *testing.T) {
	for _, network := range []string{"", "TCP", "UDP", "icmp", " tcp"} {
		if _, err := NodeEgressGrantKey("node-a", network); err == nil {
			t.Fatal("invalid network accepted")
		}
	}
	for _, first := range []NodeEgressGrant{{SourceNodeID: "opaque/udp", Network: "tcp"}, {SourceNodeID: "opaque", Network: "udp"}} {
		grants := map[string]NodeEgressGrant{}
		if err := PutNodeEgressGrant(grants, first); err != nil {
			t.Fatal(err)
		}
		other := NodeEgressGrant{SourceNodeID: "opaque", Network: "udp"}
		if first.Network == "udp" {
			other = NodeEgressGrant{SourceNodeID: "opaque/udp", Network: "tcp"}
		}
		if err := PutNodeEgressGrant(grants, other); err == nil || !strings.Contains(err.Error(), "key_collision") {
			t.Fatal("opaque node ID collision overwrote another source")
		}
		if _, ok := LookupNodeEgressGrant(grants, other.SourceNodeID, other.Network); ok {
			t.Fatal("colliding map key borrowed another source permission")
		}
		if count, err := RevokeNodeEgressGrants(grants, other.SourceNodeID, ""); err != nil || count != 0 || len(grants) != 1 {
			t.Fatal("source revoke deleted colliding other source")
		}
		if count, err := RevokeNodeEgressGrants(grants, other.SourceNodeID, other.Network); err != nil || count != 0 || len(grants) != 1 {
			t.Fatal("network revoke deleted colliding other source")
		}
	}
}

func TestUDPGrantRequiresCanonicalKeyAndOriginalSource(t *testing.T) {
	for _, test := range []struct{ key, source, network string }{{"node-a", "node-a", "udp"}, {"node-a/udp", "node-a/udp", "udp"}, {"node-a/tcp", "node-a", "tcp"}, {"node-a/udp", "node-a", "UDP"}} {
		cfg := validNodeEgressGrantConfig()
		grant := cfg.NodeEgressGrants["node-a"]
		grant.SourceNodeID = test.source
		grant.Network = test.network
		cfg.NodeEgressGrants = map[string]NodeEgressGrant{test.key: grant}
		if Validate(cfg) == nil {
			t.Fatal("noncanonical source/network grant accepted")
		}
	}
}

func TestLegacyTCPGrantWireDigestAndCheckpointRemainUnchanged(t *testing.T) {
	cfg := validNodeEgressGrantConfig()
	normalize(&cfg)
	before, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDocument(before)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("legacy TCP configuration was rewritten")
	}
	digest, err := ContentDigest(decoded)
	if err != nil || digest != sha256.Sum256(before) {
		t.Fatal("legacy TCP content digest changed")
	}
	if _, ok := LookupNodeEgressGrant(decoded.NodeEgressGrants, "node-a", "udp"); ok {
		t.Fatal("legacy load created UDP authority")
	}
	udp := decoded.NodeEgressGrants["node-a"]
	udp.Network = "udp"
	if err := PutNodeEgressGrant(decoded.NodeEgressGrants, udp); err != nil {
		t.Fatal(err)
	}
	withUDP, err := ContentDigest(decoded)
	if err != nil || withUDP == digest {
		t.Fatal("new UDP permission did not affect authorization content")
	}
	store := openConfigObjectStore(t)
	defer store.Close()
	if err := SaveStore(store, decoded); err != nil {
		t.Fatal(err)
	}
	if err := SaveStoreLastKnownGood(store, decoded); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := LoadStoreLastKnownGood(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := LookupNodeEgressGrant(checkpoint.NodeEgressGrants, "node-a", "udp"); !ok {
		t.Fatal("checkpoint lost explicit UDP permission")
	}
	if _, ok := LookupNodeEgressGrant(checkpoint.NodeEgressGrants, "node-a", "tcp"); !ok {
		t.Fatal("checkpoint lost legacy TCP permission")
	}
	// Store the legacy document as a checkpoint without synthesizing UDP.
	if err := store.Replace(statestore.LastKnownGood, before); err != nil {
		t.Fatal(err)
	}
	checkpoint, err = LoadStoreLastKnownGood(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoint.NodeEgressGrants) != 1 {
		t.Fatal("legacy checkpoint load expanded grants")
	}
}
