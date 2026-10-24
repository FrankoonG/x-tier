package xrayconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"google.golang.org/protobuf/proto"
)

var compileClock = time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)

const bothTag = "xtier-inbound/both/shared"

func testNodeID(t *testing.T) identity.NodeID {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewNodeID(public)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type testRealm struct {
	id   realm.RealmID
	keys []realmkey.Key // keys[i] is the key of epoch i+1
}

// newTestRealm installs epochs 1..epochs of a fresh realm in ring, each
// superseded an hour after the previous one, the last superseded at
// supersededAt.
func newTestRealm(t *testing.T, ring *realmkey.KeyRing, epochs int, lastSuperseded time.Time) testRealm {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	r := testRealm{id: id}
	for epoch := 1; epoch <= epochs; epoch++ {
		key, err := realmkey.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		at := lastSuperseded.Add(time.Duration(epoch-epochs) * time.Hour)
		if err := ring.Install(id, realm.Epoch(epoch), key, at); err != nil {
			t.Fatal(err)
		}
		r.keys = append(r.keys, key)
	}
	return r
}

// derivedAccount recomputes the account a member of r would present on the
// inbound at epoch, from the realm key alone.
func derivedAccount(t *testing.T, r testRealm, epoch realm.Epoch, node identity.NodeID, inboundID string, protocol realmkey.Protocol) string {
	t.Helper()
	root, err := realmkey.DeriveRoot(r.keys[epoch-1], r.id, epoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: inboundID, Protocol: protocol})
	if err != nil {
		t.Fatal(err)
	}
	var account string
	if err := credential.WithAccount(func(secret string) error { account = secret; return nil }); err != nil {
		t.Fatal(err)
	}
	return account
}

func handleOf(r testRealm, epoch realm.Epoch) string {
	return fmt.Sprintf("r:%s:m:%d", r.id.Body(), epoch)
}

// bothFixture is a VLESS both inbound on an isolated plaintext endpoint with
// one managed user. These tests call compileNodeInbound directly.
func bothFixture(userID string) (configstore.Config, configstore.InboundConfig) {
	cfg := configstore.DefaultConfig()
	in := configstore.InboundConfig{ID: "shared", Protocol: "vless", Purpose: "both", Listen: "10.20.0.3:2445", Enabled: true, ManagedUsers: true, Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"decryption":"none"}`)}}
	cfg.Inbounds = []configstore.InboundConfig{in}
	cfg.Users = map[string]configstore.User{"alice": {Version: configstore.UserVersion, ID: "alice", Username: "Alice", Enabled: true, InboundIDs: []string{"shared"},
		Credentials: map[string]configstore.UserCredential{"vless": {Enabled: true, Kind: "uuid", Secret: userID}}}}
	return cfg, in
}

func vlessAccounts(t *testing.T, built *core.InboundHandlerConfig) map[string]string {
	t.Helper()
	message, err := built.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	accounts := map[string]string{}
	for _, user := range message.(*vlessin.Config).Users {
		accounts[user.Email] = accountID(t, user)
	}
	return accounts
}

func accountID(t *testing.T, user *protocol.User) string {
	t.Helper()
	memory, err := user.ToMemoryUser()
	if err != nil {
		t.Fatal(err)
	}
	return memory.Account.(*vless.MemoryAccount).ID.String()
}

// The compile snapshot of 14 WP2.4: two realms (two trees) and a managed user
// share one both listener without a collision; every account matches what a
// member derives from the realm key, superseded epochs are stale with the
// handle they had, and a second compile is byte-identical.
func TestCompileTwoRealmsAndManagedUserOnOneBothInbound(t *testing.T) {
	ring := realmkey.NewKeyRing()
	first := newTestRealm(t, ring, 2, compileClock.Add(-time.Hour))
	second := newTestRealm(t, ring, 1, compileClock.Add(-2*time.Hour))
	node := testNodeID(t)
	realms := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{second.id, first.id, first.id}}
	cfg, in := bothFixture(testUUID)

	built, principals, _, users, status, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	accounts := vlessAccounts(t, built)
	want := map[string]string{
		configstore.ManagedUserPrincipal(cfg.Users["alice"], "vless"): testUUID,
		handleOf(first, 2):  derivedAccount(t, first, 2, node, "shared", realmkey.ProtocolVLESS),
		handleOf(first, 1):  derivedAccount(t, first, 1, node, "shared", realmkey.ProtocolVLESS),
		handleOf(second, 1): derivedAccount(t, second, 1, node, "shared", realmkey.ProtocolVLESS),
	}
	if len(accounts) != len(want) {
		t.Fatalf("listener has %d accounts, want %d", len(accounts), len(want))
	}
	for email, id := range want {
		if accounts[email] != id {
			t.Fatalf("account %s does not match its derivation", email)
		}
	}
	if users[configstore.ManagedUserPrincipal(cfg.Users["alice"], "vless")] != "alice" || len(users) != 1 {
		t.Fatal("managed user principal lost")
	}
	wantPrincipals := map[string]realm.Principal{
		handleOf(first, 2):  {Class: realm.ClassRealm, Tree: realm.TreeOf(first.id), Realm: first.id, Epoch: 2, Tier: realm.TierFullControl},
		handleOf(first, 1):  {Class: realm.ClassStale, Tree: realm.TreeOf(first.id), Realm: first.id, Epoch: 1},
		handleOf(second, 1): {Class: realm.ClassRealm, Tree: realm.TreeOf(second.id), Realm: second.id, Epoch: 1, Tier: realm.TierFullControl},
	}
	if len(principals) != len(wantPrincipals) {
		t.Fatalf("principals = %d, want %d", len(principals), len(wantPrincipals))
	}
	for handle, principal := range wantPrincipals {
		if principals[handle] != principal {
			t.Fatalf("principal of %s = %+v, want %+v", handle, principals[handle], principal)
		}
		if !xrayrt.NodeAccountHandle(handle) {
			t.Fatal("compiled handle is not swappable in place")
		}
	}
	if !status.AccountsInPlace || status.WaitingForRealm || len(status.Accounts) != 3 || !slices.IsSorted(status.Accounts) {
		t.Fatalf("status = %+v", status)
	}

	again, _, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil || !proto.Equal(built, again) {
		t.Fatal("compile is not deterministic")
	}
}

func TestCompileWithRealmsPublishesNodePrincipals(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	cfg := testConfig()
	cfg.Inbounds = append(cfg.Inbounds, configstore.InboundConfig{ID: "node-trojan", Protocol: "trojan", Purpose: "node", Listen: "10.20.0.3:2444", Enabled: true})
	compiled, err := CompileWith(cfg, CompileOptions{Realms: &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}, Now: compileClock})
	if err != nil {
		t.Fatal(err)
	}
	for tag, id := range map[string]string{NodeVLESSTag: "node-vless", "xtier-inbound/node/node-trojan": "node-trojan"} {
		route := compiled.Routes[tag]
		if route.Kind != RouteNode || compiled.WaitingForRealm[tag] || !compiled.RequiredListeners[tag] {
			t.Fatalf("%s: route=%+v waiting=%v required=%v", tag, route, compiled.WaitingForRealm[tag], compiled.RequiredListeners[tag])
		}
		principal, ok := compiled.NodePrincipals[CarrierAccountKey(tag, handleOf(r, 1))]
		if !ok || principal.Class != realm.ClassRealm || principal.Realm != r.id {
			t.Fatalf("%s: principal %+v", tag, principal)
		}
		if status := compiled.NodeInbounds[tag]; status.InboundID != id || !status.AccountsInPlace || len(status.Accounts) != 1 {
			t.Fatalf("%s: status %+v", tag, status)
		}
	}
	if _, ok := compiled.NodePrincipals[handleOf(r, 1)]; ok {
		t.Fatal("the legacy listener kept an unscoped account key")
	}
	if len(compiled.Inbounds) != 3 {
		t.Fatalf("inbounds = %d, want the user and both node listeners", len(compiled.Inbounds))
	}
	var trojanBuilt *core.InboundHandlerConfig
	for _, built := range compiled.Inbounds {
		if built.Tag == "xtier-inbound/node/node-trojan" {
			trojanBuilt = built
		}
	}
	message, err := trojanBuilt.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	users := message.(*trojan.ServerConfig).Users
	if len(users) != 1 || users[0].Email != handleOf(r, 1) {
		t.Fatal("trojan node listener has the wrong accounts")
	}
	memory, err := users[0].ToMemoryUser()
	if err != nil {
		t.Fatal(err)
	}
	if memory.Account.(*trojan.MemoryAccount).Password != derivedAccount(t, r, 1, node, "node-trojan", realmkey.ProtocolTrojan) {
		t.Fatal("trojan password does not match its derivation")
	}
}

func TestCompileRefusesUserAccountEquivalentToDerivedAccount(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	derived := derivedAccount(t, r, 1, node, "shared", realmkey.ProtocolVLESS)
	// Xray's VLESS lookup ignores UUID bytes 6 and 7.
	raw, _ := hex.DecodeString(strings.ReplaceAll(derived, "-", ""))
	raw[6] ^= 0x0f
	raw[7] ^= 0xff
	text := hex.EncodeToString(raw)
	twin := text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:32]
	if twin == derived {
		t.Fatal("fixture did not change the UUID")
	}
	cfg, in := bothFixture(twin)
	_, _, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}, compileClock)
	if !errors.Is(err, xraycredential.ErrCredentialCollision) {
		t.Fatalf("compile = %v, want a credential collision", err)
	}
	var collision *xraycredential.CollisionError
	if !errors.As(err, &collision) {
		t.Fatal("collision does not name its owners")
	}
	owners := []string{collision.First, collision.Second}
	if !slices.Contains(owners, handleOf(r, 1)) || !slices.Contains(owners, configstore.ManagedUserPrincipal(cfg.Users["alice"], "vless")) {
		t.Fatalf("collision owners = %v", owners)
	}
	for _, secret := range []string{derived, twin, strings.ReplaceAll(derived, "-", "")} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("collision error carries a credential")
		}
	}
}

func TestRotationReclassesOldAccountsStaleUntilTheWindowCloses(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	realms := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}
	cfg, in := bothFixture(testUUID)
	_, before, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	if before[handleOf(r, 1)].Class != realm.ClassRealm {
		t.Fatal("current account is not a realm account")
	}

	key, _ := realmkey.GenerateKey()
	if err := ring.Install(r.id, 2, key, compileClock); err != nil {
		t.Fatal(err)
	}
	r.keys = append(r.keys, key)
	built, after, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	if after[handleOf(r, 1)].Class != realm.ClassStale || after[handleOf(r, 1)].Tier != "" || after[handleOf(r, 2)].Class != realm.ClassRealm {
		t.Fatalf("after rotation: %+v", after)
	}
	accounts := vlessAccounts(t, built)
	if accounts[handleOf(r, 1)] != derivedAccount(t, r, 1, node, "shared", realmkey.ProtocolVLESS) || accounts[handleOf(r, 2)] != derivedAccount(t, r, 2, node, "shared", realmkey.ProtocolVLESS) {
		t.Fatal("rotation changed the stale account or derived the new one wrong")
	}
	if scope, from, ok := after[handleOf(r, 1)].CatchupScope(); !ok || scope != r.id || from != 1 {
		t.Fatal("stale account lost its catch-up scope")
	}

	_, expired, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock.Add(realmkey.CatchupWindow+time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, kept := expired[handleOf(r, 1)]; kept || len(expired) != 1 {
		t.Fatal("stale account outlived the catch-up window")
	}

	many := realmkey.NewKeyRing()
	long := newTestRealm(t, many, realmkey.CatchupEpochs+3, compileClock)
	_, principals, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &NodeRealms{Node: node, Keys: many, Realms: []realm.RealmID{long.id}}, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	if len(principals) != realmkey.CatchupEpochs+1 {
		t.Fatalf("kept %d accounts, want the current one and %d stale", len(principals), realmkey.CatchupEpochs)
	}
	if _, kept := principals[handleOf(long, 2)]; kept {
		t.Fatal("an epoch beyond the catch-up count kept its account")
	}
}

// A realm this node was removed from, its keys still held for the fork
// window, serves stale accounts only, for every epoch held: a member that
// missed the rotation fetches the chain here as from any former member, and
// reaches nothing else. A removed realm of a tree the node is a member in
// again is not served beside it.
func TestARemovedRealmServesCatchupOnly(t *testing.T) {
	ring := realmkey.NewKeyRing()
	removed := newTestRealm(t, ring, 2, compileClock.Add(-time.Hour))
	current := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	cfg, in := bothFixture(testUUID)
	realms := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{current.id}, Removed: []realm.RealmID{removed.id}}
	built, principals, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []realm.Epoch{1, 2} {
		p, ok := principals[handleOf(removed, epoch)]
		if !ok || p.Class != realm.ClassStale || p.Tier != "" || p.Realm != removed.id || p.Epoch != epoch {
			t.Fatalf("removed realm at epoch %d: %+v %v", epoch, p, ok)
		}
		if scope, from, ok := p.CatchupScope(); !ok || scope != removed.id || from != epoch {
			t.Fatalf("removed realm at epoch %d: catch-up scope %s %d %v", epoch, scope, from, ok)
		}
		if vlessAccounts(t, built)[handleOf(removed, epoch)] != derivedAccount(t, removed, epoch, node, "shared", realmkey.ProtocolVLESS) {
			t.Fatalf("removed realm at epoch %d: the account does not match its derivation", epoch)
		}
	}
	if p := principals[handleOf(current, 1)]; p.Class != realm.ClassRealm {
		t.Fatalf("the current realm beside it: %+v", p)
	}
	// Removed alone still opens the listener.
	_, alone, _, _, status, err := compileNodeInbound(cfg, in, bothTag, nil, &NodeRealms{Node: node, Keys: ring, Removed: []realm.RealmID{removed.id}}, compileClock)
	if err != nil || status.WaitingForRealm || len(alone) != 2 {
		t.Fatalf("removed only: %d principals, status %+v, %v", len(alone), status, err)
	}
	// Listed as current too (it was joined again), it is served as current.
	again := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{removed.id}, Removed: []realm.RealmID{removed.id}}
	if _, both, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, again, compileClock); err != nil || both[handleOf(removed, 2)].Class != realm.ClassRealm {
		t.Fatalf("joined again: %+v %v", both[handleOf(removed, 2)], err)
	}
}

// 11 §10.5 rule 6: concurrent-rotation resolution can replace the key of the
// current epoch. The handle and principal stay the same, so only the
// published key fingerprint tells the data plane that the account changed.
func TestKeyReplacementAtTheSameEpochChangesTheFingerprintOnly(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 2, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	realms := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}
	cfg, in := bothFixture(testUUID)
	_, before, beforePrints, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforePrints) != len(before) {
		t.Fatalf("fingerprints for %d of %d accounts", len(beforePrints), len(before))
	}
	for handle, print := range beforePrints {
		if len(print) != 16 || strings.Contains(print, testUUID) {
			t.Fatalf("fingerprint of %s = %q", handle, print)
		}
	}
	if beforePrints[handleOf(r, 1)] == beforePrints[handleOf(r, 2)] {
		t.Fatal("two epochs share a fingerprint")
	}

	winner, _ := realmkey.GenerateKey()
	if err := ring.ReplaceCurrent(r.id, 2, winner); err != nil {
		t.Fatal(err)
	}
	_, after, afterPrints, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(before, after) {
		t.Fatalf("principals changed with the key: %+v -> %+v", before, after)
	}
	if afterPrints[handleOf(r, 2)] == beforePrints[handleOf(r, 2)] {
		t.Fatal("replacing the current key kept its fingerprint")
	}
	if afterPrints[handleOf(r, 1)] != beforePrints[handleOf(r, 1)] {
		t.Fatal("replacing the current key changed a stale account's fingerprint")
	}

	compiled, err := CompileWith(testConfig(), CompileOptions{Realms: realms, Now: compileClock})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.NodeAccountFingerprints) != len(compiled.NodePrincipals) || len(compiled.NodePrincipals) == 0 {
		t.Fatalf("compiled %d fingerprints for %d principals", len(compiled.NodeAccountFingerprints), len(compiled.NodePrincipals))
	}
	for key := range compiled.NodePrincipals {
		if compiled.NodeAccountFingerprints[key] == "" {
			t.Fatalf("principal %q has no fingerprint", key)
		}
	}
}

func TestNodeInboundWithoutRealmOrUsersWaits(t *testing.T) {
	cfg, in := bothFixture(testUUID)
	cfg.Users = nil
	built, principals, _, _, status, err := compileNodeInbound(cfg, in, bothTag, nil, nil, compileClock)
	if err != nil || built != nil || len(principals) != 0 || !status.WaitingForRealm {
		t.Fatalf("built=%v principals=%d status=%+v err=%v", built != nil, len(principals), status, err)
	}
	cfg, in = bothFixture(testUUID)
	built, principals, _, users, status, err := compileNodeInbound(cfg, in, bothTag, nil, &NodeRealms{Keys: realmkey.NewKeyRing()}, compileClock)
	if err != nil || built == nil || len(principals) != 0 || len(users) != 1 || status.WaitingForRealm {
		t.Fatal("a both inbound with users but no realm must serve its users")
	}
}

func TestNodeInboundRefusesPlaintextOffIsolatedEndpointsAndNonNodeProtocols(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	realms := &NodeRealms{Node: testNodeID(t), Keys: ring, Realms: []realm.RealmID{r.id}}
	cfg, in := bothFixture(testUUID)
	in.Listen = "203.0.113.5:443"
	if _, _, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock); err == nil || !strings.Contains(err.Error(), "TLS or REALITY") {
		t.Fatalf("public plaintext node inbound compiled: %v", err)
	}
	cfg, in = bothFixture(testUUID)
	in.Protocol = "shadowsocks"
	if _, _, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, compileClock); !errors.Is(err, xraycarrierprofile.ErrNodeProtocol) {
		t.Fatalf("shadowsocks node inbound compiled: %v", err)
	}
	if _, _, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, &NodeRealms{Keys: nil, Realms: []realm.RealmID{r.id}}, compileClock); err == nil {
		t.Fatal("realms without a keyring compiled")
	}
}

func TestNodeAccountMetadataCarriesNoCredential(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 2, compileClock)
	node := testNodeID(t)
	cfg := testConfig()
	compiled, err := CompileWith(cfg, CompileOptions{Realms: &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}, Now: compileClock})
	if err != nil {
		t.Fatal(err)
	}
	principals, _ := json.Marshal(compiled.NodePrincipals)
	metadata := fmt.Sprintf("%+v %+v %v %+v %#v", compiled.NodeInbounds, compiled.Routes, string(principals), compiled.NodePrincipals, compiled.NodeInbounds)
	for epoch := realm.Epoch(1); epoch <= 2; epoch++ {
		secret := derivedAccount(t, r, epoch, node, "node-vless", realmkey.ProtocolVLESS)
		for _, form := range []string{secret, strings.ReplaceAll(secret, "-", "")} {
			if strings.Contains(metadata, form) {
				t.Fatal("compiled metadata carries a derived credential")
			}
		}
	}
	if !strings.Contains(metadata, handleOf(r, 2)) {
		t.Fatal("metadata lost the handle")
	}
}
