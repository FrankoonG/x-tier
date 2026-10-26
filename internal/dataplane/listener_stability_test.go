package dataplane

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// A managed listener with several accounts keeps serving across applies
// that change only other inbounds (15 soak/mixed-2h: the user SOCKS
// listener closed and bound again at every reload). Its built config
// encodes the accounts as a protobuf map, whose bytes vary between builds;
// compared as bytes, the listener counted as changed about every other
// apply.
func TestManagedListenerWithSeveralAccountsSurvivesOtherInboundChanges(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	for _, name := range []string{"bob", "carol", "dave", "erin", "frank"} {
		cfg.Users[name] = configstore.User{Version: 1, ID: name, Username: name + "-login", Enabled: true, InboundIDs: []string{"users"},
			Credentials: map[string]configstore.UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-" + name + "-password"}}}
	}
	cfg.Revision++
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	target := startEchoOrigin(t)
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before"))
	users := cfg.Inbounds[0]
	for round := range 12 {
		cfg.Revision++
		if round%2 == 0 {
			cfg.Inbounds = []configstore.InboundConfig{users, {ID: "other", Protocol: "socks", Purpose: "user", Listen: reserveAddress(t), Enabled: true,
				Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"noauth","udp":false}`)}}}
		} else {
			cfg.Inbounds = []configstore.InboundConfig{users}
		}
		if err := plane.Apply(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		assertConnEcho(t, conn, []byte(fmt.Sprintf("after apply %d", round)))
	}
}

// A managed SOCKS listener with UDP (the x-tier SOCKS server, which wraps
// its accounts as encoded bytes) keeps serving across realm generations
// that change nothing it serves, and across a rotation, which changes only
// the node listener's accounts (15 soak/mixed-2h: every planner change and
// every key reset closed the user SOCKS listener and bound it again).
func TestManagedUDPListenerSurvivesRealmGenerations(t *testing.T) {
	tree := realmtest.New(t, realmtest.At(time.Now().UTC()))
	tree.Realm("P", 2)
	node := tree.NodeConfig("p1")
	cfg := node.Config
	cfg.Revision = 1
	cfg.Inbounds[0].Listen = reserveAddress(t)
	users := configstore.InboundConfig{ID: "users", Protocol: "socks", Purpose: "user", Listen: reserveAddress(t), Enabled: true, ManagedUsers: true,
		Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","udp":true}`)}}
	cfg.Inbounds = append(cfg.Inbounds, users)
	cfg.Users = map[string]configstore.User{}
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		cfg.Users[name] = configstore.User{Version: 1, ID: name, Username: name + "-login", Enabled: true, InboundIDs: []string{"users"},
			Credentials: map[string]configstore.UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-" + name + "-password"}}}
	}
	plane, err := StartWithCertificates(context.Background(), cfg, node.State)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	ring := node.Store.KeyRing()
	apply := func(generation uint64) {
		t.Helper()
		if err := plane.ApplyRealms(context.Background(), cfg, &xrayconfig.NodeRealms{Node: node.NodeID, Keys: ring, Realms: []realm.RealmID{node.Realm}},
			&xrayconfig.RouteRealms{Self: node.NodeID, Keys: ring}, generation); err != nil {
			t.Fatal(err)
		}
	}
	generation := node.Store.KeyGeneration()
	apply(generation)
	alone := cfg
	alone.Inbounds = []configstore.InboundConfig{users}
	conn, err := managedDial(t, alone, startEchoOrigin(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before"))
	for round := range 6 {
		apply(generation + uint64(round) + 1)
		assertConnEcho(t, conn, []byte(fmt.Sprintf("after generation %d", round)))
	}
	tree.Rotate("p1")
	apply(node.Store.KeyGeneration() + 100)
	assertConnEcho(t, conn, []byte("after a rotation"))
}
