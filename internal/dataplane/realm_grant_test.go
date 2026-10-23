package dataplane

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// grantAccount derives the VLESS account and handle a member of the
// grantee derives on target's inbound from the grant it holds (11 §7).
func grantAccount(t *testing.T, grant realmkey.Grant, target realmkey.InboundTarget) (account, handle string) {
	t.Helper()
	credential, err := realmkey.DeriveInboundCredential(grant, target)
	if err != nil {
		t.Fatal(err)
	}
	if err := credential.WithAccount(func(secret string) error { account = secret; return nil }); err != nil {
		t.Fatal(err)
	}
	if handle, err = credential.Principal().Handle(); err != nil {
		t.Fatal(err)
	}
	return account, handle
}

// dialService opens the reserved service (carrier.xtier.invalid and
// so on) through the node listener at address with the VLESS account id and
// sends a first payload, which carries the VLESS request header. The
// connection stays open until the test ends.
func dialService(t *testing.T, address, id, service string) net.Conn {
	t.Helper()
	host, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	settings, _ := json.Marshal(map[string]any{"address": host, "port": port, "id": id, "encryption": "none"})
	raw := json.RawMessage(settings)
	outbound, err := (&conf.OutboundDetourConfig{Tag: "client", Protocol: "vless", Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{outbound},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.DomainAddress(service), xraybridge.ReservedTargetPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	return conn
}

// 14 WP3.2 on the real data plane: P > S, P > C [last layer] > D. P's node
// inbound serves the forward grants of S and C as grant principals with
// direct_forward: they carry (the child uses the parent's egress) and reach
// sync, while control stays closed to them. D, behind C's last layer, has
// no account on P at all, so Xray refuses everything it can compute. The
// realm service hands over no trees here, so the inbound takes them from
// the route views of the same generation.
func TestApplyRealmsServesForwardGrantsOnTheParent(t *testing.T) {
	tree := realmtest.New(t, realmtest.At(time.Now().UTC()))
	p := tree.Realm("P", 1)
	tree.Realm("S", 1, realmtest.Parent(p))
	c := tree.Realm("C", 1, realmtest.Parent(p))
	tree.MarkLastLayer(c)
	tree.Realm("D", 1, realmtest.Parent(c))
	node := tree.NodeConfig("p1")
	cfg := node.Config
	cfg.Revision = 1
	address := reserveAddress(t)
	cfg.Inbounds[0].Listen = address
	tag := configstore.InboundRuntimeTag(cfg.Inbounds[0])
	inboundID := configstore.EffectiveInboundID(cfg.Inbounds[0])

	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	if err := closeRendrRuntime(plane.currentRendr()); err != nil {
		t.Fatal(err)
	}
	runtime := newCarrierFakeRuntime()
	plane.lifecycleMu.Lock()
	plane.rendr = runtime
	plane.rendrFactory = func(context.Context) (rendrRuntime, error) { return newCarrierFakeRuntime(), nil }
	plane.lifecycleMu.Unlock()
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		principal, ok := conn.Principal()
		if !ok {
			return nil
		}
		_, err := conn.Write([]byte(conn.Handle() + " " + string(principal.Class) + "\n"))
		return err
	})

	view := realmdir.View{Self: node.Realm, Tree: node.Tree, Realms: []realmdir.RealmView{
		{ID: node.Realm, Epoch: p.Epoch(), Held: true, Members: []realmdir.Member{{Node: node.NodeID, Realm: node.Realm}}},
	}}
	nodeRealms := &xrayconfig.NodeRealms{Node: node.NodeID, Keys: node.KeyRing, Realms: []realm.RealmID{node.Realm}}
	routeRealms := &xrayconfig.RouteRealms{Self: node.NodeID, Keys: node.KeyRing, Trees: []realmdir.View{view}}
	if err := plane.ApplyRealms(context.Background(), cfg, nodeRealms, routeRealms, 1); err != nil {
		t.Fatalf("ApplyRealms: %v", err)
	}
	target := realmkey.InboundTarget{Node: node.NodeID, InboundID: inboundID, Protocol: realmkey.ProtocolVLESS}

	grantees := map[string]realm.RealmID{}
	for _, principal := range plane.routes.Load().nodePrincipals {
		if principal.Class == realm.ClassGrant {
			grantees[string(principal.Grantee)] = principal.Grantee
		}
	}
	if len(grantees) != 2 || grantees[string(c.ID)] == "" || grantees[string(tree.Node("s1").Realm().ID)] == "" {
		t.Fatalf("P serves grants to %v, want S and C only", grantees)
	}

	for _, member := range []string{"s1", "c1"} {
		grantee := tree.Node(member).Realm().ID
		grant, ok := tree.KeyRing(member).Grant(node.Realm, grantee)
		if !ok {
			t.Fatalf("%s holds no grant from P", member)
		}
		account, handle := grantAccount(t, grant, target)
		principal, ok := plane.routes.Load().nodePrincipal(tag, handle)
		if !ok || principal.Class != realm.ClassGrant || principal.Tier != realm.TierDirectForward || principal.Grantee != grantee {
			t.Fatalf("%s's grant resolves to %+v, %v", member, principal, ok)
		}
		if line, err := dialRealmChannel(t, address, account, xraybridge.SyncTarget); err != nil || line != handle+" "+string(realm.ClassGrant) {
			t.Fatalf("%s's grant on the sync service = %q, %v", member, line, err)
		}
		if line, err := dialRealmChannel(t, address, account, xraybridge.ControlTarget); err == nil {
			t.Fatalf("%s's grant reached the control service: %q", member, line)
		}
		dialService(t, address, account, "carrier.xtier.invalid")
		select {
		case claim := <-runtime.claims:
			if claim.Principal != principal || claim.PrincipalHandle != handle || claim.InboundTag != tag {
				t.Fatalf("%s's carrier claims %+v, want its grant principal", member, claim)
			}
			<-runtime.injected
		case <-time.After(5 * time.Second):
			t.Fatalf("%s's grant carrier was not handed to rendr", member)
		}
	}

	// Everything D can compute (its realm key and its grant from C) is
	// refused by Xray on P's inbound: there is no account to match.
	ring := tree.KeyRing("d1")
	dRealm := tree.Node("d1").Realm().ID
	held, _ := ring.Current(dRealm)
	root, err := realmkey.DeriveRoot(held.Key, dRealm, held.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	ownAccount, _ := grantAccount(t, mustForwardGrant(t, root, c.ID, c.Epoch()), target)
	fromC, ok := ring.Grant(c.ID, dRealm)
	if !ok {
		t.Fatal("d1 holds no grant from C")
	}
	viaC, _ := grantAccount(t, fromC, target)
	realmAccount, _ := derivedVLESSAccount(t, ring, dRealm, node.NodeID, inboundID, 0)
	for label, account := range map[string]string{"realm key": realmAccount, "grant from C": viaC, "forged grant": ownAccount} {
		if line, err := dialRealmChannel(t, address, account, xraybridge.SyncTarget); err == nil {
			t.Fatalf("D's %s was accepted on P: %q", label, line)
		}
	}
	for _, principal := range plane.routes.Load().nodePrincipals {
		if principal.Grantee == dRealm {
			t.Fatal("P serves an account to D behind the last layer")
		}
	}
}

func mustForwardGrant(t *testing.T, root realmkey.Root, grantee realm.RealmID, epoch realm.Epoch) realmkey.Grant {
	t.Helper()
	grant, err := root.ForwardGrant(grantee, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// 12 §12.1-12.2 for grant accounts: when the grantee rotates (a kick inside
// C), only C's grant account on P changes generation. The old grant is
// demoted to stale at once, with no grace period: a sync connection held
// on it is closed, it may no longer carry, and the new grant works. Here
// the realm service hands the trees over itself.
func TestGranteeRotationDemotesItsGrantOnTheParent(t *testing.T) {
	tree := realmtest.New(t, realmtest.At(time.Now().UTC()))
	p := tree.Realm("P", 1)
	c := tree.Realm("C", 2, realmtest.Parent(p))
	node := tree.NodeConfig("p1")
	cfg := node.Config
	cfg.Revision = 1
	address := reserveAddress(t)
	cfg.Inbounds[0].Listen = address
	tag := configstore.InboundRuntimeTag(cfg.Inbounds[0])
	inboundID := configstore.EffectiveInboundID(cfg.Inbounds[0])
	target := realmkey.InboundTarget{Node: node.NodeID, InboundID: inboundID, Protocol: realmkey.ProtocolVLESS}

	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		principal, ok := conn.Principal()
		if !ok {
			return nil
		}
		if _, err := conn.Write([]byte(conn.Handle() + " " + string(principal.Class) + "\n")); err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, conn)
		return nil
	})
	apply := func(generation uint64) {
		t.Helper()
		ring := tree.KeyRing("p1")
		nodeRealms := &xrayconfig.NodeRealms{Node: node.NodeID, Keys: ring, Realms: []realm.RealmID{node.Realm}, Trees: []realm.TreeSnapshot{tree.Snapshot("p1")}}
		if err := plane.ApplyRealms(context.Background(), cfg, nodeRealms, &xrayconfig.RouteRealms{Self: node.NodeID, Keys: ring}, generation); err != nil {
			t.Fatalf("ApplyRealms %d: %v", generation, err)
		}
	}
	apply(1)
	oldGrant, ok := tree.KeyRing("c2").Grant(node.Realm, c.ID)
	if !ok {
		t.Fatal("c2 holds no grant from P")
	}
	oldAccount, oldHandle := grantAccount(t, oldGrant, target)
	held := dialService(t, address, oldAccount, "sync.xtier.invalid")
	_ = held.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(held)
	if line, err := reader.ReadString('\n'); err != nil || line != oldHandle+" "+string(realm.ClassGrant)+"\n" {
		t.Fatalf("held grant connection = %q, %v", line, err)
	}

	tree.Kick("c1", "c2")
	apply(2)
	if _, err := reader.ReadString('\n'); err == nil {
		t.Fatal("the held grant connection survived the grantee's rotation")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the held grant connection was not closed by the grantee's rotation")
	}
	if principal, ok := plane.routes.Load().nodePrincipal(tag, oldHandle); !ok || principal.Class != realm.ClassStale || principal.Grantee != c.ID {
		t.Fatalf("old grant after the rotation = %+v, %v; want stale", principal, ok)
	}
	if err := refusedCarrierOn(plane, tag, oldHandle); err == nil {
		t.Fatal("the old grant still carries after the rotation")
	}
	newGrant, ok := tree.KeyRing("c1").Grant(node.Realm, c.ID)
	if !ok || newGrant.GranteeEpoch() != c.Epoch() {
		t.Fatal("c1 holds no grant for C's new epoch")
	}
	newAccount, newHandle := grantAccount(t, newGrant, target)
	if line, err := dialRealmChannel(t, address, newAccount, xraybridge.SyncTarget); err != nil || line != newHandle+" "+string(realm.ClassGrant) {
		t.Fatalf("new grant on the sync service = %q, %v", line, err)
	}
	if principal, ok := plane.routes.Load().nodePrincipal(tag, newHandle); !ok || principal.Epoch != p.Epoch() {
		t.Fatalf("new grant principal = %+v, %v; P's own epoch must not move", principal, ok)
	}
}
