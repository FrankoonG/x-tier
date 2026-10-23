package dataplane

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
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

// derivedVLESSAccount derives, independently of the compiler, the VLESS
// account and handle of the node inbound for the key at position index of
// the ring's epochs of id (0 is the current epoch).
func derivedVLESSAccount(t *testing.T, ring *realmkey.KeyRing, id realm.RealmID, node identity.NodeID, inboundID string, index int) (account, handle string) {
	t.Helper()
	epochs := ring.Epochs(id)
	if len(epochs) <= index {
		t.Fatalf("keyring holds %d epochs of the realm, want more than %d", len(epochs), index)
	}
	held := epochs[index]
	root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: inboundID, Protocol: realmkey.ProtocolVLESS})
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

// dialRealmChannel dials target through the node listener at address with
// the VLESS account id and returns the first line the realm handler wrote,
// or an error when nothing came back (Xray refused the account, or the data
// plane refused the principal or service).
func dialRealmChannel(t *testing.T, address, id, target string) (string, error) {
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
	defer client.Close()
	targetHost, targetPort, _ := net.SplitHostPort(target)
	portNumber, _ := strconv.Atoi(targetPort)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress(targetHost), xnet.Port(portNumber)))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	// VLESS sends its request header with the first payload.
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(line, "\n"), nil
}

func nodeListener(t *testing.T, plane *Plane, tag string) ListenerStatus {
	t.Helper()
	for _, listener := range plane.Status().Listeners {
		if listener.Tag == tag {
			return listener
		}
	}
	t.Fatalf("listener %s missing from status: %+v", tag, plane.Status().Listeners)
	return ListenerStatus{}
}

// The integration of 14 WP2.4 and WP2.6 on the real data plane: a node
// inbound waits for a realm until ApplyRealms delivers one, then binds with
// exactly the accounts derived for this node, and Xray authenticates them on
// the realm channel. A rotation is a new realm generation applied at the
// same configuration revision: the new account is accepted and the old one
// is demoted to stale, which the control service refuses.
func TestApplyRealmsBindsNodeInboundsAndFollowsRotation(t *testing.T) {
	tree := realmtest.New(t, realmtest.At(time.Now().UTC()))
	tree.Realm("P", 2)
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
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		principal, ok := conn.Principal()
		if !ok {
			return nil
		}
		_, err := conn.Write([]byte(conn.Handle() + " " + string(principal.Class) + "\n"))
		return err
	})
	if state := nodeListener(t, plane, tag).State; state != ListenerWaitingForRealm {
		t.Fatalf("node listener before any realm = %s, want %s", state, ListenerWaitingForRealm)
	}

	// The live keyring of the realm store, as realmsync hands it over.
	ring := node.Store.KeyRing()
	inputs := func() (*xrayconfig.NodeRealms, *xrayconfig.RouteRealms, uint64) {
		return &xrayconfig.NodeRealms{Node: node.NodeID, Keys: ring, Realms: []realm.RealmID{node.Realm}},
			&xrayconfig.RouteRealms{Self: node.NodeID, Keys: ring},
			node.Store.KeyGeneration()
	}
	nodeRealms, routeRealms, generation := inputs()
	if err := plane.ApplyRealms(context.Background(), cfg, nodeRealms, routeRealms, generation); err != nil {
		t.Fatalf("ApplyRealms: %v", err)
	}
	if listener := nodeListener(t, plane, tag); listener.State != "bound" || listener.Listen != address {
		t.Fatalf("node listener after the realm = %+v, want bound at %s", listener, address)
	}
	account1, handle1 := derivedVLESSAccount(t, ring, node.Realm, node.NodeID, inboundID, 0)
	if got := plane.current.NodeInbounds[tag].Accounts; !slices.Equal(got, []string{handle1}) {
		t.Fatalf("compiled accounts = %v, want the derived %s", got, handle1)
	}
	if principal, ok := plane.routes.Load().nodePrincipal(tag, handle1); !ok || principal.Class != realm.ClassRealm || principal.Realm != node.Realm {
		t.Fatalf("derived handle resolves to %+v, %v", principal, ok)
	}
	if line, err := dialRealmChannel(t, address, account1, xraybridge.ControlTarget); err != nil || line != handle1+" "+string(realm.ClassRealm) {
		t.Fatalf("derived account on the control service = %q, %v", line, err)
	}
	foreign, _ := derivedVLESSAccount(t, ring, node.Realm, tree.Node("p2").ID, inboundID, 0)
	if line, err := dialRealmChannel(t, address, foreign, xraybridge.ControlTarget); err == nil {
		t.Fatalf("an account derived for another node was accepted: %q", line)
	}

	// The same generation at the same revision changes nothing.
	applied := plane.current
	if err := plane.ApplyRealms(context.Background(), cfg, nodeRealms, routeRealms, generation); err != nil {
		t.Fatal(err)
	}
	if plane.current != applied {
		t.Fatal("an unchanged realm generation was compiled again")
	}
	// A plain Apply of a new revision keeps the applied realm inputs.
	cfg.Revision = 2
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if state := nodeListener(t, plane, tag).State; state != "bound" {
		t.Fatalf("node listener after a plain Apply = %s, want bound", state)
	}

	tree.Rotate("p1")
	nodeRealms, routeRealms, rotated := inputs()
	if rotated == generation {
		t.Fatal("the rotation did not move the realm generation")
	}
	if err := plane.ApplyRealms(context.Background(), cfg, nodeRealms, routeRealms, rotated); err != nil {
		t.Fatalf("ApplyRealms after the rotation: %v", err)
	}
	account2, handle2 := derivedVLESSAccount(t, ring, node.Realm, node.NodeID, inboundID, 0)
	if account2 == account1 || handle2 == handle1 {
		t.Fatal("the rotation did not change the derived account")
	}
	got := slices.Clone(plane.current.NodeInbounds[tag].Accounts)
	want := []string{handle1, handle2}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("compiled accounts after the rotation = %v, want %v", got, want)
	}
	if line, err := dialRealmChannel(t, address, account2, xraybridge.ControlTarget); err != nil || line != handle2+" "+string(realm.ClassRealm) {
		t.Fatalf("new account on the control service = %q, %v", line, err)
	}
	if principal, ok := plane.routes.Load().nodePrincipal(tag, handle1); !ok || principal.Class != realm.ClassStale {
		t.Fatalf("old handle after the rotation = %+v, %v; want stale", principal, ok)
	}
	if line, err := dialRealmChannel(t, address, account1, xraybridge.ControlTarget); err == nil {
		t.Fatalf("the old account reached the control service after the rotation: %q", line)
	}
	if err := refusedCarrierOn(plane, tag, handle1); err == nil {
		t.Fatal("the old account was admitted as a carrier after the rotation")
	}
}

// refusedCarrierOn is refusedCarrier for a node inbound other than the
// historical node-vless listener.
func refusedCarrierOn(plane *Plane, tag, handle string) error {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return plane.Handoff(ctx, xraybridge.CarrierRequest{InboundTag: tag, AuthenticatedUser: handle, Source: testSource}, left)
}
