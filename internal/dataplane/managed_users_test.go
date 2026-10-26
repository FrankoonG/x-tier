package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"golang.org/x/net/proxy"
)

func managedPlaneFixture(t *testing.T) (*Plane, *statestore.Store, configstore.Config) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := configstore.DefaultConfig()
	cfg.Inbounds = []configstore.InboundConfig{{ID: "users", Protocol: "socks", Purpose: "user", Listen: reserveAddress(t), Enabled: true, ManagedUsers: true, Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"password","udp":false}`)}}}
	cfg.Users = map[string]configstore.User{"alice": {Version: 1, ID: "alice", Username: "alice-login", Enabled: true, InboundIDs: []string{"users"}, TrafficLimitBytes: 1 << 20, MaxSessions: 1, Credentials: map[string]configstore.UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-managed-user-password"}}}}
	plane, err := StartWithCertificates(context.Background(), cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	return plane, store, cfg
}
func managedDial(t *testing.T, cfg configstore.Config, target string) (net.Conn, error) {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", cfg.Inbounds[0].Listen, &proxy.Auth{User: "alice-login", Password: cfg.Users["alice"].Credentials["socks"].Secret}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	return dialer.Dial("tcp", target)
}
func managedFlowRefused(t *testing.T, cfg configstore.Config, target string) {
	t.Helper()
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	payload := []byte("must-not-echo")
	if _, err = conn.Write(payload); err != nil {
		return
	}
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, got); err == nil && bytes.Equal(payload, got) {
		t.Fatal("denied application flow reached origin")
	}
}
func TestManagedUserActualAccountMeteringLimitAndKick(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	target := startEchoOrigin(t)
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	payload := bytes.Repeat([]byte("user-flow"), 64)
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal(err)
	}
	views := plane.UserUsage("alice")
	deadline := time.Now().Add(time.Second)
	for len(views) == 1 && views[0].ReservedBytes != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		views = plane.UserUsage("alice")
	}
	if len(views) != 1 || views[0].UploadBytes != uint64(len(payload)) || views[0].DownloadBytes != uint64(len(payload)) {
		t.Fatal("user payload not metered", views)
	}
	managedFlowRefused(t, cfg, target)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err = plane.KickUserSessions(ctx, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if sessions := plane.UserSessions("alice"); len(sessions) != 0 {
		t.Fatal("kick returned before session joined", sessions)
	}
	_ = conn.SetDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = conn.Write([]byte("closed"))
	if _, err = conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("kicked session remained usable")
	}
}
func TestNativeRuleBlocksAndUnrelatedRevisionDoesNotRestartManagedListener(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	target := startEchoOrigin(t)
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("before unrelated update"))
	cfg.Revision++
	cfg.Node.DisplayName = "changed-only-label"
	if err = plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	assertConnEcho(t, conn, []byte("same live user connection"))
	cfg.Revision++
	cfg.Rules = map[string]configstore.RoutingRule{"blocked": {Version: 1, ID: "blocked", Name: "Block user", Enabled: true, Priority: 1, Type: "all", Users: []string{"alice"}, Action: "block"}}
	if err = plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	managedFlowRefused(t, cfg, target)
}

// TestPublicationDuringFlowDecisionDoesNotDropTheFlow: a route publication
// waits for the read lock of a flow that is deciding its route and lands
// while the flow matches the rules without the lock. A reload that does not
// concern the flow's listener or user (soak/mixed-2h: a new transit
// realisation) must not deny it; a reload that does still denies it.
func TestPublicationDuringFlowDecisionDoesNotDropTheFlow(t *testing.T) {
	plane, _, cfg := managedPlaneFixture(t)
	target := startEchoOrigin(t)
	var published atomic.Int32
	plane.flowDecided = func() {
		if published.Add(1) != 1 {
			return
		}
		cfg.Revision++
		cfg.Node.DisplayName = "published-during-decision"
		if err := plane.Apply(context.Background(), cfg); err != nil {
			t.Error(err)
		}
	}
	before := plane.routes.Load()
	conn, err := managedDial(t, cfg, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertConnEcho(t, conn, []byte("flow admitted across a publication"))
	if published.Load() < 2 || plane.routes.Load() == before {
		t.Fatalf("no publication landed during the decision: decisions=%d", published.Load())
	}

	// The same seam with a reload that blocks the user: denied.
	published.Store(0)
	plane.flowDecided = func() {
		if published.Add(1) != 1 {
			return
		}
		cfg.Revision++
		cfg.Rules = map[string]configstore.RoutingRule{"blocked": {Version: 1, ID: "blocked", Name: "Block user", Enabled: true, Priority: 1, Type: "all", Users: []string{"alice"}, Action: "block"}}
		if err := plane.Apply(context.Background(), cfg); err != nil {
			t.Error(err)
		}
	}
	managedFlowRefused(t, cfg, target)
}
