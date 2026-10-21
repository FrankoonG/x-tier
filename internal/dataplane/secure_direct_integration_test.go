package dataplane

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookruntime"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	xnet "github.com/xtls/xray-core/common/net"
)

func secureIntegrationStore(t *testing.T) (*statestore.Store, *identity.Identity, *bookstore.Manager) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	return store, root, manager
}

func secureIntegrationGovernance() bookstore.GovernanceOptions {
	opts := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 3600, PolicyLifetimeSeconds: 600, CheckpointLifetimeSeconds: 300, GrantLifetimeSeconds: 600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		opts.RevocationSLA[action] = bookstore.GovernanceSLA{Immediate: true}
		opts.ExpirySLA[action] = bookstore.GovernanceSLA{Immediate: true}
	}
	return opts
}

// Establish source membership with the real signed operational bootstrap and
// transfer explicit UserEgress capability. This fixture uses no permissive
// NodeSession authorizer or caller-supplied runtime proof.
func secureDirectPlanes(t *testing.T) (*Plane, *Plane, configstore.Config) {
	t.Helper()
	ctx := context.Background()
	sourceStore, sourceRoot, sourceBooks := secureIntegrationStore(t)
	targetStore, targetRoot, targetBooks := secureIntegrationStore(t)
	carrier := reserveAddress(t)
	sourceCfg := entryConfig(reserveAddress(t), carrier)
	sourceCfg.Node.NodeID, sourceCfg.Node.PublicKey = sourceRoot.NodeID().String(), sourceRoot.Public().PublicKey
	sourceCfg.Peers[0].NodeID = targetRoot.NodeID().String()
	targetCfg := terminalConfig(carrier)
	targetCfg.Node.NodeID, targetCfg.Node.PublicKey = targetRoot.NodeID().String(), targetRoot.Public().PublicKey
	grant := targetCfg.NodeEgressGrants[targetCfg.Peers[0].NodeID]
	targetCfg.Peers[0].NodeID = sourceRoot.NodeID().String()
	targetCfg.NodeEgressGrants = map[string]configstore.NodeEgressGrant{}
	grant.SourceNodeID = sourceRoot.NodeID().String()
	if err := configstore.PutNodeEgressGrant(targetCfg.NodeEgressGrants, grant); err != nil {
		t.Fatal(err)
	}
	grant.Network = "udp"
	if err := configstore.PutNodeEgressGrant(targetCfg.NodeEgressGrants, grant); err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		store *statestore.Store
		cfg   configstore.Config
	}{{sourceStore, sourceCfg}, {targetStore, targetCfg}} {
		if err := configstore.SaveStore(pair.store, pair.cfg); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	created, err := targetBooks.Create(ctx, 0, bookstore.CreateOptions{Name: "Secure direct fixture", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Target"}}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	book := created.BookID
	governance, err := targetBooks.InitGovernance(ctx, created.AfterRevision, book, secureIntegrationGovernance(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []membership.Action{membership.Admit, membership.BootstrapAction} {
		scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}
		if action == membership.Admit {
			scope.AdmitSubjects = []identity.NodeID{sourceRoot.NodeID()}
			scope.Groups = []string{"members"}
		} else {
			scope.Targets = []identity.NodeID{targetRoot.NodeID()}
			scope.Resources = []string{"bootstrap-test"}
		}
		id := "fixture-" + string(action)
		payload := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(book), ResourceID: id, ID: id, Issuer: targetRoot.NodeID(), Subject: targetRoot.NodeID(), Action: action, Scope: scope, PolicyEpoch: 1}
		raw, _ := json.Marshal(payload)
		governance, err = targetBooks.PublishGovernance(ctx, governance.AfterRevision, book, addressbook.CapabilityGrant, raw, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	governance, err = targetBooks.PublishGovernance(ctx, governance.AfterRevision, book, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := targetBooks.ExportInitialCheckpointProof(ctx, book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	proofWire, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	join, err := sourceBooks.PrepareOperationalJoin(ctx, 0, book, "members", proofWire, bookstore.Profile{DisplayName: "Source"}, 120, 600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	joinWire, _ := base64.RawURLEncoding.DecodeString(join.Request.WireBase64URL)
	invite, err := targetBooks.IssueInvite(ctx, governance.AfterRevision, book, bookstore.InviteIssueOptions{JoinWire: joinWire, IntendedNode: sourceRoot.NodeID(), HelperInbound: "bootstrap-test", ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("secure-direct-fixture")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	inviteWire, _ := base64.RawURLEncoding.DecodeString(invite.View.InviteWireBase64URL)
	limits := bootstrapauth.Limits{MaxSessions: 2, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}
	server, err := bookruntime.New(ctx, targetStore, bookruntime.Options{BookID: book, InboundID: "bootstrap-test", Listen: reserveAddress(t), Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(context.Background())
	client, err := bookruntime.New(ctx, sourceStore, bookruntime.Options{Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(context.Background())
	joined, err := client.RunClient(ctx, join.Request.RequestID, proofWire, inviteWire, server.Status().Addr, "bootstrap-test")
	if err != nil || joined.State != "joined" {
		t.Fatal("real operational membership was not installed", joined.State, err)
	}
	if err := server.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
	view, err := targetBooks.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	egress := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(book), ResourceID: "secure-egress", ID: "secure-egress", Issuer: targetRoot.NodeID(), Subject: sourceRoot.NodeID(), Action: membership.UserEgress, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{targetRoot.NodeID()}, Resources: []string{"node-vless"}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	raw, _ := json.Marshal(egress)
	governance, err = targetBooks.PublishGovernance(ctx, view.Revision, book, addressbook.CapabilityGrant, raw, 30, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	governance, err = targetBooks.PublishGovernance(ctx, governance.AfterRevision, book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	control, err := targetBooks.ExportGovernance(ctx, book)
	if err != nil {
		t.Fatal(err)
	}
	local, err := sourceBooks.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceBooks.ApplyControlBundle(ctx, local.Revision, book, control, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	targetCfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"direct-source": {Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: book, PeerName: targetCfg.Peers[0].Name, LocalInboundID: "node-vless", Enabled: true}}
	targetCfg.Revision++
	if err := configstore.SaveStore(targetStore, targetCfg); err != nil {
		t.Fatal(err)
	}
	target, err := StartWithCertificates(ctx, targetCfg, targetStore)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, target) })
	status := target.Status()
	if status.Rendr.InstanceID == "" {
		t.Fatal("target did not expose actual runtime identity")
	}
	if err := target.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = targetBooks.PublishPresence(ctx, governance.AfterRevision, book, bookstore.Presence{Version: 1, NodeID: targetRoot.NodeID(), RuntimeInstanceID: status.Rendr.InstanceID, Inbounds: []bookstore.PresenceInbound{{ID: "node-vless", Protocol: "vless", Locator: carrier, Services: []string{"rendr"}, Stream: true, Packet: status.Rendr.PacketSupported}}}, 30, time.Now().UTC(), false)
	if err != nil {
		_ = target.ResumeBookSecurity(ctx)
		t.Fatal(err)
	}
	if err := target.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	directory, err := targetBooks.ExportDirectory(ctx, book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	local, err = sourceBooks.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceBooks.ApplyDirectory(ctx, local.Revision, book, directory, time.Now().UTC(), false); err != nil {
		t.Fatal(err)
	}
	sourceCfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"direct-target": {Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: book, PeerName: sourceCfg.Peers[0].Name, RemoteInboundID: "node-vless", ExpectedRuntimeInstanceID: status.Rendr.InstanceID, Enabled: true}}
	sourceCfg.Revision++
	if err := configstore.SaveStore(sourceStore, sourceCfg); err != nil {
		t.Fatal(err)
	}
	source, err := StartWithCertificates(ctx, sourceCfg, sourceStore)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, source) })
	return source, target, sourceCfg
}

func TestSecureDirectRealVLESSHopTerminalAndBookRevokeJoinEgress(t *testing.T) {
	source, target, cfg := secureDirectPlanes(t)
	origin, err := net.Listen("tcp4", net.JoinHostPort(testOriginIPv4(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		conn, err := origin.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	destination, err := xnet.ParseDestination("tcp:" + origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := source.Dial(ctx, xraybridge.UserRequest{InboundTag: xrayconfig.UserSOCKSTag, Target: destination})
	if err != nil {
		t.Fatal("real secure direct carrier failed", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	payload := bytes.Repeat([]byte("nested-hop-terminal/"), 256)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("secure direct application bytes diverged", err)
	}
	udpOrigin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(testOriginIPv4(t))})
	if err != nil {
		t.Fatal(err)
	}
	defer udpOrigin.Close()
	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buffer := make([]byte, 2048)
		n, remote, err := udpOrigin.ReadFromUDP(buffer)
		if err == nil {
			_, _ = udpOrigin.WriteToUDP(buffer[:n], remote)
		}
	}()
	udpTarget, err := xnet.ParseDestination("udp:" + udpOrigin.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	packet, err := source.DialPacket(ctx, xraybridge.UserRequest{InboundTag: xrayconfig.UserSOCKSTag, Target: udpTarget})
	if err != nil {
		t.Fatal("real secure packet session failed", err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(3 * time.Second))
	packetPayload := []byte("secure-packet-through-hop-terminal")
	if _, err := packet.WriteTo(packetPayload, nil); err != nil {
		t.Fatal(err)
	}
	packetReply := make([]byte, 256)
	n, _, err := packet.ReadFrom(packetReply)
	if err != nil || !bytes.Equal(packetReply[:n], packetPayload) {
		t.Fatal("secure UDP payload diverged", err)
	}
	select {
	case <-udpDone:
	case <-ctx.Done():
		t.Fatal("UDP fixture did not settle")
	}
	_, security := source.NodeSecurityStatus()
	if len(security) != 1 || security[0].State != "prepared" {
		t.Fatal("actual prepared generation unavailable", security)
	}
	// A lost carrier is allowed to recover, but a book generation withdrawal
	// must close and join the physical egress even while that recovery runs.
	target.revokeAllCarriers()
	if err := target.PauseBookSecurity(ctx); err != nil {
		t.Fatal("book revoke did not join nested sessions and egress", err)
	}
	defer target.ResumeBookSecurity(context.Background())
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("book revoke left actual egress socket alive", ctx.Err())
	}
	if cfg.NodeSecurity["direct-target"].ExpectedRuntimeInstanceID == "" {
		t.Fatal("fixture did not pin actual accepted Presence")
	}
}

func TestSecureDirectWrongRuntimeConfigCannotOverrideAcceptedPresence(t *testing.T) {
	source, _, cfg := secureDirectPlanes(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	policy := cfg.NodeSecurity["direct-target"]
	policy.ExpectedRuntimeInstanceID = strings.Repeat("f", 32)
	if policy.ExpectedRuntimeInstanceID == cfg.NodeSecurity["direct-target"].ExpectedRuntimeInstanceID {
		policy.ExpectedRuntimeInstanceID = strings.Repeat("e", 32)
	}
	cfg.NodeSecurity["direct-target"] = policy
	cfg.Revision++
	store, ok := source.certificates.(*statestore.Store)
	if !ok {
		t.Fatal("fixture lacks protected source store")
	}
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	if err := source.Apply(ctx, cfg); err != nil {
		t.Fatal("unready secure binding should allow control-plane repair", err)
	}
	revision, states := source.NodeSecurityStatus()
	if revision != cfg.Revision || len(states) != 1 || states[0].Reason != "runtime_pin_mismatch" || states[0].DialState != "unavailable" {
		t.Fatal("configured runtime string overrode signed Presence", revision, states)
	}
	origin, err := net.Listen("tcp4", net.JoinHostPort(testOriginIPv4(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	accepted := make(chan bool, 1)
	go func() {
		conn, err := origin.Accept()
		if err == nil {
			_ = conn.Close()
			accepted <- true
		} else {
			accepted <- false
		}
	}()
	target, err := xnet.ParseDestination("tcp:" + origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := source.Dial(ctx, xraybridge.UserRequest{InboundTag: xrayconfig.UserSOCKSTag, Target: target})
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("wrong runtime pin silently fell back to bearer")
	}
	_ = origin.Close()
	select {
	case reached := <-accepted:
		if reached {
			t.Fatal("unverified runtime reached actual egress")
		}
	case <-ctx.Done():
		t.Fatal("origin probe did not join")
	}
}
