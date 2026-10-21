package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookruntime"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	xnet "github.com/xtls/xray-core/common/net"
)

type circuitEndpoint struct {
	store        *statestore.Store
	root         *identity.Identity
	books        *bookstore.Manager
	cfg          configstore.Config
	plane        *Plane
	bookRevision int64
	address      string
}
type circuitFixture struct {
	a, b, c *circuitEndpoint
	book    string
	path    configstore.RoutePath
}

func circuitEndpointForTest(t *testing.T) *circuitEndpoint {
	t.Helper()
	store, root, books := secureIntegrationStore(t)
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	return &circuitEndpoint{store: store, root: root, books: books, cfg: cfg, address: reserveAddress(t)}
}
func circuitGrant(t *testing.T, f *circuitFixture, id string, subject, target identity.NodeID, action membership.Action, resources []string, lifetime int64) {
	t.Helper()
	scope := membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{target}, Resources: resources, Operations: []membership.Operation{}}
	if action == membership.Admit {
		scope.Targets = []identity.NodeID{}
		scope.Resources = []string{}
		// The scope must list subjects in order; random node IDs sort either way.
		scope.AdmitSubjects = []identity.NodeID{f.a.root.NodeID(), f.b.root.NodeID()}
		slices.Sort(scope.AdmitSubjects)
		scope.Groups = []string{"members"}
	}
	draft := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: id, ID: id, Issuer: f.c.root.NodeID(), Subject: subject, Action: action, Scope: scope, PolicyEpoch: 1}
	wire, _ := json.Marshal(draft)
	result, err := f.c.books.PublishGovernance(context.Background(), f.c.bookRevision, f.book, addressbook.CapabilityGrant, wire, lifetime, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.c.bookRevision = result.AfterRevision
}
func circuitCheckpoint(t *testing.T, f *circuitFixture) {
	t.Helper()
	result, err := f.c.books.PublishGovernance(context.Background(), f.c.bookRevision, f.book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.c.bookRevision = result.AfterRevision
}

func circuitEnroll(t *testing.T, f *circuitFixture, member *circuitEndpoint) {
	t.Helper()
	ctx := context.Background()
	proof, err := f.c.books.ExportInitialCheckpointProof(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	proofWire, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	join, err := member.books.PrepareOperationalJoin(ctx, 0, f.book, "members", proofWire, bookstore.Profile{DisplayName: "Circuit member"}, 120, 600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	joinWire, _ := base64.RawURLEncoding.DecodeString(join.Request.WireBase64URL)
	invite, err := f.c.books.IssueInvite(ctx, f.c.bookRevision, f.book, bookstore.InviteIssueOptions{JoinWire: joinWire, IntendedNode: member.root.NodeID(), HelperInbound: "bootstrap-circuit", ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("circuit integration fixture")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	inviteWire, _ := base64.RawURLEncoding.DecodeString(invite.View.InviteWireBase64URL)
	limits := bootstrapauth.Limits{MaxSessions: 2, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}
	server, err := bookruntime.New(ctx, f.c.store, bookruntime.Options{BookID: f.book, InboundID: "bootstrap-circuit", Listen: reserveAddress(t), Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(ctx)
	client, err := bookruntime.New(ctx, member.store, bookruntime.Options{Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	result, err := client.RunClient(ctx, join.Request.RequestID, proofWire, inviteWire, server.Status().Addr, "bootstrap-circuit")
	if err != nil || result.State != "joined" {
		t.Fatal("actual operational admission failed", result.State, err)
	}
	if err := server.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for _, e := range []*circuitEndpoint{f.c, member} {
		view, err := e.books.List(ctx, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		e.bookRevision = view.Revision
	}
}
func circuitSync(t *testing.T, f *circuitFixture, e *circuitEndpoint) {
	t.Helper()
	bundle, err := f.c.books.ExportGovernance(context.Background(), f.book)
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.books.ApplyControlBundle(context.Background(), e.bookRevision, f.book, bundle, time.Now().UTC(), false)
	if err != nil {
		t.Fatal("circuit control consistency failed", err)
	}
	e.bookRevision = result.AfterRevision
}
func circuitStart(t *testing.T, e *circuitEndpoint) {
	t.Helper()
	e.cfg.Revision++
	if err := configstore.SaveStore(e.store, e.cfg); err != nil {
		t.Fatal(err)
	}
	plane, err := StartWithCertificates(context.Background(), e.cfg, e.store)
	if err != nil {
		t.Fatal(err)
	}
	e.plane = plane
	t.Cleanup(func() { closePlane(t, plane) })
}
func circuitProfile(id, uuid string) configstore.XrayProfile {
	p := vlessProfile(id)
	p.VLESS.UUID = uuid
	return p
}
func circuitSecurity(f *circuitFixture, name, inbound, remote, runtime string, relay bool) configstore.NodeSecurityBinding {
	return configstore.NodeSecurityBinding{Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: f.book, PeerName: name, LocalInboundID: inbound, RemoteInboundID: remote, ExpectedRuntimeInstanceID: runtime, Enabled: true, AllowRelay: relay}
}
func circuitPublishPresence(t *testing.T, f *circuitFixture, e *circuitEndpoint, id string, services []string) {
	t.Helper()
	ctx := context.Background()
	status := e.plane.Status()
	if err := e.plane.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	result, err := e.books.PublishPresence(ctx, e.bookRevision, f.book, bookstore.Presence{Version: 1, NodeID: e.root.NodeID(), RuntimeInstanceID: status.Rendr.InstanceID, Inbounds: []bookstore.PresenceInbound{{ID: id, Protocol: "vless", Locator: e.address, Services: services, Stream: true, Packet: status.Rendr.PacketSupported}}}, 120, time.Now().UTC(), false)
	resumeErr := e.plane.ResumeBookSecurity(ctx)
	if err != nil || resumeErr != nil {
		t.Fatal("runtime Presence publication", err, resumeErr)
	}
	e.bookRevision = result.AfterRevision
}

func newCircuitFixture(t *testing.T, strategy route.Strategy, group bool) *circuitFixture {
	t.Helper()
	ctx := context.Background()
	f := &circuitFixture{a: circuitEndpointForTest(t), b: circuitEndpointForTest(t), c: circuitEndpointForTest(t)}
	created, err := f.c.books.Create(ctx, 0, bookstore.CreateOptions{Name: "Actual A B C", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Terminal C"}}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.book = created.BookID
	initialized, err := f.c.books.InitGovernance(ctx, created.AfterRevision, f.book, secureIntegrationGovernance(), time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.c.bookRevision = initialized.AfterRevision
	circuitGrant(t, f, "admit-circuit", f.c.root.NodeID(), f.c.root.NodeID(), membership.Admit, nil, 300)
	circuitGrant(t, f, "bootstrap-circuit", f.c.root.NodeID(), f.c.root.NodeID(), membership.BootstrapAction, []string{"bootstrap-circuit"}, 300)
	circuitCheckpoint(t, f)
	circuitEnroll(t, f, f.a)
	circuitEnroll(t, f, f.b)
	// Explicitly renew each admitted membership before the larger fixture. No
	// historical initial-join result is replayed to extend acceptance leases.
	export, err := f.c.books.ExportGovernance(ctx, f.book)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range export.Records {
		if record.Kind != addressbook.MembershipGrant {
			continue
		}
		wire, _ := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		var env struct {
			Payload membership.MembershipGrant `json:"canonical_payload"`
		}
		if json.Unmarshal(wire, &env) != nil {
			t.Fatal("membership fixture wire")
		}
		renewed, err := f.c.books.RenewMembership(ctx, f.c.bookRevision, f.book, env.Payload.Subject.NodeID, env.Payload.ID, 240, time.Now().UTC(), false)
		if err != nil {
			t.Fatal(err)
		}
		f.c.bookRevision = renewed.AfterRevision
	}
	for _, member := range []*circuitEndpoint{f.a, f.b} {
		circuitSync(t, f, member)
		renewed, err := member.books.RenewAdmission(ctx, member.bookRevision, f.book, time.Now().UTC(), false)
		if err != nil {
			t.Fatal(err)
		}
		member.bookRevision = renewed.AfterRevision
	}
	circuitGrant(t, f, "relay-a-b", f.a.root.NodeID(), f.b.root.NodeID(), membership.Relay, []string{"b-main"}, 120)
	circuitGrant(t, f, "relay-b-c", f.b.root.NodeID(), f.c.root.NodeID(), membership.Relay, []string{"c-main"}, 120)
	circuitGrant(t, f, "egress-a-c", f.a.root.NodeID(), f.c.root.NodeID(), membership.UserEgress, []string{"c-main"}, 120)
	circuitCheckpoint(t, f)
	for _, member := range []*circuitEndpoint{f.a, f.b} {
		circuitSync(t, f, member)
	}
	uuidAB, uuidBC, uuidAC := "9a76013c-f722-4c82-a62c-c27e70edb101", "9a76013c-f722-4c82-a62c-c27e70edb102", "9a76013c-f722-4c82-a62c-c27e70edb103"
	f.c.cfg.XrayProfiles = map[string]configstore.XrayProfile{"from-b": circuitProfile("from-b", uuidBC)}
	f.c.cfg.Peers = []configstore.PeerConfig{{Name: "B", NodeID: f.b.root.NodeID().String(), Direction: route.DirectionInbound, XrayProfileID: "from-b", Enabled: true, RendrCapable: true}}
	f.c.cfg.NodeInbound = []configstore.InboundConfig{{ID: "c-main", Protocol: "vless", Purpose: "node", Listen: f.c.address, Enabled: true}}
	f.c.cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"from-b": circuitSecurity(f, "B", "c-main", "", "", false)}
	if group {
		f.c.cfg.XrayProfiles["from-a"] = circuitProfile("from-a", uuidAC)
		f.c.cfg.Peers = append(f.c.cfg.Peers, configstore.PeerConfig{Name: "A", NodeID: f.a.root.NodeID().String(), Direction: route.DirectionInbound, XrayProfileID: "from-a", Enabled: true, RendrCapable: true})
		f.c.cfg.NodeSecurity["from-a"] = circuitSecurity(f, "A", "c-main", "", "", false)
	}
	for _, network := range []string{"tcp", "udp"} {
		if err := configstore.PutNodeEgressGrant(f.c.cfg.NodeEgressGrants, configstore.NodeEgressGrant{BookID: f.book, SourceNodeID: f.a.root.NodeID().String(), Network: network, AllowCIDRs: []string{"0.0.0.0/0"}, AllowPrivateCIDRs: []string{"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"}, AllowPorts: []configstore.EgressPortRange{{From: 1, To: 65535}}}); err != nil {
			t.Fatal(err)
		}
	}
	circuitStart(t, f.c)
	circuitPublishPresence(t, f, f.c, "c-main", []string{"rendr"})
	cRuntime := f.c.plane.Status().Rendr.InstanceID
	f.b.cfg.XrayProfiles = map[string]configstore.XrayProfile{"from-a": circuitProfile("from-a", uuidAB), "to-c": circuitProfile("to-c", uuidBC)}
	f.b.cfg.Peers = []configstore.PeerConfig{{Name: "A", NodeID: f.a.root.NodeID().String(), Direction: route.DirectionInbound, XrayProfileID: "from-a", Enabled: true, RendrCapable: true}, {Name: "C", NodeID: f.c.root.NodeID().String(), Direction: route.DirectionOutbound, GatewayAddr: f.c.address, XrayProfileID: "to-c", Enabled: true, RendrCapable: true}}
	f.b.cfg.NodeInbound = []configstore.InboundConfig{{ID: "b-main", Protocol: "vless", Purpose: "node", Listen: f.b.address, Enabled: true}}
	f.b.cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"from-a": circuitSecurity(f, "A", "b-main", "", "", true), "to-c": circuitSecurity(f, "C", "", "c-main", cRuntime, false)}
	for _, member := range []*circuitEndpoint{f.a, f.b} {
		directory, err := f.c.books.ExportDirectory(ctx, f.book, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		applied, err := member.books.ApplyDirectory(ctx, member.bookRevision, f.book, directory, time.Now().UTC(), false)
		if err != nil {
			t.Fatal(err)
		}
		member.bookRevision = applied.AfterRevision
	}
	circuitStart(t, f.b)
	circuitPublishPresence(t, f, f.b, "b-main", []string{"relay"})
	bDirectory, err := f.b.books.ExportDirectory(ctx, f.book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	applied, err := f.a.books.ApplyDirectory(ctx, f.a.bookRevision, f.book, bDirectory, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.a.bookRevision = applied.AfterRevision
	f.a.cfg.XrayProfiles = map[string]configstore.XrayProfile{"to-b": circuitProfile("to-b", uuidAB), "user": {ID: "user", Kind: "socks", SOCKS: &configstore.SOCKSProfile{Username: "circuit", Password: "circuit-secret"}}}
	f.a.cfg.Peers = []configstore.PeerConfig{{Name: "B", NodeID: f.b.root.NodeID().String(), Direction: route.DirectionOutbound, GatewayAddr: f.b.address, XrayProfileID: "to-b", Enabled: true, RendrCapable: true}}
	f.a.cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"to-b": circuitSecurity(f, "B", "", "b-main", f.b.plane.Status().Rendr.InstanceID, false)}
	f.path = configstore.RoutePath{ID: "via-b", ExpectedRuntime: cRuntime, Hops: []configstore.RouteHop{{NodeID: f.b.root.NodeID().String(), InboundID: "b-main", Locator: f.b.address}, {NodeID: f.c.root.NodeID().String(), InboundID: "c-main", Locator: f.c.address}}}
	paths := []configstore.RoutePath{f.path}
	if group {
		f.a.cfg.XrayProfiles["to-c"] = circuitProfile("to-c", uuidAC)
		f.a.cfg.Peers = append(f.a.cfg.Peers, configstore.PeerConfig{Name: "C", NodeID: f.c.root.NodeID().String(), Direction: route.DirectionOutbound, GatewayAddr: f.c.address, XrayProfileID: "to-c", Enabled: true, RendrCapable: true})
		f.a.cfg.NodeSecurity["to-c"] = circuitSecurity(f, "C", "", "c-main", cRuntime, false)
		paths = append(paths, configstore.RoutePath{ID: "direct", ExpectedRuntime: cRuntime, Hops: []configstore.RouteHop{{NodeID: f.c.root.NodeID().String(), InboundID: "c-main", Locator: f.c.address}}})
	}
	intent := configstore.RouteIntent{Version: configstore.RouteIntentPathsVersion, ID: "circuit", Name: "Actual ordered lanes", Enabled: true, TerminalNodeID: f.c.root.NodeID().String(), Networks: []string{"tcp", "udp"}, Strategy: strategy, Paths: paths}
	if strategy == route.StrategyPeak {
		intent.PeakTargets = []string{"direct"}
	}
	f.a.cfg.RouteIntents = map[string]configstore.RouteIntent{"circuit": intent}
	f.a.cfg.NodeInbound = []configstore.InboundConfig{{Kind: "socks", Purpose: "user", Listen: f.a.address, Enabled: true, XrayProfileID: "user", RouteIntentID: "circuit"}}
	circuitStart(t, f.a)
	return f
}

func circuitRequest(t *testing.T, address, network string) xraybridge.UserRequest {
	t.Helper()
	target, err := xnet.ParseDestination(network + ":" + address)
	if err != nil {
		t.Fatal(err)
	}
	return xraybridge.UserRequest{InboundTag: xrayconfig.UserSOCKSTag, Target: target}
}
func circuitTCPOrigin(t *testing.T) (string, *atomic.Int64, <-chan struct{}) {
	t.Helper()
	// Egress hard-denies loopback, so origins listen on the host's own address.
	listener, _ := listenTestOrigin(t)
	t.Cleanup(func() { _ = listener.Close() })
	count := &atomic.Int64{}
	closed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(closed)
			return
		}
		count.Add(1)
		defer close(closed)
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	return listener.Addr().String(), count, closed
}
func exchangeCircuitTCP(t *testing.T, ctx context.Context, f *circuitFixture, address string) net.Conn {
	t.Helper()
	conn, err := f.a.plane.Dial(ctx, circuitRequest(t, address, "tcp"))
	if err != nil {
		t.Fatal("actual circuit TCP dial", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	payload := bytes.Repeat([]byte("A-origin/B-relay/C-terminal/"), 512)
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		_ = conn.Close()
		t.Fatal("circuit TCP bytes diverged", err)
	}
	return conn
}
func exchangeCircuitUDP(t *testing.T, ctx context.Context, f *circuitFixture) {
	t.Helper()
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(testOriginIPv4(t))})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		n, peer, err := origin.ReadFromUDP(buffer)
		if err == nil {
			_, _ = origin.WriteToUDP(buffer[:n], peer)
		}
	}()
	packet, err := f.a.plane.DialPacket(ctx, circuitRequest(t, origin.LocalAddr().String(), "udp"))
	if err != nil {
		t.Fatal("actual circuit UDP dial", err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(4 * time.Second))
	payload := []byte("packet A to C through B")
	if _, err := packet.WriteTo(payload, nil); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 256)
	n, _, err := packet.ReadFrom(reply)
	if err != nil || !bytes.Equal(reply[:n], payload) {
		t.Fatal("circuit UDP bytes diverged", err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("UDP origin did not join", ctx.Err())
	}
}

func TestActualThreeNodeCircuitTCPUDPAndCapabilityRevocation(t *testing.T) {
	f := newCircuitFixture(t, route.StrategySelector, false)
	for _, peer := range f.a.cfg.Peers {
		if peer.NodeID == f.c.root.NodeID().String() {
			t.Fatal("relay fixture secretly added an A-C peer")
		}
	}
	for _, peer := range f.c.cfg.Peers {
		if peer.NodeID == f.a.root.NodeID().String() {
			t.Fatal("terminal origin permission was modeled as a fake A-C carrier")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	origin, count, closed := circuitTCPOrigin(t)
	conn := exchangeCircuitTCP(t, ctx, f, origin)
	defer conn.Close()
	exchangeCircuitUDP(t, ctx, f)
	if status := f.b.plane.Status(); status.Rendr.TotalAccepted != 0 || status.EgressAuthorizationSources != 0 || status.EgressAuthorizationDenials != 0 {
		t.Fatal("intermediate B consumed a Rendr business flow or executed egress", status.Rendr.TotalAccepted, status.EgressAuthorizationSources, status.EgressAuthorizationDenials)
	}
	if err := f.c.plane.PauseBookSecurity(ctx); err != nil {
		t.Fatal("revocation barrier did not join actual C egress", err)
	}
	revocation := membership.Revocation{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: membership.GovernanceRevocations, Issuer: f.c.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: f.c.root.NodeID(), ID: "egress-a-c"}, Emergency: true}}}
	wire, _ := json.Marshal(revocation)
	result, err := f.c.books.PublishGovernance(ctx, f.c.bookRevision, f.book, addressbook.Revocation, wire, 120, time.Now().UTC(), false)
	if err != nil {
		_ = f.c.plane.ResumeBookSecurity(ctx)
		t.Fatal(err)
	}
	f.c.bookRevision = result.AfterRevision
	if err := f.c.plane.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("book withdrawal left physical egress alive", ctx.Err())
	}
	if next, err := f.a.plane.Dial(ctx, circuitRequest(t, origin, "tcp")); err == nil {
		_ = next.Close()
		t.Fatal("origin's older capability bypassed terminal's current revocation")
	}
	if count.Load() != 1 {
		t.Fatal("revoked terminal opened another physical egress")
	}
}

func TestActualGroupedRelayAndDirectLanesShareTerminalRuntime(t *testing.T) {
	for _, strategy := range []route.Strategy{route.StrategySelector, route.StrategyRace, route.StrategyBond, route.StrategyPeak} {
		t.Run(string(strategy), func(t *testing.T) {
			f := newCircuitFixture(t, strategy, true)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			origin, _, _ := circuitTCPOrigin(t)
			conn := exchangeCircuitTCP(t, ctx, f, origin)
			defer conn.Close()
			exchangeCircuitUDP(t, ctx, f)
			status := f.a.plane.DirectRouteStatus("circuit")
			if len(status.PublishedBindings) != 1 || status.PublishedBindings[0].Strategy != string(strategy) || len(status.PublishedBindings[0].Lanes) != 2 {
				t.Fatal("group compiler did not publish both complete paths", status.PublishedBindings)
			}
			for _, lane := range status.PublishedBindings[0].Lanes {
				if lane.Path.ExpectedRuntime != f.c.plane.Status().Rendr.InstanceID {
					t.Fatal("group lane lost actual terminal runtime pin")
				}
			}
			if f.b.plane.Status().Rendr.TotalAccepted != 0 {
				t.Fatal("relay lane terminated payload at intermediate Runtime")
			}
		})
	}
}

func circuitEnvelopeForTest(t *testing.T, f *circuitFixture, mutate func(*circuit.Manifest)) circuit.Envelope {
	t.Helper()
	authority, err := f.a.books.NodeSessionAuthority(context.Background(), f.book)
	if err != nil {
		t.Fatal(err)
	}
	cp, ok := authority.CurrentCheckpoint()
	if !ok {
		t.Fatal("no accepted checkpoint")
	}
	request, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deadline, err := authority.RouteManifestDeadline(now)
	if err != nil {
		t.Fatal(err)
	}
	if shorter := now.Add(10 * time.Second).Truncate(time.Second); shorter.Before(deadline) {
		deadline = shorter
	}
	path := f.path
	path.Hops = slices.Clone(path.Hops)
	lane := f.a.plane.routes.Load().choices["circuit"].Lanes[0]
	m := circuit.Manifest{Version: 1, BookID: f.book, Origin: f.a.root.NodeID(), Path: path, Endpoint: "stream", Service: "rendr", Checkpoint: cp.Digest, Descriptor: lane.DescriptorDigest, RequestID: request.RequestID, Nonce: request.Nonce, IssuedAt: uint64(now.Unix()), Deadline: uint64(deadline.Unix())}
	if mutate != nil {
		mutate(&m)
	}
	// The signer deliberately does not own route schema policy; a malicious
	// authorized origin can sign a loop. The receiving gate must reject it.
	raw, _ := json.Marshal(m)
	canonical, err := addressbook.CanonicalPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := authority.SignRouteManifest(canonical, deadline, now)
	if err != nil {
		t.Fatal(err)
	}
	return circuit.Envelope{Mode: "relay-v1", Index: 0, Manifest: m, Signed: signed}
}

func circuitOpenHop(t *testing.T, ctx context.Context, f *circuitFixture, envelope circuit.Envelope) (*nodesession.Conn, error) {
	t.Helper()
	lane := f.a.plane.routes.Load().choices["circuit"].Lanes[0]
	pin, err := f.a.plane.xray.PinStream(lane.OutboundTag)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = pin.Close() })
	raw, err := pin.Dial(ctx, "127.0.0.1:1")
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	wire, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(wire))), wire...)
	if _, err := raw.Write(frame); err != nil {
		return nil, err
	}
	authority, err := f.a.books.NodeSessionAuthority(ctx, f.book)
	if err != nil {
		return nil, err
	}
	principal, err := xrayconfig.NodeCarrierPrincipal(f.a.root.NodeID().String(), f.a.cfg.XrayProfiles["to-b"])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("xtier/circuit-manifest/v1\x00"), envelope.Signed...))
	owner, err := nodesession.NewOwner(nodesession.Relay, 2)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = owner.Close(cleanup)
	})
	m := envelope.Manifest
	binding := nodesession.ExpectedBinding{BookID: f.book, SourceNodeID: f.a.root.NodeID(), TargetNodeID: f.b.root.NodeID(), InboundID: "b-main", ClaimedNodeID: f.a.root.NodeID(), ClaimedPrincipal: principal, PrincipalClass: "node", Mode: nodesession.Hop, Service: nodesession.Relay, ManifestDigest: hex.EncodeToString(sum[:]), RequestID: m.RequestID, Nonce: m.Nonce}
	cfg, err := authority.Prepare(binding, owner, ctx)
	if err != nil {
		return nil, err
	}
	cfg.RoutedViews = true
	return nodesession.Client(ctx, raw, cfg)
}

func readCircuitReady(conn net.Conn) ([]string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > circuit.MaxWire {
		return nil, circuit.ErrManifest
	}
	wire := make([]byte, length)
	if _, err := io.ReadFull(conn, wire); err != nil {
		return nil, err
	}
	var ready struct {
		Mode string   `json:"mode"`
		Hops []string `json:"actual_hops"`
	}
	if json.Unmarshal(wire, &ready) != nil || ready.Mode != "ready" {
		return nil, circuit.ErrManifest
	}
	return ready.Hops, nil
}

func TestActualCircuitRejectsLoopWrongNextLocatorAndDurableReplay(t *testing.T) {
	f := newCircuitFixture(t, route.StrategySelector, false)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	loop := circuitEnvelopeForTest(t, f, func(m *circuit.Manifest) { m.Path.Hops = append(m.Path.Hops, m.Path.Hops[0]) })
	if conn, err := circuitOpenHop(t, ctx, f, loop); err == nil {
		_ = conn.Close()
		t.Fatal("signed manifest loop reached Hop-ready")
	}
	bait, err := net.Listen("tcp4", net.JoinHostPort(testOriginIPv4(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer bait.Close()
	baitReached := make(chan bool, 1)
	go func() {
		conn, err := bait.Accept()
		if err == nil {
			_ = conn.Close()
			baitReached <- true
		} else {
			baitReached <- false
		}
	}()
	wrong := circuitEnvelopeForTest(t, f, func(m *circuit.Manifest) { m.Path.Hops[1].Locator = bait.Addr().String() })
	conn, err := circuitOpenHop(t, ctx, f, wrong)
	if err == nil {
		_, err = readCircuitReady(conn)
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("origin selected unauthorized nonadjacent target locator")
	}
	_ = bait.Close()
	select {
	case reached := <-baitReached:
		if reached {
			t.Fatal("relay dialed wrong next port before rejecting manifest")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	valid := circuitEnvelopeForTest(t, f, nil)
	conn, err = circuitOpenHop(t, ctx, f, valid)
	if err != nil {
		t.Fatal(err)
	}
	hops, err := readCircuitReady(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if !slices.Equal(hops, []string{f.b.root.NodeID().String(), f.c.root.NodeID().String()}) {
		t.Fatal("circuit-ready lost exact ordered B/C path", hops)
	}
	_ = conn.Close()
	if err := f.b.plane.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.b.plane.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err = circuitOpenHop(t, ctx, f, valid)
	if err == nil {
		_, err = readCircuitReady(conn)
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("recreated generation forgot durably consumed request/nonce")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("replay rejection was only the test timeout")
	}
}
