package carrierauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookruntime"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
)

type endpoint struct {
	store    *statestore.Store
	root     *identity.Identity
	books    *bookstore.Manager
	cfg      configstore.Config
	revision int64
	inbound  string
}

func newEndpoint(t *testing.T, id string) *endpoint {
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
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	return &endpoint{store: store, root: root, books: manager, cfg: cfg, inbound: id}
}
func governance() bookstore.GovernanceOptions {
	o := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 3600, PolicyLifetimeSeconds: 600, CheckpointLifetimeSeconds: 300, GrantLifetimeSeconds: 600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		o.RevocationSLA[action] = bookstore.GovernanceSLA{Immediate: true}
		o.ExpirySLA[action] = bookstore.GovernanceSLA{Immediate: true}
	}
	return o
}
func publishGrant(t *testing.T, admin *endpoint, book, id string, subject identity.NodeID, action membership.Action, scope membership.Scope) {
	t.Helper()
	draft := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(book), ResourceID: id, ID: id, Issuer: admin.root.NodeID(), Subject: subject, Action: action, Scope: scope, PolicyEpoch: 1}
	wire, _ := json.Marshal(draft)
	lifetime := int64(30)
	if action == membership.Admit || action == membership.BootstrapAction {
		lifetime = 300
	}
	result, err := admin.books.PublishGovernance(context.Background(), admin.revision, book, addressbook.CapabilityGrant, wire, lifetime, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	admin.revision = result.AfterRevision
}
func checkpoint(t *testing.T, admin *endpoint, book string) {
	t.Helper()
	result, err := admin.books.PublishGovernance(context.Background(), admin.revision, book, addressbook.BookCheckpoint, nil, 120, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	admin.revision = result.AfterRevision
}
func scope(target identity.NodeID, resource string) membership.Scope {
	return membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{target}, Resources: []string{resource}, Operations: []membership.Operation{}}
}

func authenticatedEndpoints(t *testing.T) (*endpoint, *endpoint, string) {
	t.Helper()
	a, b := newEndpoint(t, "a-in"), newEndpoint(t, "b-in")
	ctx := context.Background()
	now := time.Now().UTC()
	created, err := a.books.Create(ctx, 0, bookstore.CreateOptions{Name: "Pairwise compilation", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 300, MaxRecordLifetimeSeconds: 600, KeyLifetimeSeconds: 3600, Profile: bookstore.Profile{DisplayName: "Admin A"}}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	book := created.BookID
	started, err := a.books.InitGovernance(ctx, created.AfterRevision, book, governance(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	a.revision = started.AfterRevision
	admitScope := scope(a.root.NodeID(), "bootstrap")
	admitScope.Targets = []identity.NodeID{}
	admitScope.Resources = []string{}
	admitScope.AdmitSubjects = []identity.NodeID{b.root.NodeID()}
	admitScope.Groups = []string{"members"}
	publishGrant(t, a, book, "admit-b", a.root.NodeID(), membership.Admit, admitScope)
	publishGrant(t, a, book, "bootstrap-b", a.root.NodeID(), membership.BootstrapAction, scope(a.root.NodeID(), "bootstrap"))
	checkpoint(t, a, book)
	proof, err := a.books.ExportInitialCheckpointProof(ctx, book, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	proofWire, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	join, err := b.books.PrepareOperationalJoin(ctx, 0, book, "members", proofWire, bookstore.Profile{DisplayName: "Member B"}, 120, 600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	joinWire, _ := base64.RawURLEncoding.DecodeString(join.Request.WireBase64URL)
	invite, err := a.books.IssueInvite(ctx, a.revision, book, bookstore.InviteIssueOptions{JoinWire: joinWire, IntendedNode: b.root.NodeID(), HelperInbound: "bootstrap", ExpiresAt: time.Now().UTC().Add(time.Minute), Bootstrap: []byte("pairwise compiler fixture")}, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	inviteWire, _ := base64.RawURLEncoding.DecodeString(invite.View.InviteWireBase64URL)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	limits := bootstrapauth.Limits{MaxSessions: 2, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}
	server, err := bookruntime.New(ctx, a.store, bookruntime.Options{BookID: book, InboundID: "bootstrap", Listen: address, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(ctx)
	client, err := bookruntime.New(ctx, b.store, bookruntime.Options{Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	joined, err := client.RunClient(ctx, join.Request.RequestID, proofWire, inviteWire, server.Status().Addr, "bootstrap")
	if err != nil || joined.State != "joined" {
		t.Fatal("real signed membership fixture failed", joined.State, err)
	}
	if err := server.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
	view, err := a.books.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	a.revision = view.Revision
	view, err = b.books.List(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	b.revision = view.Revision
	publishGrant(t, a, book, "a-to-b", a.root.NodeID(), membership.UserEgress, scope(b.root.NodeID(), b.inbound))
	publishGrant(t, a, book, "b-to-a", b.root.NodeID(), membership.UserEgress, scope(a.root.NodeID(), a.inbound))
	checkpoint(t, a, book)
	control, err := a.books.ExportGovernance(ctx, book)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := b.books.ApplyControlBundle(ctx, b.revision, book, control, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	b.revision = applied.AfterRevision
	for index, e := range []*endpoint{a, b} {
		result, err := e.books.PublishInbound(ctx, e.revision, book, bookstore.InboundPublication{Inbound: bookstore.PresenceInbound{ID: e.inbound, Protocol: "vless", Locator: []string{"127.0.0.1:25441", "127.0.0.1:25442"}[index], Services: []string{"rendr"}, Stream: true}, Enabled: true, Security: "trusted-private"}, 20, time.Now().UTC(), false)
		if err != nil {
			t.Fatal(err)
		}
		e.revision = result.AfterRevision
	}
	for _, pair := range [][2]*endpoint{{a, b}, {b, a}} {
		bundle, err := pair[0].books.ExportDirectory(ctx, book, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		result, err := pair[1].books.ApplyDirectory(ctx, pair[1].revision, book, bundle, time.Now().UTC(), false)
		if err != nil {
			t.Fatal(err)
		}
		pair[1].revision = result.AfterRevision
	}
	for index, e := range []*endpoint{a, b} {
		peer := b
		if e == b {
			peer = a
		}
		e.cfg.XrayProfiles = map[string]configstore.XrayProfile{"transport": {ID: "transport", Kind: "vless", VLESS: &configstore.VLESSProfile{CredentialMode: "pairwise", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}}
		e.cfg.Peers = []configstore.PeerConfig{{Name: "remote", NodeID: peer.root.NodeID().String(), Direction: route.DirectionBidirectional, GatewayAddr: []string{"127.0.0.1:25442", "127.0.0.1:25441"}[index], XrayProfileID: "transport", Enabled: true, RendrCapable: true}}
		e.cfg.NodeInbound = []configstore.InboundConfig{{ID: e.inbound, Protocol: "vless", Purpose: "node", Listen: []string{"127.0.0.1:25441", "127.0.0.1:25442"}[index], Enabled: true}}
		e.cfg.NodeSecurity = map[string]configstore.NodeSecurityBinding{"pair": {Version: 1, Mode: configstore.NodeSecurityDirectV1, CredentialMode: "pairwise", BookID: book, PeerName: "remote", LocalInboundID: e.inbound, RemoteInboundID: peer.inbound, ExpectedRuntimeInstanceID: strings.Repeat("a", 32), Enabled: true}}
		e.cfg.Revision++
		if err := configstore.SaveStore(e.store, e.cfg); err != nil {
			t.Fatal(err)
		}
	}
	return a, b, book
}

func TestPreparedPairwiseCompilationUsesOppositeDirectionalLeavesAndNoLockedBookReads(t *testing.T) {
	a, b, _ := authenticatedEndpoints(t)
	ctx := context.Background()
	ca, err := carrierauth.Prepare(ctx, a.cfg, a.store)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, err := carrierauth.Prepare(ctx, b.cfg, b.store)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	var aOut, aIn, bOut, bIn string
	consume := func(target *string) func(configstore.XrayProfile) error {
		return func(profile configstore.XrayProfile) error { *target = profile.VLESS.UUID; return nil }
	}
	base := a.cfg.XrayProfiles["transport"]
	if err := ca.WithOutboundProfile(b.root.NodeID().String(), base, consume(&aOut)); err != nil {
		t.Fatal(err)
	}
	if err := ca.WithInboundProfile(configstore.InboundRuntimeTag(a.cfg.NodeInbound[0]), b.root.NodeID().String(), base, consume(&aIn)); err != nil {
		t.Fatal(err)
	}
	if err := cb.WithOutboundProfile(a.root.NodeID().String(), base, consume(&bOut)); err != nil {
		t.Fatal(err)
	}
	if err := cb.WithInboundProfile(configstore.InboundRuntimeTag(b.cfg.NodeInbound[0]), a.root.NodeID().String(), base, consume(&bIn)); err != nil {
		t.Fatal(err)
	}
	if aOut == "" || aOut != bIn || bOut != aIn || aOut == aIn {
		t.Fatal("direction/inbound-specific materialization was mixed")
	}
	if _, err := json.Marshal(ca); !errors.Is(err, carrierauth.ErrPrivate) {
		t.Fatal("prepared private values escaped ordinary JSON", err)
	}
	before, _ := a.store.ReadConfig(1 << 20)
	var compiled xrayconfig.Compiled
	done := make(chan error, 1)
	go func() {
		done <- configstore.WithStoreLock(a.store, func() error {
			var err error
			compiled, err = xrayconfig.CompileWithAuthentication(a.cfg, a.store, ca)
			return err
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("compiler performed recursive private book reads under ConfigLock")
	}
	if compiled.Policy != nil {
		defer compiled.Policy.Close(ctx)
	}
	wire, err := compiled.Outbound.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(wire, []byte(aOut)) || bytes.Contains(wire, []byte(aIn)) {
		t.Fatal("outbound compiler selected wrong directional leaf")
	}
	found := false
	for _, in := range compiled.Inbounds {
		settings, err := in.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if users, ok := settings.(*vlessinbound.Config); ok {
			for _, user := range users.Users {
				account, err := user.Account.GetInstance()
				if err != nil {
					t.Fatal(err)
				}
				if account.(*vless.Account).Id == aIn {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("actual inbound protobuf lost its independently derived receiving account")
	}
	if compiled.AuthDigest == "" || compiled.AuthDigest != ca.Digest() || compiled.AuthDeadline.IsZero() {
		t.Fatal("compiled auth generation has no conservative expiry")
	}
	after, _ := a.store.ReadConfig(1 << 20)
	if !bytes.Equal(before, after) {
		t.Fatal("ephemeral derived credentials rewrote persistent peer profiles")
	}
	public, _ := json.Marshal(ca.Status())
	if bytes.Contains(public, []byte(aOut)) || bytes.Contains(public, []byte(aIn)) {
		t.Fatal("public preparation status leaked leaf")
	}
}
