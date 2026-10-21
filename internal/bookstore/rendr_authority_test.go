package bookstore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/nodesession"
)

type rendrAuthorityFixture struct {
	m        *Manager
	book     string
	revision int64
	now      time.Time
	source   *identity.Identity
	keys     nodekeys.VerifiedKeySet
	material *nodekeys.KeyMaterial
}

func newRendrAuthorityFixture(t *testing.T) *rendrAuthorityFixture {
	t.Helper()
	m, _ := bookTestManager(t)
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	created, err := m.Create(ctx, 0, bookTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.InitGovernance(ctx, created.AfterRevision, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	source := initialProofOtherRoot(t)
	member := membership.MembershipGrant{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ResourceID: "rendr-member", ID: "rendr-member", Issuer: m.root.NodeID(), Subject: source.Public(), Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{source.NodeID()}, Groups: []string{"members"}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	raw, _ := json.Marshal(member)
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.MembershipGrant, raw, 200, now, false)
	if err != nil {
		t.Fatal(err)
	}
	material, signed, err := nodekeys.Generate(source, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: now, NotAfter: now.Add(600 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: source.Public(), ExpectedBookID: created.BookID, ExpectedNodeID: source.NodeID(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(addressbook.BookID(created.BookID), addressbook.NodeKeySet, source.NodeID().String(), "")
	signer, _ := addressbook.NewIdentitySigner(source)
	record, err := addressbook.Sign(addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: addressbook.BookID(created.BookID), Kind: addressbook.NodeKeySet, LogicalOwner: source.NodeID().String(), SignerNodeID: source.NodeID().String(), SignerKeyID: rootRecordKeyID, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(600 * time.Second).Unix())}, signed.Bytes(), signer, limitsFor(created.Book.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.ApplyGovernance(ctx, result.AfterRevision, created.BookID, record.Bytes(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.PublishGovernance(ctx, result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	return &rendrAuthorityFixture{m: m, book: created.BookID, revision: result.AfterRevision, now: now, source: source, keys: keys, material: material}
}

func (f *rendrAuthorityFixture) grant(t *testing.T, action membership.Action) {
	t.Helper()
	id := "rendr-" + string(action)
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.book), ResourceID: id, ID: id, Issuer: f.m.root.NodeID(), Subject: f.source.NodeID(), Action: action, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{f.m.root.NodeID()}, Resources: []string{"node-main"}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	raw, _ := json.Marshal(grant)
	result, err := f.m.PublishGovernance(context.Background(), f.revision, f.book, addressbook.CapabilityGrant, raw, 120, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err = f.m.PublishGovernance(context.Background(), result.AfterRevision, f.book, addressbook.BookCheckpoint, nil, 300, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.revision = result.AfterRevision
}

func (f *rendrAuthorityFixture) authority(t *testing.T) *NodeSessionAuthority {
	t.Helper()
	a, err := f.m.NodeSessionAuthority(context.Background(), f.book)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f *rendrAuthorityFixture) binding(t *testing.T, mode nodesession.Mode) nodesession.ExpectedBinding {
	t.Helper()
	b := nodesession.ExpectedBinding{BookID: f.book, SourceNodeID: f.source.NodeID(), TargetNodeID: f.m.root.NodeID(), Mode: mode, Service: nodesession.Rendr, ManifestDigest: strings.Repeat("a", 64)}
	if mode == nodesession.Hop {
		b.InboundID = "node-main"
		b.ClaimedNodeID = b.SourceNodeID
		b.ClaimedPrincipal = "xp.0123456789abcdef01234567"
		b.PrincipalClass = "node"
	}
	b, err := nodesession.NewRequestBinding(b)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rendrAuthorityOwner(t *testing.T) *nodesession.Owner {
	t.Helper()
	owner, err := nodesession.NewOwner(nodesession.Rendr, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return owner
}

func TestRendrAuthorityRequiresExplicitUserEgressRatherThanSync(t *testing.T) {
	f := newRendrAuthorityFixture(t)
	owner := rendrAuthorityOwner(t)
	for _, mode := range []nodesession.Mode{nodesession.Hop, nodesession.Terminal} {
		if _, err := f.authority(t).PrepareRendr(f.binding(t, mode), "node-main", owner, context.Background()); !errors.Is(err, nodesession.ErrAuthorization) {
			t.Fatal("membership alone authorized Rendr", mode, err)
		}
	}
	f.grant(t, membership.Sync)
	if _, err := f.authority(t).PrepareRendr(f.binding(t, nodesession.Hop), "node-main", owner, context.Background()); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("Sync capability authorized Rendr", err)
	}
	f.grant(t, membership.UserEgress)
	a := f.authority(t)
	for _, mode := range []nodesession.Mode{nodesession.Hop, nodesession.Terminal} {
		b := f.binding(t, mode)
		cfg, err := a.PrepareRendr(b, "node-main", owner, context.Background())
		if err != nil || cfg.IndependentViews || cfg.RequireTerminalProof != (mode == nodesession.Terminal) || cfg.Binding != b {
			t.Fatal("direct Rendr selected wrong security profile", mode, err)
		}
		if cfg.ServerIngress != nil || cfg.ValidateIngress != nil {
			t.Fatal("authority invented trusted ingress")
		}
		if _, err := a.Prepare(b, owner, context.Background()); err == nil {
			t.Fatal("generic Prepare silently acquired Rendr authority")
		}
		// Both sides derive the same capability/resource commitment from one
		// accepted governance view. Private material remains endpoint-local.
		source := &NodeSessionAuthority{book: a.book, state: a.state, local: f.source.NodeID(), localKeys: f.keys, material: f.material, until: a.until, lifetime: a.lifetime}
		client, err := source.PrepareRendr(b, "node-main", owner, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		left, err := cfg.Authorize(context.Background(), b, nodesession.HandshakePhase)
		if err != nil {
			t.Fatal(err)
		}
		right, err := client.Authorize(context.Background(), b, nodesession.HandshakePhase)
		if err != nil {
			t.Fatal(err)
		}
		if left.LocalAuthorization != right.PeerAuthorization || left.PeerAuthorization != right.LocalAuthorization || left.Local.ExpectedNodeID != b.TargetNodeID || right.Local.ExpectedNodeID != b.SourceNodeID {
			t.Fatal("exact-view peers disagreed on accepted capability or keys")
		}
	}
}

func TestRendrAuthorityBindsTrustedInboundAndExactModeFields(t *testing.T) {
	f := newRendrAuthorityFixture(t)
	f.grant(t, membership.UserEgress)
	a, owner := f.authority(t), rendrAuthorityOwner(t)
	terminal := f.binding(t, nodesession.Terminal)
	if _, err := a.PrepareRendr(terminal, "different-inbound", owner, context.Background()); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("empty terminal hop fields expanded resource scope", err)
	}
	for _, inbound := range []string{"", "has space", strings.Repeat("x", 65)} {
		if _, err := a.PrepareRendr(terminal, inbound, owner, context.Background()); err == nil {
			t.Fatal("invalid trusted resource accepted", inbound)
		}
	}
	for name, mutate := range map[string]func(*nodesession.ExpectedBinding){
		"terminal-inbound":      func(b *nodesession.ExpectedBinding) { b.InboundID = "node-main" },
		"terminal-claimed-node": func(b *nodesession.ExpectedBinding) { b.ClaimedNodeID = b.SourceNodeID },
		"terminal-principal":    func(b *nodesession.ExpectedBinding) { b.ClaimedPrincipal = "xp.account" },
		"terminal-class":        func(b *nodesession.ExpectedBinding) { b.PrincipalClass = "node" },
		"wrong-service":         func(b *nodesession.ExpectedBinding) { b.Service = nodesession.AddressSync },
		"wrong-book":            func(b *nodesession.ExpectedBinding) { b.BookID = strings.Repeat("b", 64) },
		"self-target":           func(b *nodesession.ExpectedBinding) { b.SourceNodeID = b.TargetNodeID },
	} {
		t.Run(name, func(t *testing.T) {
			b := terminal
			mutate(&b)
			if _, err := a.PrepareRendr(b, "node-main", owner, context.Background()); err == nil {
				t.Fatal("inexact terminal operation accepted")
			}
		})
	}
	hop := f.binding(t, nodesession.Hop)
	hop.InboundID = "different-inbound"
	if _, err := a.PrepareRendr(hop, "node-main", owner, context.Background()); err == nil {
		t.Fatal("hop inbound differed from trusted resource")
	}
	hop = f.binding(t, nodesession.Hop)
	hop.ClaimedNodeID = hop.TargetNodeID
	if _, err := a.PrepareRendr(hop, "node-main", owner, context.Background()); err == nil {
		t.Fatal("bearer candidate differed from proven source")
	}
	cfg, err := a.PrepareRendr(terminal, "node-main", owner, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	changed := terminal
	changed.ManifestDigest = strings.Repeat("c", 64)
	if _, err := cfg.Authorize(context.Background(), changed, nodesession.ProofPhase); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("authorization closure accepted a different descriptor", err)
	}
}

func TestRendrAuthorityTerminalServerStillRequiresActualIngress(t *testing.T) {
	f := newRendrAuthorityFixture(t)
	f.grant(t, membership.UserEgress)
	cfg, err := f.authority(t).PrepareRendr(f.binding(t, nodesession.Terminal), "node-main", rendrAuthorityOwner(t), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	conn, err := nodesession.Server(ctx, raw, cfg)
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, nodesession.ErrConfig) {
		t.Fatal("terminal authorizer bypassed mandatory local ingress validation", err)
	}
}

func TestRendrAuthorityGenerationCancellationExpiryAndRebuiltRevocation(t *testing.T) {
	f := newRendrAuthorityFixture(t)
	f.grant(t, membership.UserEgress)
	a, owner := f.authority(t), rendrAuthorityOwner(t)
	b := f.binding(t, nodesession.Terminal)
	generation, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, err := a.PrepareRendr(b, "node-main", owner, generation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.authorizeRendr(b, "node-main", f.now.Add(121*time.Second)); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("expired grant renewed a Rendr session", err)
	}
	cancel()
	for _, phase := range []nodesession.Phase{nodesession.HandshakePhase, nodesession.ReadyPhase, nodesession.IOPhase, nodesession.MonitorPhase, nodesession.ProofPhase} {
		if _, err := cfg.Authorize(context.Background(), b, phase); !errors.Is(err, nodesession.ErrAuthorization) {
			t.Fatal("retired generation authorized Rendr", phase, err)
		}
	}
	revoke := membership.Revocation{ResourceID: membership.GovernanceRevocations, Version: membership.Version, BookID: addressbook.BookID(f.book), Issuer: f.m.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: f.m.root.NodeID(), ID: "rendr-user-egress"}, Emergency: true}}}
	raw, _ := json.Marshal(revoke)
	if _, err := f.m.PublishGovernance(context.Background(), f.revision, f.book, addressbook.Revocation, raw, 100, f.now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.authority(t).PrepareRendr(b, "node-main", owner, context.Background()); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("rebuilt authority ignored accepted revocation", err)
	}
}

func TestRendrAuthorityDoesNotUseUncheckpointedRotatedKeys(t *testing.T) {
	f := newRendrAuthorityFixture(t)
	f.grant(t, membership.UserEgress)
	rotated, err := f.m.RotateKeys(context.Background(), f.revision, f.book, 3600, time.Now().UTC(), false)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.AfterRevision == f.revision {
		t.Fatal("rotation fixture did not advance keys")
	}
	if _, err := f.authority(t).PrepareRendr(f.binding(t, nodesession.Hop), "node-main", rendrAuthorityOwner(t), context.Background()); !errors.Is(err, nodesession.ErrAuthorization) {
		t.Fatal("uncommitted current key gained service authority", err)
	}
}
