package nodesession

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func independentPairFixture(t *testing.T) *pairFixture {
	t.Helper()
	f := newPairFixture(t)
	for _, cfg := range []*Config{&f.client, &f.server} {
		cfg.Binding.Service = AddressSync
		cfg.IndependentViews = true
		var err error
		cfg.Owner, err = NewOwner(AddressSync, 8)
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// These authorizers consume independently verified membership states, never
// snapshots decoded from the NodeSession peer. The signed checkpoints below
// deliberately have different sequences while granting the same operation.
type independentGovernanceView struct {
	mu        sync.Mutex
	state     membership.State
	binding   ExpectedBinding
	local     identity.NodeID
	authority identity.NodeID
	until     time.Time
}

func (v *independentGovernanceView) authorize(ctx context.Context, binding ExpectedBinding, _ Phase) (VerificationView, error) {
	if ctx.Err() != nil || binding != v.binding {
		return VerificationView{}, ErrAuthorization
	}
	v.mu.Lock()
	state := v.state
	v.mu.Unlock()
	now := time.Now().UTC()
	request := membership.Request{Subject: binding.SourceNodeID, Action: membership.Sync, Target: binding.TargetNodeID, Resource: binding.InboundID, PrincipalClass: "node"}
	permit, decision := membership.AuthorizeUntil(state, request, now, v.until)
	if !permit.Valid() || decision.State != membership.Ready {
		return VerificationView{}, ErrAuthorization
	}
	until := decision.ValidUntil
	for _, node := range []identity.NodeID{binding.SourceNodeID, binding.TargetNodeID} {
		member, d := membership.AuthorizeUntil(state, membership.Request{Subject: node, Action: membership.Membership}, now, v.until)
		if !member.Valid() || d.State != membership.Ready {
			return VerificationView{}, ErrAuthorization
		}
		until = minTime(until, d.ValidUntil)
	}
	peer := binding.SourceNodeID
	if peer == v.local {
		peer = binding.TargetNodeID
	}
	localKeys, localOK := state.KeySet(v.local)
	peerKeys, peerOK := state.KeySet(peer)
	cp, checkpointOK := state.Head(addressbook.BookCheckpoint, string(state.BookID()), "")
	if !localOK || !peerOK || !checkpointOK {
		return VerificationView{}, ErrAuthorization
	}
	verification := func(keys nodekeys.VerifiedKeySet) nodekeys.VerificationContext {
		return nodekeys.VerificationContext{TrustedRoot: keys.Root(), ExpectedBookID: string(state.BookID()), ExpectedNodeID: keys.Public().NodeID, AcceptedEpoch: keys.Public().Epoch, AcceptedDigest: keys.Digest(), Now: now}
	}
	snapshot := AuthorizationSnapshot{Authority: v.authority, Revision: cp.Sequence, ScopeDigest: string(cp.Digest), CapabilityDigest: string(decision.CapabilityDigest), ValidUntil: until}
	return VerificationView{Local: verification(localKeys), Peer: verification(peerKeys), LocalAuthorization: snapshot, PeerAuthorization: snapshot}, nil
}

func independentGovernanceFixture(t *testing.T) (*pairFixture, *independentGovernanceView, *independentGovernanceView, membership.State) {
	t.Helper()
	f := independentPairFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	book := addressbook.BookID(f.client.Binding.BookID)
	admin := rootForTest(t, 0x71)
	authority := membership.Authority{Identity: admin.Public(), KeyID: "governance-root", Generation: 1, NotBefore: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix())}
	policy := membership.Policy{Version: membership.Version, BookID: book, Epoch: 1, Admin: authority, Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}}
	commitment, err := membership.PolicyCommitment(policy)
	if err != nil {
		t.Fatal(err)
	}
	parameters := membership.Parameters{Records: addressbook.DefaultLimits(), MaxCheckpointAge: 10 * time.Minute, MaxCheckpointLifetime: 10 * time.Minute, MaxGrantLifetime: 10 * time.Minute, MaxSessionLifetime: time.Minute, MaxControlHeads: 64, MaxRevocations: 64, MaxDependencies: 128, RevocationSLA: map[membership.Action]membership.SLA{}, ExpirySLA: map[membership.Action]membership.SLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		parameters.RevocationSLA[action] = membership.SLA{Immediate: true}
		parameters.ExpirySLA[action] = membership.SLA{Immediate: true}
	}
	state, err := membership.New(membership.GenesisAnchor{BookID: book, Admin: authority, PolicyCommitment: commitment}, parameters)
	if err != nil {
		t.Fatal(err)
	}
	put := func(kind addressbook.Kind, owner, resource, key string, signerRoot *identity.Identity, payload membership.Payload) {
		t.Helper()
		signer, err := addressbook.NewIdentitySigner(signerRoot)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := addressbook.StreamID(book, kind, owner, resource)
		if err != nil {
			t.Fatal(err)
		}
		header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: book, Kind: kind, LogicalOwner: owner, SignerNodeID: string(signerRoot.NodeID()), SignerKeyID: key, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(10 * time.Minute).Unix())}
		if previous, ok := state.Head(kind, owner, resource); ok {
			header.Sequence = previous.Sequence + 1
			header.PreviousDigest = previous.Digest
		}
		record, err := membership.Sign(header, payload, signer, parameters)
		if err != nil {
			t.Fatalf("sign %s: %v", kind, err)
		}
		state, _, err = membership.Apply(context.Background(), state, record.Bytes(), now)
		if err != nil {
			t.Fatalf("apply %s: %v", kind, err)
		}
	}
	put(addressbook.BookPolicy, string(book), "", authority.KeyID, admin, policy)
	for _, node := range []struct {
		root *identity.Identity
		id   string
		keys []byte
	}{{rootForTest(t, 0x35), "client-membership", f.client.LocalKeySet}, {rootForTest(t, 0x64), "server-membership", f.server.LocalKeySet}} {
		grant := membership.MembershipGrant{Version: membership.Version, BookID: book, ResourceID: node.id, ID: node.id, Issuer: admin.NodeID(), Subject: node.root.Public(), Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{node.root.NodeID()}, Groups: []string{"sync-peers"}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, NotBefore: uint64(now.Unix()), ExpiresAt: uint64(now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
		put(addressbook.MembershipGrant, string(admin.NodeID()), node.id, authority.KeyID, admin, grant)
		payload, err := membership.NewKeySetPayload(node.keys)
		if err != nil {
			t.Fatal(err)
		}
		put(addressbook.NodeKeySet, string(node.root.NodeID()), "", "identity-root", node.root, payload)
	}
	grant := membership.CapabilityGrant{Version: membership.Version, BookID: book, ResourceID: "sync-a-to-b", ID: "sync-a-to-b", Issuer: admin.NodeID(), Subject: f.client.Binding.SourceNodeID, Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{f.client.Binding.TargetNodeID}, Resources: []string{f.client.Binding.InboundID}, Operations: []membership.Operation{}}, NotBefore: uint64(now.Unix()), ExpiresAt: uint64(now.Add(10 * time.Minute).Unix()), PolicyEpoch: 1}
	put(addressbook.CapabilityGrant, string(admin.NodeID()), grant.ID, authority.KeyID, admin, grant)
	checkpoint := func() {
		t.Helper()
		candidate, err := membership.CheckpointCandidate(state)
		if err != nil {
			t.Fatal(err)
		}
		put(addressbook.BookCheckpoint, string(book), "", authority.KeyID, admin, candidate)
	}
	checkpoint()
	clientView := &independentGovernanceView{state: state, binding: f.client.Binding, local: f.client.Binding.SourceNodeID, authority: admin.NodeID(), until: now.Add(10 * time.Minute)}
	checkpoint()
	serverView := &independentGovernanceView{state: state, binding: f.server.Binding, local: f.server.Binding.TargetNodeID, authority: admin.NodeID(), until: now.Add(10 * time.Minute)}
	f.client.Authorize, f.server.Authorize = clientView.authorize, serverView.authorize
	f.client.SessionLifetime, f.server.SessionLifetime = parameters.MaxSessionLifetime, parameters.MaxSessionLifetime
	revocation := membership.Revocation{ResourceID: membership.GovernanceRevocations, Version: membership.Version, BookID: book, Issuer: admin.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeGrant, Grant: membership.GrantRef{Issuer: admin.NodeID(), ID: grant.ID}, Emergency: true}}}
	put(addressbook.Revocation, string(admin.NodeID()), revocation.ResourceID, authority.KeyID, admin, revocation)
	checkpoint()
	return f, clientView, serverView, state
}

func TestIndependentViewsPermitDistinctVerifiedCheckpoints(t *testing.T) {
	f, cv, sv, _ := independentGovernanceFixture(t)
	clientView, ce := cv.authorize(context.Background(), f.client.Binding, HandshakePhase)
	serverView, se := sv.authorize(context.Background(), f.server.Binding, HandshakePhase)
	if ce != nil || se != nil || clientView.LocalAuthorization.Revision != 1 || serverView.LocalAuthorization.Revision != 2 || clientView.LocalAuthorization.ScopeDigest == serverView.LocalAuthorization.ScopeDigest {
		t.Fatalf("fixture needs two independently accepted checkpoints: client=%v server=%v", ce, se)
	}
	client, server := connectedFixture(t, f)
	if client.secure.ConnectionState().NegotiatedProtocol != IndependentALPN || server.secure.ConnectionState().NegotiatedProtocol != IndependentALPN {
		t.Fatal("independent views negotiated the legacy profile")
	}
	if !sameAuthorization(client.initial.localAuthorization, clientView.LocalAuthorization) || !client.initial.localAuthorization.ValidUntil.Equal(clientView.LocalAuthorization.ValidUntil) ||
		!sameAuthorization(server.initial.localAuthorization, serverView.LocalAuthorization) || !server.initial.localAuthorization.ValidUntil.Equal(serverView.LocalAuthorization.ValidUntil) {
		t.Fatal("a received peer view replaced the locally accepted governance view")
	}
	proof, err := client.Proof()
	if err != nil || server.VerifyProof(proof) != nil {
		t.Fatal("different accepted checkpoints did not share a live channel proof", err)
	}
	writeDone := make(chan error, 1)
	go func() { _, err := client.Write([]byte("sync-control-records")); writeDone <- err }()
	payload := make([]byte, len("sync-control-records"))
	if _, err := io.ReadFull(server, payload); err != nil || string(payload) != "sync-control-records" {
		t.Fatal("independently authorized channel did not carry synchronization data", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	second, secondServer := connectedFixture(t, f)
	if !errors.Is(second.VerifyProof(proof), ErrProof) || !errors.Is(secondServer.VerifyProof(proof), ErrProof) {
		t.Fatal("independent-view proof replayed on another TLS connection")
	}
}

func TestIndependentViewsCannotOverrideLocalSignedRevocation(t *testing.T) {
	for _, phase := range []string{"before-handshake", "after-ready"} {
		t.Run(phase, func(t *testing.T) {
			f, cv, sv, revoked := independentGovernanceFixture(t)
			request := membership.Request{Subject: f.client.Binding.SourceNodeID, Action: membership.Sync, Target: f.client.Binding.TargetNodeID, Resource: f.client.Binding.InboundID, PrincipalClass: "node"}
			if decision := membership.Evaluate(revoked, request, time.Now()); decision.State != membership.Denied || decision.Reason != membership.Revoked || decision.Revision != 3 {
				t.Fatal("fixture did not establish a newer signed revocation", decision)
			}
			var server *Conn
			if phase == "after-ready" {
				_, server = connectedFixture(t, f)
			}
			sv.mu.Lock()
			sv.state = revoked
			sv.mu.Unlock()
			if _, err := cv.authorize(context.Background(), f.client.Binding, ReadyPhase); err != nil {
				t.Fatal("older independent peer unexpectedly lost its still-valid local view", err)
			}
			if phase == "before-handshake" {
				client, server, ce, se := connectFixture(t, f)
				if client != nil || server != nil || ce == nil || se == nil {
					t.Fatal("peer's older authorization overrode a local signed revocation")
				}
			} else {
				if _, err := server.Proof(); !errors.Is(err, ErrAuthorization) {
					t.Fatal("ready session minted a proof after its local signed revocation", err)
				}
				awaitDone(t, server.Done())
			}
			if f.server.Owner.InUse() != 0 {
				t.Fatal("denied independent session leaked server ownership")
			}
		})
	}
}

func TestIndependentViewsCannotDowngradeOrChangeLegacySemantics(t *testing.T) {
	for _, profiles := range [][2]bool{{false, false}, {true, false}, {false, true}} {
		f, _, _, _ := independentGovernanceFixture(t)
		f.client.IndependentViews, f.server.IndependentViews = profiles[0], profiles[1]
		client, server, ce, se := connectFixture(t, f)
		if client != nil || server != nil || ce == nil || se == nil {
			t.Fatalf("profiles %v accepted unequal checkpoints or silently downgraded", profiles)
		}
	}
}

func TestIndependentViewsRequireFreshLocalReadyAuthorization(t *testing.T) {
	for _, side := range []role{clientRole, serverRole} {
		f := independentPairFixture(t)
		authorizer := f.clientAuth
		if side == serverRole {
			authorizer = f.serverAuth
		}
		authorizer.hook = func(phase Phase) error {
			if phase == ReadyPhase {
				return ErrAuthorization
			}
			return nil
		}
		client, server, ce, se := connectFixture(t, f)
		if client != nil || server != nil || ce == nil || se == nil {
			t.Fatalf("side %d became ready after its local authorizer denied the final check", side)
		}
		if f.client.Owner.InUse() != 0 || f.server.Owner.InUse() != 0 {
			t.Fatal("failed independent ready exchange leaked ownership")
		}
	}
}

func TestIndependentViewsRemainRestrictedToHopAddressSync(t *testing.T) {
	for _, service := range []Service{Admin, Relay, Forward, Credentials, Bootstrap, Rendr} {
		f := independentPairFixture(t)
		f.client.Binding.Service = service
		f.client.Owner, _ = NewOwner(service, 8)
		if !errors.Is(validateConfig(f.client, clientRole), ErrConfig) {
			t.Fatalf("independent views admitted service %s", service)
		}
	}
	f := independentPairFixture(t)
	f.client.Binding.Mode = Terminal
	f.client.Binding.InboundID, f.client.Binding.ClaimedPrincipal, f.client.Binding.ClaimedNodeID, f.client.Binding.PrincipalClass = "", "", "", ""
	if !errors.Is(validateConfig(f.client, clientRole), ErrConfig) {
		t.Fatal("independent views admitted a terminal session")
	}
}

func TestIndependentViewsStillBindExpectedRequestAndAcceptedKeys(t *testing.T) {
	f := independentPairFixture(t)
	view, err := verifyView(context.Background(), f.client, clientRole, HandshakePhase)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := bindingBytes(f.client, view, clientRole)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*wireBinding){
		"nonce":          func(w *wireBinding) { w.Expected.Nonce = strings.Repeat("e", 64) },
		"request":        func(w *wireBinding) { w.Expected.RequestID = strings.Repeat("e", 32) },
		"manifest":       func(w *wireBinding) { w.Expected.ManifestDigest = strings.Repeat("e", 64) },
		"inbound":        func(w *wireBinding) { w.Expected.InboundID = "other-inbound" },
		"service":        func(w *wireBinding) { w.Expected.Service = Admin },
		"source-key":     func(w *wireBinding) { w.SourceKeyID += "-other" },
		"source-epoch":   func(w *wireBinding) { w.SourceEpoch++ },
		"source-keyset":  func(w *wireBinding) { w.SourceKeySetDigest = strings.Repeat("e", 64) },
		"target-key":     func(w *wireBinding) { w.TargetKeyID += "-other" },
		"target-epoch":   func(w *wireBinding) { w.TargetEpoch++ },
		"target-keyset":  func(w *wireBinding) { w.TargetKeySetDigest = strings.Repeat("e", 64) },
		"legacy-version": func(w *wireBinding) { w.Version = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			var peer wireBinding
			if err := json.Unmarshal(raw, &peer); err != nil {
				t.Fatal(err)
			}
			mutate(&peer)
			changed, err := json.Marshal(peer)
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(compatibleIndependentBinding(raw, changed), ErrBinding) {
				t.Fatal("independent views discarded a non-authorization binding difference")
			}
		})
	}
	for _, peer := range [][]byte{append([]byte(" "), raw...), append(append([]byte(nil), raw...), '\n'), append(append([]byte(nil), raw...), raw...)} {
		if !errors.Is(compatibleIndependentBinding(raw, peer), ErrBinding) {
			t.Fatal("noncanonical or concatenated independent binding was accepted")
		}
	}
	for name, mutate := range map[string]func(*AuthorizationSnapshot){
		"revision":   func(a *AuthorizationSnapshot) { a.Revision = 0 },
		"authority":  func(a *AuthorizationSnapshot) { a.Authority = "unverified-node" },
		"scope":      func(a *AuthorizationSnapshot) { a.ScopeDigest = strings.Repeat("0", 64) },
		"capability": func(a *AuthorizationSnapshot) { a.CapabilityDigest = strings.Repeat("A", 64) },
		"expired":    func(a *AuthorizationSnapshot) { a.ValidUntil = time.Now().Add(-time.Second) },
	} {
		t.Run("metadata-"+name, func(t *testing.T) {
			var peer wireBinding
			if err := json.Unmarshal(raw, &peer); err != nil {
				t.Fatal(err)
			}
			mutate(&peer.SourceAuthorization)
			changed, err := json.Marshal(peer)
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(compatibleIndependentBinding(raw, changed), ErrAuthorization) {
				t.Fatal("malformed or expired peer metadata was accepted")
			}
		})
	}
}

func TestIndependentViewsPeerDeadlineNarrowsLiveProof(t *testing.T) {
	for _, side := range []role{clientRole, serverRole} {
		for _, shortSource := range []bool{true, false} {
			name := "client"
			if side == serverRole {
				name = "server"
			}
			if shortSource {
				name += "-source-expiry"
			} else {
				name += "-target-expiry"
			}
			t.Run(name, func(t *testing.T) {
				f := independentPairFixture(t)
				cfg, peerCfg, peerSide := f.client, f.server, serverRole
				if side == serverRole {
					cfg, peerCfg, peerSide = f.server, f.client, clientRole
				}
				view, err := verifyView(context.Background(), peerCfg, peerSide, HandshakePhase)
				if err != nil {
					t.Fatal(err)
				}
				certificate, err := certificateFor(peerCfg, view)
				if err != nil {
					t.Fatal(err)
				}
				// Retain a long-lived valid certificate and local authorizer, but
				// explicitly declare a shorter deadline in one peer metadata view.
				deadline := time.Now().UTC().Add(1500 * time.Millisecond)
				if !certificate.Leaf.NotAfter.After(deadline.Add(time.Minute)) {
					t.Fatal("fixture certificate was not longer than the declared view")
				}
				rawBinding, err := bindingBytes(peerCfg, view, peerSide)
				if err != nil {
					t.Fatal(err)
				}
				var declared wireBinding
				if err := json.Unmarshal(rawBinding, &declared); err != nil {
					t.Fatal(err)
				}
				if shortSource {
					declared.SourceAuthorization.ValidUntil = deadline
				} else {
					declared.TargetAuthorization.ValidUntil = deadline
				}
				rawBinding, err = json.Marshal(declared)
				if err != nil {
					t.Fatal(err)
				}
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				peerConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{IndependentALPN}, SessionTicketsDisabled: true, InsecureSkipVerify: true, ClientAuth: tls.RequireAnyClientCert}
				var peer *tls.Conn
				if peerSide == clientRole {
					peer = tls.Client(b, peerConfig)
				} else {
					peer = tls.Server(b, peerConfig)
				}
				stopPeer := context.AfterFunc(ctx, func() { _ = b.Close() })
				defer stopPeer()
				peerDone := make(chan error, 1)
				go func() {
					if err := peer.HandshakeContext(ctx); err != nil {
						peerDone <- err
						return
					}
					_, _, err := exchangeIndependentViews(peer, rawBinding, peerSide, func(Phase) error { return nil }, func(time.Time) {})
					peerDone <- err
				}()
				conn, err := connect(ctx, a, cfg, side)
				if err != nil {
					t.Fatal("scripted peer failed to establish a ready connection", err)
				}
				defer conn.Close()
				if err := <-peerDone; err != nil {
					t.Fatal(err)
				}
				conn.mu.Lock()
				expires := conn.expires
				conn.mu.Unlock()
				if !expires.Equal(deadline) {
					t.Fatalf("peer metadata deadline was lost: got %v want %v", expires, deadline)
				}
				if _, err := conn.Proof(); err != nil {
					t.Fatal("proof failed before the agreed deadline", err)
				}
				awaitDone(t, conn.Done())
				if _, err := conn.Proof(); !errors.Is(err, ErrExpired) {
					t.Fatal("long certificate or fresh local authorization extended the peer deadline", err)
				}
				if cfg.Owner.InUse() != 0 {
					t.Fatal("expired peer declaration retained owner capacity")
				}
			})
		}
	}
}

func TestIndependentViewsPolicySessionLifetimeCannotRefresh(t *testing.T) {
	f := independentPairFixture(t)
	f.client.SessionLifetime, f.server.SessionLifetime = 10*time.Second, 10*time.Second
	client, server := connectedFixture(t, f)
	latestAllowedExpiry := time.Now().Add(10 * time.Second)
	for _, conn := range []*Conn{client, server} {
		conn.mu.Lock()
		initialExpiry := conn.expires
		conn.mu.Unlock()
		if initialExpiry.After(latestAllowedExpiry) {
			t.Fatal("policy session lifetime was not applied")
		}
		for range 3 {
			if _, err := conn.Proof(); err != nil {
				t.Fatal(err)
			}
		}
		conn.mu.Lock()
		refreshedExpiry := conn.expires
		conn.mu.Unlock()
		if !refreshedExpiry.Equal(initialExpiry) {
			t.Fatal("repeated fresh authorization moved the absolute session expiry")
		}
	}
	for _, lifetime := range []time.Duration{-time.Nanosecond, MaxSessionLifetime + time.Nanosecond} {
		f.client.SessionLifetime = lifetime
		if !errors.Is(validateConfig(f.client, clientRole), ErrConfig) {
			t.Fatal("invalid policy lifetime was admitted", lifetime)
		}
	}
}
