package transit

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

func testNode(t *testing.T, tag byte) identity.NodeID {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{tag}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root.NodeID()
}

func newRealm(t *testing.T) realm.RealmID {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newKey(t *testing.T) realmkey.Key {
	t.Helper()
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func tlsInbound(node identity.NodeID, id string, addresses ...string) realmdir.InboundLocator {
	locator := realmdir.InboundLocator{NodeID: node, InboundID: id, Purpose: "node", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32)}}
	for _, address := range addresses {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
	}
	return locator
}

func member(node identity.NodeID, home realm.RealmID, inbounds ...realmdir.InboundLocator) realmdir.Member {
	return realmdir.Member{Node: node, Realm: home, ProfileEpoch: realm.FirstEpoch,
		Profile:  &realmdir.MemberProfile{NodeID: node, DisplayName: string(node)[:12], Software: realmdir.Software{Rendr: "2.0.0"}},
		Presence: &realmdir.MemberPresence{NodeID: node}, Inbounds: inbounds}
}

// fixture is a tree seen from the relay r in realm P:
//
//	G (g1)  ── P (r, t) ── C (d)
//	        └─ S (s1)
//
// r holds P's and C's keys (full control) and G's grant to P (direct
// forward); S is a sibling of P, only visible.
type fixture struct {
	g, p, c, s              realm.RealmID
	r, tn, d, g1, s1        identity.NodeID
	keys                    *realmkey.KeyRing
	members                 map[realm.RealmID][]realmdir.Member
	snapshot                atomic.Pointer[Snapshot]
	probes                  atomic.Int32
	mu                      sync.Mutex
	probed                  []Probe
	fail                    atomic.Bool
	locals                  []netip.Addr
	reserved                map[netip.AddrPort]bool
	answers                 map[string][]netip.Addr
	now                     time.Time
	verifier                *Verifier
	grantPrincipal, realmPr realm.Principal
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{g: newRealm(t), p: newRealm(t), c: newRealm(t), s: newRealm(t),
		r: testNode(t, 1), tn: testNode(t, 2), d: testNode(t, 3), g1: testNode(t, 4), s1: testNode(t, 5),
		keys: realmkey.NewKeyRing(), reserved: map[netip.AddrPort]bool{}, answers: map[string][]netip.Addr{},
		now: time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)}
	pKey, cKey, gKey := newKey(t), newKey(t), newKey(t)
	for _, install := range []struct {
		id  realm.RealmID
		key realmkey.Key
	}{{f.p, pKey}, {f.c, cKey}} {
		if err := f.keys.Install(install.id, realm.FirstEpoch, install.key, f.now); err != nil {
			t.Fatal(err)
		}
	}
	gRoot, err := realmkey.DeriveRoot(gKey, f.g, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := gRoot.ForwardGrant(f.p, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.keys.InstallGrant(grant); err != nil {
		t.Fatal(err)
	}
	f.members = map[realm.RealmID][]realmdir.Member{
		f.g: {member(f.g1, f.g, tlsInbound(f.g1, "g-main", "10.2.0.4:443"))},
		f.p: {member(f.r, f.p, tlsInbound(f.r, "r-main", "10.1.0.1:443")),
			member(f.tn, f.p, tlsInbound(f.tn, "t-main", "10.1.0.5:443", "t.example:443"))},
		f.c: {member(f.d, f.c, tlsInbound(f.d, "d-main", "10.3.0.6:8443"))},
		f.s: {member(f.s1, f.s, tlsInbound(f.s1, "s-main", "10.4.0.7:443"))},
	}
	f.realmPr = realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(f.p), Realm: f.p, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	f.grantPrincipal = realm.Principal{Class: realm.ClassGrant, Tree: realm.TreeOf(f.p), Realm: f.p, Epoch: realm.FirstEpoch,
		Grantee: f.c, GranteeEpoch: realm.FirstEpoch, Tier: realm.TierDirectForward}
	f.publish()
	f.verifier, err = NewVerifier(Config{
		Snapshot: f.snapshot.Load,
		Probe: ProberFunc(func(_ context.Context, probe Probe) error {
			f.probes.Add(1)
			f.mu.Lock()
			f.probed = append(f.probed, probe)
			f.mu.Unlock()
			if f.fail.Load() {
				return errors.New("pin mismatch")
			}
			return nil
		}),
		LocalAddresses: func() []netip.Addr { return f.locals },
		Reserved:       func(a netip.AddrPort) bool { return f.reserved[a] },
		Lookup: func(_ context.Context, _ string, host string) ([]netip.Addr, error) {
			if answers, ok := f.answers[host]; ok {
				return answers, nil
			}
			return nil, errors.New("no such host")
		},
		Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// publish hands the verifier a new snapshot of the current members.
func (f *fixture) publish() {
	realms := []struct {
		id, parent realm.RealmID
	}{{f.p, f.g}, {f.g, ""}, {f.c, f.p}, {f.s, f.g}}
	view := realmdir.View{Self: f.p, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(f.p)}}
	for _, r := range realms {
		var nodes []identity.NodeID
		for _, m := range f.members[r.id] {
			nodes = append(nodes, m.Node)
		}
		view.Tree.Realms = append(view.Tree.Realms, realm.TreeRealm{ID: r.id, Parent: r.parent, Epoch: realm.FirstEpoch, Members: nodes})
		view.Realms = append(view.Realms, realmdir.RealmView{ID: r.id, Parent: r.parent, Epoch: realm.FirstEpoch,
			Held: r.id == f.p || r.id == f.c, Members: slices.Clone(f.members[r.id])})
	}
	f.snapshot.Store(&Snapshot{Self: f.r, Trees: []realmdir.View{view}, Keys: f.keys})
}

func (f *fixture) lastProbe(t *testing.T) Probe {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.probed) == 0 {
		t.Fatal("no probe was made")
	}
	return f.probed[len(f.probed)-1]
}

func wantCode(t *testing.T, err error, sentinel error) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want %v", err, sentinel)
	}
}

func TestVerifyAddressProvesAPublishedInboundOnceWithThisNodesCredential(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	verified, err := f.verifier.VerifyAddress(ctx, f.grantPrincipal, "10.1.0.5", 443, NetworkTCP)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Node != f.tn || verified.InboundID != "t-main" || verified.Dial != netip.MustParseAddrPort("10.1.0.5:443") ||
		verified.Tree != realm.TreeOf(f.p) || verified.Network != NetworkTCP || verified.Digest == "" {
		t.Fatalf("verified = %+v", verified)
	}
	probe := f.lastProbe(t)
	if probe.Node != f.tn || probe.Address != "10.1.0.5:443" || len(probe.Locator.Locators) != 1 || probe.Locator.Locators[0].Address != "10.1.0.5:443" {
		t.Fatalf("probe = %+v", probe)
	}
	// The relay authenticates as itself: its own realm account for t's inbound.
	if got := probe.Credential.Principal(); got.Class != realm.ClassRealm || got.Realm != f.p {
		t.Fatalf("probe credential principal = %+v, want this node's realm account", got)
	}
	if target := probe.Credential.Target(); target.Node != f.tn || target.InboundID != "t-main" || target.Protocol != realmkey.ProtocolVLESS {
		t.Fatalf("probe credential target = %+v", target)
	}
	// A proven address is not probed again.
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP); err != nil {
		t.Fatal(err)
	}
	if f.probes.Load() != 1 {
		t.Fatalf("probes = %d, want 1", f.probes.Load())
	}
	f.now = f.now.Add(VerifiedTTL)
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP); err != nil || f.probes.Load() != 2 {
		t.Fatalf("after the proof expired: err %v, probes %d", err, f.probes.Load())
	}
}

func TestVerifyUsesTheGrantForAnAncestorAndTheKeyForADescendant(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.2.0.4", 443, NetworkTCP); err != nil {
		t.Fatal(err)
	}
	if got := f.lastProbe(t).Credential.Principal(); got.Class != realm.ClassGrant || got.Realm != f.g || got.Grantee != f.p {
		t.Fatalf("ancestor probe principal = %+v, want G's grant to P", got)
	}
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.3.0.6", 8443, NetworkTCP); err != nil {
		t.Fatal(err)
	}
	if got := f.lastProbe(t).Credential.Principal(); got.Class != realm.ClassRealm || got.Realm != f.c {
		t.Fatalf("descendant probe principal = %+v, want C's realm account", got)
	}
}

func TestVerifyRefusesTargetsOutsideTheDirectory(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, target := range []struct {
		host string
		port uint16
	}{
		{"10.1.0.5", 22},   // t's host, another port
		{"10.9.9.9", 443},  // nobody's
		{"127.0.0.1", 443}, // loopback, never published as dialable
		{"t.example", 444}, // the name, another port
		{"carrier.xtier.invalid", 1},
	} {
		_, err := f.verifier.VerifyAddress(ctx, f.realmPr, target.host, target.port, NetworkTCP)
		wantCode(t, err, ErrTargetUnknown)
	}
	// This node's own inbound is not a transit target.
	_, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.1", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	_, err = f.verifier.VerifyLocator(ctx, f.realmPr, Target{Node: f.r, InboundID: "r-main", Address: "10.1.0.1:443"}, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	if f.probes.Load() != 0 {
		t.Fatalf("probes = %d, want none", f.probes.Load())
	}
}

func TestVerifyAlwaysRefusesSpecialLocalAndOwnAddresses(t *testing.T) {
	f := newFixture(t)
	f.locals = []netip.Addr{netip.MustParseAddr("10.1.0.99"), netip.MustParseAddr("127.0.0.1")}
	f.reserved[netip.MustParseAddrPort("10.1.0.98:41234")] = true
	f.answers["sneaky.example"] = []netip.Addr{netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("127.0.0.1")}
	f.answers["metadata.example"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	// A descendant member publishes addresses inside the relay (13 §5.4: why
	// rule 3 exists), and the relay's own published address.
	f.members[f.c] = []realmdir.Member{member(f.d, f.c, tlsInbound(f.d, "d-main",
		"100.100.100.200:80", // cloud metadata
		"10.1.0.99:22",       // an interface address of the relay
		"10.1.0.1:22",        // the relay's own published address
		"10.1.0.98:41234",    // a port the relay forwards itself
		"sneaky.example:443", // a name that also resolves to loopback
		"metadata.example:80",
		"0.0.0.0:443",
	))}
	f.publish()
	ctx := context.Background()
	for _, target := range []string{"100.100.100.200:80", "10.1.0.99:22", "10.1.0.1:22", "10.1.0.98:41234", "sneaky.example:443", "metadata.example:80"} {
		_, err := f.verifier.VerifyLocator(ctx, f.grantPrincipal, Target{Node: f.d, InboundID: "d-main", Address: target}, NetworkTCP)
		wantCode(t, err, ErrTargetRefused)
		var coded *TargetError
		if !errors.As(err, &coded) || coded.PublicErrorCode() != CodeTargetUnverified {
			t.Fatalf("%s: code of %v, want %s", target, err, CodeTargetUnverified)
		}
	}
	_, err := f.verifier.VerifyLocator(ctx, f.grantPrincipal, Target{Node: f.d, InboundID: "d-main", Address: "0.0.0.0:443"}, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	if f.probes.Load() != 0 {
		t.Fatalf("probes = %d, want none: a refused address is never dialled", f.probes.Load())
	}
}

func TestVerifyRefusesWhatThisNodeCannotProve(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// A sibling realm's member is only visible: no credential, no proof.
	_, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.4.0.7", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
	// Without G's grant this node holds no credential for g1.
	ring := realmkey.NewKeyRing()
	for _, id := range []realm.RealmID{f.p, f.c} {
		held, _ := f.keys.Current(id)
		if err := ring.Install(id, held.Epoch, held.Key, f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.keys = ring
	f.publish()
	_, err = f.verifier.VerifyAddress(ctx, f.realmPr, "10.2.0.4", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
	// An inbound without a pin, or of the wrong network.
	plain := tlsInbound(f.tn, "t-plain", "10.1.0.5:8080")
	plain.Security = realmdir.LocatorSecurity{Kind: "none"}
	quic := tlsInbound(f.tn, "t-quic", "10.1.0.5:8443")
	quic.Protocol, quic.Transport.Type = "hysteria2", "quic"
	f.members[f.p][1] = member(f.tn, f.p, tlsInbound(f.tn, "t-main", "10.1.0.5:443"), plain, quic)
	f.publish()
	_, err = f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 8080, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
	_, err = f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 8443, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
	if f.probes.Load() != 0 {
		t.Fatalf("probes = %d, want none", f.probes.Load())
	}
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 8443, NetworkUDP); err != nil {
		t.Fatalf("a QUIC inbound for a UDP mapping: %v", err)
	}
	_, err = f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkUDP)
	wantCode(t, err, ErrTargetUnverified)
}

func TestFailedProofIsRememberedAndARecordChangeProvesAgain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.fail.Store(true)
	for range 3 {
		_, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP)
		wantCode(t, err, ErrTargetUnverified)
	}
	if f.probes.Load() != 1 {
		t.Fatalf("probes = %d, want one: a failed proof is cached", f.probes.Load())
	}
	f.fail.Store(false)
	// A new record (here: a new pin) is a new proof.
	changed := tlsInbound(f.tn, "t-main", "10.1.0.5:443")
	changed.Security.TLSCertSHA256 = strings.Repeat("cd", 32)
	f.members[f.p][1] = member(f.tn, f.p, changed)
	f.publish()
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP); err != nil {
		t.Fatal(err)
	}
	if f.probes.Load() != 2 {
		t.Fatalf("probes = %d, want 2", f.probes.Load())
	}
	f.fail.Store(true)
	f.now = f.now.Add(VerifiedTTL)
	_, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
	f.fail.Store(false)
	f.now = f.now.Add(FailedTTL)
	if _, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP); err != nil {
		t.Fatalf("after the failure expired: %v", err)
	}
}

func TestVerifyIsPerTreeAndOnlyForRealmAndGrantPrincipals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	other := newRealm(t)
	foreign := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(other), Realm: other, Epoch: realm.FirstEpoch, Tier: realm.TierFullControl}
	_, err := f.verifier.VerifyAddress(ctx, foreign, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	// A principal naming this tree but another realm than this node's.
	wrong := f.realmPr
	wrong.Realm, wrong.Tree = f.c, realm.TreeOf(f.c)
	_, err = f.verifier.VerifyAddress(ctx, wrong, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	stale := f.realmPr
	stale.Class, stale.Tier = realm.ClassStale, ""
	_, err = f.verifier.VerifyAddress(ctx, stale, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrPrincipal)
	_, err = f.verifier.VerifyAddress(ctx, realm.Principal{Class: realm.ClassUser}, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrPrincipal)
	f.snapshot.Store(nil)
	_, err = f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	if f.probes.Load() != 0 {
		t.Fatalf("probes = %d, want none", f.probes.Load())
	}
}

func TestVerifyLocatorAndStillFollowTheRecord(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	target := Target{Node: f.tn, InboundID: "t-main", Address: "10.1.0.5:443"}
	verified, err := f.verifier.VerifyLocator(ctx, f.grantPrincipal, target, NetworkTCP)
	if err != nil {
		t.Fatal(err)
	}
	if !f.verifier.Still(f.grantPrincipal, verified) {
		t.Fatal("a fresh verification does not hold")
	}
	_, err = f.verifier.VerifyLocator(ctx, f.grantPrincipal, Target{Node: f.tn, InboundID: "t-main", Address: "10.1.0.6:443"}, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	_, err = f.verifier.VerifyLocator(ctx, f.grantPrincipal, Target{Node: f.tn, InboundID: "t-other", Address: "10.1.0.5:443"}, NetworkTCP)
	wantCode(t, err, ErrTargetUnknown)
	// The record moves to another address: the lease to the old one ends.
	f.members[f.p][1] = member(f.tn, f.p, tlsInbound(f.tn, "t-main", "10.1.0.8:443"))
	f.publish()
	if f.verifier.Still(f.grantPrincipal, verified) {
		t.Fatal("a verification holds after its record changed")
	}
	// The target leaves the directory.
	f.members[f.p] = f.members[f.p][:1]
	f.publish()
	if f.verifier.Still(f.grantPrincipal, verified) {
		t.Fatal("a verification holds after its target left")
	}
	f.members[f.p] = append(f.members[f.p], member(f.tn, f.p, tlsInbound(f.tn, "t-main", "10.1.0.5:443", "t.example:443")))
	f.publish()
	if !f.verifier.Still(f.grantPrincipal, verified) {
		t.Fatal("the same record again does not hold")
	}
	// The address becomes one this node always refuses.
	f.locals = []netip.Addr{netip.MustParseAddr("10.1.0.5")}
	f.now = f.now.Add(localAddressTTL)
	if f.verifier.Still(f.grantPrincipal, verified) {
		t.Fatal("a verification holds for a local address")
	}
}

func TestVerifyResolvesAPublishedNameOnceAndDialsWhatItProbed(t *testing.T) {
	f := newFixture(t)
	f.answers["t.example"] = []netip.Addr{netip.MustParseAddr("10.1.0.12"), netip.MustParseAddr("10.1.0.11")}
	verified, err := f.verifier.VerifyAddress(context.Background(), f.realmPr, "T.Example.", 443, NetworkTCP)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Address != "t.example:443" || verified.Dial != netip.MustParseAddrPort("10.1.0.11:443") {
		t.Fatalf("verified = %+v", verified)
	}
	probe := f.lastProbe(t)
	if probe.Address != "10.1.0.11:443" || probe.Locator.Locators[0].Address != "10.1.0.11:443" || probe.Locator.Security.TLSServerName != "t.example" {
		t.Fatalf("probe = %+v", probe)
	}
	delete(f.answers, "t.example")
	_, err = f.verifier.VerifyAddress(context.Background(), f.realmPr, "t.example", 443, NetworkTCP)
	wantCode(t, err, ErrTargetUnverified)
}

func TestConcurrentRequestsShareOneProbe(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	f.verifier.probe = ProberFunc(func(context.Context, Probe) error {
		f.probes.Add(1)
		<-release
		return nil
	})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.verifier.VerifyAddress(context.Background(), f.realmPr, "10.1.0.5", 443, NetworkTCP)
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.probes.Load() != 1 {
		t.Fatalf("probes = %d, want 1", f.probes.Load())
	}
}

func TestAnAbandonedProbeIsNotCachedAsAFailure(t *testing.T) {
	f := newFixture(t)
	started := make(chan struct{})
	f.verifier.probe = ProberFunc(func(ctx context.Context, _ Probe) error {
		f.probes.Add(1)
		if f.probes.Load() == 1 {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.verifier.VerifyAddress(ctx, f.realmPr, "10.1.0.5", 443, NetworkTCP)
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; err == nil {
		t.Fatal("an abandoned verification succeeded")
	}
	if _, err := f.verifier.VerifyAddress(context.Background(), f.realmPr, "10.1.0.5", 443, NetworkTCP); err != nil {
		t.Fatalf("the next request was refused by an abandoned probe: %v", err)
	}
}

func TestProbesAreBoundedInFlight(t *testing.T) {
	f := newFixture(t)
	var inflight, peak atomic.Int32
	release := make(chan struct{})
	f.verifier.probe = ProberFunc(func(context.Context, Probe) error {
		now := inflight.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		<-release
		inflight.Add(-1)
		return nil
	})
	var addresses []string
	for i := range 2 * MaxConcurrentProbes {
		addresses = append(addresses, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 5, 0, byte(i + 1)}), 443).String())
	}
	f.members[f.p][1] = member(f.tn, f.p, tlsInbound(f.tn, "t-main", addresses...))
	f.publish()
	var wg sync.WaitGroup
	for _, address := range addresses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ap := netip.MustParseAddrPort(address)
			_, _ = f.verifier.VerifyAddress(context.Background(), f.realmPr, ap.Addr().String(), ap.Port(), NetworkTCP)
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if peak.Load() > MaxConcurrentProbes {
		t.Fatalf("peak probes = %d, want at most %d", peak.Load(), MaxConcurrentProbes)
	}
}

func TestTargetErrorsNameNothing(t *testing.T) {
	for _, err := range []error{ErrTargetUnknown, ErrTargetRefused, ErrTargetUnverified} {
		var coded *TargetError
		if !errors.As(err, &coded) || !strings.HasPrefix(coded.PublicErrorCode(), "transit.") {
			t.Fatalf("%v has no transit code", err)
		}
		if strings.ContainsAny(err.Error(), "0123456789:") && !strings.HasPrefix(err.Error(), "transit: ") {
			t.Fatalf("%q carries detail", err.Error())
		}
	}
}

// An account the data plane has not re-classed yet is still a realm or grant
// account there; the verifier itself holds the epochs (12 §12.2, no grace
// period). After its realm or, for a grant, the grantee rotates, neither a
// nesting dial nor a mapping is had on the old account, and a target proven
// for it no longer holds.
func TestVerifyRefusesAccountsOfReplacedEpochs(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		principal func(f *fixture) realm.Principal
		rotate    func(f *fixture) realm.RealmID
	}{
		{"realm account after its realm rotated", func(f *fixture) realm.Principal { return f.realmPr }, func(f *fixture) realm.RealmID { return f.p }},
		{"grant after the granting realm rotated", func(f *fixture) realm.Principal { return f.grantPrincipal }, func(f *fixture) realm.RealmID { return f.p }},
		{"grant after the grantee rotated", func(f *fixture) realm.Principal { return f.grantPrincipal }, func(f *fixture) realm.RealmID { return f.c }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			principal := tc.principal(f)
			verified, err := f.verifier.VerifyAddress(ctx, principal, "10.1.0.5", 443, NetworkTCP)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.keys.Install(tc.rotate(f), realm.FirstEpoch+1, newKey(t), f.now); err != nil {
				t.Fatal(err)
			}
			f.publish()
			probes := f.probes.Load()
			_, err = f.verifier.VerifyAddress(ctx, principal, "10.1.0.5", 443, NetworkTCP)
			wantCode(t, err, ErrPrincipal)
			_, err = f.verifier.VerifyLocator(ctx, principal, Target{Node: f.tn, InboundID: "t-main", Address: "10.1.0.5:443"}, NetworkTCP)
			wantCode(t, err, ErrPrincipal)
			if f.verifier.Still(principal, verified) {
				t.Fatal("a proof made for a replaced account still holds")
			}
			if f.probes.Load() != probes {
				t.Fatal("a replaced account made this node probe")
			}
		})
	}
	// A grant to a realm this node's realm does not recognise is refused even
	// with keys held: S is P's sibling.
	f := newFixture(t)
	if err := f.keys.Install(f.s, realm.FirstEpoch, newKey(t), f.now); err != nil {
		t.Fatal(err)
	}
	f.publish()
	sibling := f.grantPrincipal
	sibling.Grantee = f.s
	_, err := f.verifier.VerifyAddress(ctx, sibling, "10.1.0.5", 443, NetworkTCP)
	wantCode(t, err, ErrPrincipal)
}
