package transit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// treeVerifier is the target verifier of the relay node name on tree, with
// a prober that accepts every dial and counts them.
type treeVerifier struct {
	verifier *Verifier
	snapshot atomic.Pointer[Snapshot]
	probes   atomic.Int32
}

func newTreeVerifier(t *testing.T, tree *realmtest.Tree, name string) *treeVerifier {
	t.Helper()
	v := &treeVerifier{}
	v.snapshot.Store(treeSnapshot(t, tree, name))
	verifier, err := NewVerifier(Config{
		Snapshot: v.snapshot.Load,
		Probe: ProberFunc(func(context.Context, Probe) error {
			v.probes.Add(1)
			return nil
		}),
		LocalAddresses: func() []netip.Addr { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	v.verifier = verifier
	return v
}

// usableIn5 is the 10 §4.4 matrix reduced to what may be used directly:
// full control or direct forward ("member" included). Rows are the realm
// whose tier counts, columns the target realm.
var usableIn5 = map[string]string{
	"P": "PSC",
	"S": "PS",
	"C": "PCDE",
	"D": "CDE",
	"E": "CDE",
}

func realmName(name string) string { return strings.ToUpper(name[:1]) }

// TestRelayTargetsFollowEverySegmentOfTheExampleTree is 14 WP5.2 on F-tree5:
// for every relay node, every account it serves (its realm's, and the
// forward grant of every descendant realm it recognises) and every other
// node of the tree, a mapping or nesting target is granted exactly when the
// relay's own tier reaches the target (13 §5.4 rule 3) and so does the
// tier of the account's realm: the descendant's for a grant. Nothing is
// dialled for a refused target.
func TestRelayTargetsFollowEverySegmentOfTheExampleTree(t *testing.T) {
	tree := exampleTree5(t)
	// The accounts each relay's inbounds carry (12 §9.2): its realm's,
	// and the grants of the descendants its realm recognises.
	grantees := map[string][]string{"p1": {"s1", "c1"}, "s1": nil, "c1": {"d1", "e1"}, "d1": {"e1"}, "e1": nil}
	targets := []string{"p1", "p2", "s1", "c1", "c2", "d1", "e1"}
	for relay, granted := range grantees {
		v := newTreeVerifier(t, tree, relay)
		principals := []struct {
			name      string
			acting    string
			principal realm.Principal
		}{{"realm", realmName(relay), realmPrincipal(tree, relay)}}
		for _, grantee := range granted {
			principals = append(principals, struct {
				name      string
				acting    string
				principal realm.Principal
			}{"grant " + realmName(grantee), realmName(grantee), grantPrincipal(tree, relay, grantee)})
		}
		for _, p := range principals {
			for _, target := range targets {
				if target == relay {
					continue
				}
				targetRealm := realmName(target)
				relayReaches := strings.Contains(usableIn5[realmName(relay)], targetRealm)
				actingReaches := strings.Contains(usableIn5[p.acting], targetRealm)
				visible := tree.Decision(relay, target).Tier != realm.TierInvisible
				before := v.probes.Load()
				ref := Target{Node: tree.Node(target).ID, InboundID: treeInbound(target), Address: treeAddress(tree, target)}
				verified, err := v.verifier.VerifyLocator(context.Background(), p.principal, ref, NetworkTCP)
				host, port := splitTestAddress(t, ref.Address)
				_, nestErr := v.verifier.VerifyAddress(context.Background(), p.principal, host, port, NetworkTCP)
				label := relay + " for " + p.name + " -> " + target
				switch {
				case !visible:
					if !errors.Is(err, ErrTargetUnknown) || !errors.Is(nestErr, ErrTargetUnknown) {
						t.Errorf("%s: map %v, nest %v; want unknown", label, err, nestErr)
					}
				case !relayReaches:
					if !errors.Is(err, ErrTargetUnverified) || !errors.Is(nestErr, ErrTargetUnverified) {
						t.Errorf("%s: map %v, nest %v; want unverified (the relay holds no credential)", label, err, nestErr)
					}
				case !actingReaches:
					if !errors.Is(err, ErrTargetTier) || !errors.Is(nestErr, ErrTargetTier) {
						t.Errorf("%s: map %v, nest %v; want refused for the requester's tier", label, err, nestErr)
					}
				default:
					if err != nil || nestErr != nil || verified.Node != ref.Node {
						t.Errorf("%s: map %v, nest %v; want verified", label, err, nestErr)
					}
				}
				if (!visible || !relayReaches || !actingReaches) && v.probes.Load() != before {
					t.Errorf("%s: a refused target was dialled", label)
				}
			}
		}
	}
}

func splitTestAddress(t *testing.T, address string) (string, uint16) {
	t.Helper()
	parsed, err := netip.ParseAddrPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Addr().String(), parsed.Port()
}

// TestAncestorRelaysADescendantWithItsGrant is 15 transit/tree-relay at the
// relay on F-chain4: a1 serves D's forward grant as transit to every node D
// may use (c1, b1, a2), each proved with a1's own credential, and D's grant
// is not a way to a1's own addresses.
func TestAncestorRelaysADescendantWithItsGrant(t *testing.T) {
	tree := exampleChain4(t)
	v := newTreeVerifier(t, tree, "a1")
	grant := grantPrincipal(tree, "a1", "d1")
	for _, target := range []string{"c1", "b1", "a2"} {
		ref := Target{Node: tree.Node(target).ID, InboundID: treeInbound(target), Address: treeAddress(tree, target)}
		verified, err := v.verifier.VerifyLocator(context.Background(), grant, ref, NetworkTCP)
		if err != nil || verified.Node != ref.Node || verified.Tree != grant.Tree {
			t.Fatalf("a1 for D's grant -> %s: %+v %v", target, verified, err)
		}
		if !v.verifier.Still(grant, verified) {
			t.Fatalf("a1 for D's grant -> %s: the proof does not hold", target)
		}
	}
	if v.probes.Load() != 3 {
		t.Fatalf("probes = %d, want one per target", v.probes.Load())
	}
	// a1's own inbound is never a target, whoever asks.
	own := Target{Node: tree.Node("a1").ID, InboundID: treeInbound("a1"), Address: treeAddress(tree, "a1")}
	var refusal *TargetError
	if _, err := v.verifier.VerifyLocator(context.Background(), grant, own, NetworkTCP); !errors.As(err, &refusal) || v.probes.Load() != 3 {
		t.Fatalf("a1's own inbound: %v, probes %d", err, v.probes.Load())
	}
}

// TestMarkBetweenGranteeAndTargetEndsTheProof: c1 relays D to p1 while C is
// unmarked. Once P marks C last layer, C still recognises D and still
// reaches p1 itself, but D no longer reaches p1 directly (10 §6): the proof
// stops holding, so the lease made on it is revoked (13 §5.5) and the next
// request is refused.
func TestMarkBetweenGranteeAndTargetEndsTheProof(t *testing.T) {
	tree := exampleTree5(t)
	c := tree.Node("c1").Realm()
	tree.UnmarkLastLayer(c)
	v := newTreeVerifier(t, tree, "c1")
	grant := grantPrincipal(tree, "c1", "d1")
	ref := Target{Node: tree.Node("p1").ID, InboundID: treeInbound("p1"), Address: treeAddress(tree, "p1")}
	verified, err := v.verifier.VerifyLocator(context.Background(), grant, ref, NetworkTCP)
	if err != nil {
		t.Fatalf("unmarked: c1 for D's grant -> p1: %v", err)
	}
	tree.MarkLastLayer(c)
	v.snapshot.Store(treeSnapshot(t, tree, "c1"))
	if !v.verifier.Still(realmPrincipal(tree, "c1"), Verified{Tree: verified.Tree, Node: verified.Node, InboundID: verified.InboundID,
		Address: verified.Address, Dial: verified.Dial, Network: verified.Network, Digest: verified.Digest}) {
		t.Fatal("c1's own account lost p1, which C still reaches")
	}
	if v.verifier.Still(grant, verified) {
		t.Fatal("the proof for D's grant still holds after the mark")
	}
	if _, err := v.verifier.VerifyLocator(context.Background(), grant, ref, NetworkTCP); !errors.Is(err, ErrTargetTier) {
		t.Fatalf("marked: c1 for D's grant -> p1: %v", err)
	}
}

// TestNoTargetAcrossTrees: m is a member of two trees. An account of tree X
// on m reaches only targets of tree X: a node of tree Y, even at an address
// a tree X node also publishes, is not a target for it (10 §3.6).
func TestNoTargetAcrossTrees(t *testing.T) {
	x := exampleChain4(t, realmtest.Seed(1))
	y := exampleChain4(t, realmtest.Seed(2))
	// m is a1 in tree X and, with the same NodeID, a member of tree Y's A.
	mx := treeSnapshot(t, x, "a1")
	my := treeSnapshot(t, y, "a1")
	for _, held := range my.Keys.Realms() {
		epochs := my.Keys.Epochs(held)
		for index := len(epochs) - 1; index >= 0; index-- {
			if err := mx.Keys.Install(held, epochs[index].Epoch, epochs[index].Key, x.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, grant := range my.Keys.Grants() {
		if err := mx.Keys.InstallGrant(grant); err != nil {
			t.Fatal(err)
		}
	}
	yView := my.Trees[0]
	// Move tree Y's members onto their own addresses, except y's b1, which
	// publishes the address x's c1 publishes.
	for ri := range yView.Realms {
		for mi := range yView.Realms[ri].Members {
			m := &yView.Realms[ri].Members[mi]
			if m.Node == y.Node("a1").ID {
				m.Node = x.Node("a1").ID
			}
			for ii := range m.Inbounds {
				for li := range m.Inbounds[ii].Locators {
					address := "10.30.0." + strings.TrimPrefix(m.Inbounds[ii].Locators[li].Address, "10.20.0.")
					if m.Node == y.Node("b1").ID {
						address = treeAddress(x, "c1")
					}
					m.Inbounds[ii].Locators[li].Address = address
				}
				m.Inbounds[ii].NodeID = m.Node
			}
		}
	}
	for ri := range yView.Tree.Realms {
		for mi, node := range yView.Tree.Realms[ri].Members {
			if node == y.Node("a1").ID {
				yView.Tree.Realms[ri].Members[mi] = x.Node("a1").ID
			}
		}
	}
	both := &Snapshot{Self: x.Node("a1").ID, Trees: append(mx.Trees, yView), Keys: mx.Keys}
	verifier, err := NewVerifier(Config{Snapshot: func() *Snapshot { return both },
		Probe: ProberFunc(func(context.Context, Probe) error { return nil }), LocalAddresses: func() []netip.Addr { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	xGrant := grantPrincipal(x, "a1", "d1")
	yb1 := Target{Node: y.Node("b1").ID, InboundID: treeInbound("b1"), Address: treeAddress(x, "c1")}
	if _, err := verifier.VerifyLocator(context.Background(), xGrant, yb1, NetworkTCP); !errors.Is(err, ErrTargetUnknown) {
		t.Fatalf("tree X's grant -> tree Y's b1: %v", err)
	}
	host, port := splitTestAddress(t, treeAddress(x, "c1"))
	verified, err := verifier.VerifyAddress(context.Background(), xGrant, host, port, NetworkTCP)
	if err != nil || verified.Node != x.Node("c1").ID || verified.Tree != xGrant.Tree {
		t.Fatalf("tree X's grant at the shared address: %+v %v; want tree X's c1", verified, err)
	}
	// Tree Y's own grant reaches its b1 there, and never tree X's c1.
	yGrant := grantPrincipal(y, "a1", "d1")
	verified, err = verifier.VerifyAddress(context.Background(), yGrant, host, port, NetworkTCP)
	if err != nil || verified.Node != identity.NodeID(y.Node("b1").ID) || verified.Tree != yGrant.Tree {
		t.Fatalf("tree Y's grant at the shared address: %+v %v; want tree Y's b1", verified, err)
	}
}
