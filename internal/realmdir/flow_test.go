package realmdir

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// productionEnv is n's environment with the production evaluator.
func (n *node) productionEnv() Env { return Env{Keys: n.keys, Now: testNow} }

// 10 §5 and 12 §4.1 with realm.Evaluate itself: each node's directory view
// lists the realms of the table, D and E mark P as reached through C, and P
// and S do not know that C has children.
func TestExampleTreeViewsWithTheProductionEvaluator(t *testing.T) {
	x := exampleTree(t)
	name := map[realm.RealmID]string{x.P: "P", x.S: "S", x.C: "C", x.D: "D", x.E: "E"}
	want := map[*node][]string{
		x.p1: {"C", "P", "S"}, x.p2: {"C", "P", "S"}, x.s1: {"C", "P", "S"},
		x.c1: {"C", "D", "E", "P", "S"}, x.d1: {"C", "D", "E", "P", "S"}, x.e1: {"C", "D", "E", "P", "S"},
	}
	for n, realms := range want {
		v, err := n.dir.View(n.productionEnv())
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range v.Realms {
			got = append(got, name[r.ID])
			decision := realm.Evaluate(n.realm, r.ID, v.Tree)
			if !decision.Tier.Valid() || decision.Tier == realm.TierInvisible {
				t.Errorf("%s lists %s with tier %q", n.name, name[r.ID], decision.Tier)
			}
			if r.ID == x.P && (n.realm == x.D || n.realm == x.E) && (decision.Tier != realm.TierViaForward || decision.FirstHopRealm != x.C) {
				t.Errorf("%s reaches P as %+v, want via C", n.name, decision)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, realms) {
			t.Errorf("%s sees %v, want %v", n.name, got, realms)
		}
		if n.realm == x.P || n.realm == x.S {
			if c, _ := v.Realm(x.C); c.Parent != x.P || !c.LastLayer {
				t.Errorf("%s sees C as %+v", n.name, c)
			}
			for _, entry := range v.Tree.Realms {
				if entry.Parent == x.C {
					t.Errorf("%s knows a child of C", n.name)
				}
			}
		}
	}
}

// grantFor is a forward-grant payload with a well-formed ciphertext; the
// directory never opens it.
func grantFor(ancestor realm.RealmID, granteeEpoch realm.Epoch, label string) ForwardGrant {
	raw := sha256.Sum256([]byte("wrapped " + label))
	sealed := append(raw[:], raw[:realmkey.WrappedGrantSize-len(raw)]...)
	return ForwardGrant{Ancestor: ancestor, AncestorEpoch: 1, GranteeEpoch: granteeEpoch, Ciphertext: base64.RawURLEncoding.EncodeToString(sealed)}
}

// signersOf maps each head to the author of its record in n's directory.
func signersOf(t *testing.T, n *node, heads []Head) map[identity.NodeID][]Head {
	t.Helper()
	out := map[identity.NodeID][]Head{}
	for _, head := range heads {
		state, ok := n.dir.State(head.Realm)
		if !ok {
			t.Fatalf("%s offers a head of a realm it does not store", n.name)
		}
		view, ok := state.Lookup(head.Stream, testNow)
		if !ok {
			t.Fatalf("%s offers an unknown stream", n.name)
		}
		signer := identity.NodeID(view.Header.SignerNodeID)
		out[signer] = append(out[signer], head)
	}
	return out
}

// 12 §5.3, parent to child: the parent pushes view(parent) down, less what
// the child's subtree wrote; a grant record goes only to the realm it
// grants (12 §2.1).
func TestDownSetLeavesOutTheChildSubtreeAndForeignGrants(t *testing.T) {
	x := exampleTree(t)
	x.p1.publish(t, x.C, grantFor(x.P, 1, "P to C"))
	x.p1.publish(t, x.S, grantFor(x.P, 1, "P to S"))

	heads, err := x.p1.dir.DownSet(x.p1.env(), realmPrincipal(x.C))
	if err != nil {
		t.Fatal(err)
	}
	bySigner := signersOf(t, x.p1, heads)
	if len(bySigner[x.c1.id]) != 0 {
		t.Fatal("the parent pushes the child's own records back down")
	}
	for _, n := range []*node{x.p1, x.p2, x.s1} {
		if len(bySigner[n.id]) == 0 {
			t.Fatalf("records of %s are not pushed down to C", n.name)
		}
	}
	kinds := map[realm.RealmID][]addressbook.Kind{}
	for _, head := range heads {
		state, _ := x.p1.dir.State(head.Realm)
		view, _ := state.Lookup(head.Stream, testNow)
		kinds[head.Realm] = append(kinds[head.Realm], view.Header.Kind)
	}
	if !slices.Contains(kinds[x.C], addressbook.ForwardGrant) || !slices.Contains(kinds[x.C], addressbook.ChildLink) {
		t.Fatal("the grant to C or the link P→C is not pushed down to C")
	}
	if slices.Contains(kinds[x.S], addressbook.ForwardGrant) {
		t.Fatal("the grant to S is pushed down to C")
	}
	streams := make([]addressbook.Digest, 0, len(heads))
	for _, head := range heads {
		streams = append(streams, head.Stream)
	}
	bundle, err := x.p1.dir.PushBundle(x.p1.env(), realmPrincipal(x.C), streams)
	if err != nil || len(bundle.Records) != len(heads) {
		t.Fatalf("the push bundle holds %d of %d records: %v", len(bundle.Records), len(heads), err)
	}
	if result := x.c1.ingest(t, FromServedPeer(realmPrincipal(x.C)), bundle); len(result.Skipped) != 0 || result.Applied != 1 {
		t.Fatalf("the child refused the parent's push: %+v", result)
	}

	// One layer down: C pushes P, S and its own records to D, never D's or
	// E's.
	heads, err = x.c1.dir.DownSet(x.c1.env(), realmPrincipal(x.D))
	if err != nil {
		t.Fatal(err)
	}
	bySigner = signersOf(t, x.c1, heads)
	if len(bySigner[x.d1.id]) != 0 || len(bySigner[x.e1.id]) != 0 {
		t.Fatal("C pushes D's subtree's own records back down")
	}
	for _, n := range []*node{x.p1, x.s1, x.c1} {
		if len(bySigner[n.id]) == 0 {
			t.Fatalf("records of %s are not pushed down to D", n.name)
		}
	}

	for _, test := range []struct {
		from *node
		to   realm.Principal
	}{
		{x.p1, grantPrincipal(x.P, x.C)}, // a grant is the child's account on the parent
		{x.p1, realmPrincipal(x.P)},      // own realm: that is the member exchange
		{x.c1, realmPrincipal(x.P)},      // upwards
		{x.p1, realmPrincipal(x.D)},      // past the last layer
		{x.c1, realmPrincipal(x.S)},      // a sibling
	} {
		if _, err := test.from.dir.DownSet(test.from.env(), test.to); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s pushes down as %+v: %v", test.from.name, test.to, err)
		}
	}
}

// 11 §7: the grants in force for a held grantee, written by members of a
// recognising ancestor; nothing for a realm whose key is not held.
func TestForwardGrantsAreReadForHeldGranteesOnly(t *testing.T) {
	x := exampleTree(t)
	record := x.p1.publish(t, x.C, grantFor(x.P, 1, "P to C"))
	x.c1.ingest(t, FromServedPeer(realmPrincipal(x.C)), bundleOf(record))
	for _, n := range []*node{x.p1, x.c1} {
		grants, err := n.dir.ForwardGrants(n.env(), x.C)
		if err != nil || len(grants) != 1 || grants[0].Ancestor != x.P || grants[0].GranteeEpoch != 1 {
			t.Fatalf("%s reads the grants to C as %+v, %v", n.name, grants, err)
		}
	}
	// D does not hold K(C): the record cannot even be stored there.
	if result := x.d1.ingest(t, FromServedPeer(realmPrincipal(x.D)), bundleOf(record)); result.Applied != 0 {
		t.Fatal("a grant to C was stored by D")
	}
	if grants, err := x.d1.dir.ForwardGrants(x.d1.env(), x.C); err != nil || len(grants) != 0 {
		t.Fatalf("D reads grants to C: %+v, %v", grants, err)
	}
	// A grant naming an ancestor its author is not a member of is refused.
	forged, err := x.c1.dir.Sign(x.c1.env(), x.c1.signer, x.D, grantFor(x.P, 1, "C as P to D"))
	if err != nil {
		t.Fatal(err)
	}
	if result := x.d1.ingest(t, FromServedPeer(realmPrincipal(x.D)), bundleOf(forged)); result.Applied != 0 {
		t.Fatal("a grant written in the name of an ancestor the author is not in was stored")
	}
	if grants, _ := x.d1.dir.ForwardGrants(x.d1.env(), x.D); len(grants) != 0 {
		t.Fatalf("D reads forged grants %+v", grants)
	}
}
