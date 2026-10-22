package realmdir

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// threeMembers is one realm X with members a, b and c that have exchanged
// their profiles, presence and locators.
func threeMembers(t *testing.T) (realm.RealmID, *node, *node, *node) {
	t.Helper()
	X := realmID("X")
	a, b, c := newNode(t, "a", X), newNode(t, "b", X), newNode(t, "c", X)
	var records []addressbook.SignedRecord
	for _, n := range []*node{a, b, c} {
		records = append(records, n.publish(t, X, n.profile()), n.publish(t, X, MemberPresence{NodeID: n.id}),
			n.publish(t, X, n.locator("node-main", "198.51.100.7:443", "10.0.0.7:443")))
	}
	for _, n := range []*node{a, b, c} {
		n.ingest(t, FromServedPeer(realmPrincipal(X)), bundleOf(records...))
	}
	return X, a, b, c
}

func memberOf(t *testing.T, v View, id realm.RealmID, node identity.NodeID) Member {
	t.Helper()
	r, ok := v.Realm(id)
	if !ok {
		t.Fatal("realm not in view")
	}
	for _, m := range r.Members {
		if m.Node == node {
			return m
		}
	}
	t.Fatalf("%s is not a member", node)
	return Member{}
}

func TestSingleRealmMembersSeeEachOther(t *testing.T) {
	X, a, b, c := threeMembers(t)
	for _, n := range []*node{a, b, c} {
		v := n.view(t)
		r, _ := v.Realm(X)
		if len(r.Members) != 3 || !r.Held || r.Epoch != 1 {
			t.Fatalf("%s sees %d members", n.name, len(r.Members))
		}
		m := memberOf(t, v, X, b.id)
		if m.Behind || m.Presence == nil || len(m.Inbounds) != 1 || m.Profile == nil || m.Profile.DisplayName != "b" {
			t.Fatalf("%s sees b as %+v", n.name, m)
		}
	}
	joined := 0
	for _, event := range a.dir.Events(X) {
		if event.Kind == EventMemberJoined {
			joined++
		}
	}
	if joined != 3 {
		t.Fatalf("a logged %d joins", joined)
	}
}

// 12 §16: a record written in another node's name is rejected.
func TestForgedRecordOfAnotherNodeIsRejected(t *testing.T) {
	X, a, b, mallory := threeMembers(t)
	if _, err := addressbook.Sign(addressbook.Header{SignerNodeID: string(b.id)}, nil, mallory.signer, testMAC{X, 1}, addressbook.DefaultLimits()); err == nil {
		t.Fatal("signed in another node's name")
	}
	// mallory's own record claiming b's node in the payload.
	fake := b.locator("node-main", "192.0.2.66:443")
	if _, err := mallory.dir.Sign(mallory.env(), mallory.signer, X, fake); err == nil {
		t.Fatal("payload naming another node was signed")
	}
	// b's genuine record re-signed by mallory over the same body.
	genuine, err := b.dir.Sign(b.env(), b.signer, X, b.locator("node-main", "192.0.2.66:443"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(genuine.Bytes(), &fields)
	delete(fields, "signature")
	body, _ := json.Marshal(fields)
	body, _ = addressbook.CanonicalPayload(body)
	signature, _ := mallory.signer.SignRecord(append([]byte("xtier/realm-directory/signed-envelope/v2\x00"), body...))
	fields["signature"] = mustJSON(t, base64.RawURLEncoding.EncodeToString(signature))
	forged, _ := addressbook.CanonicalPayload(mustJSON(t, fields))
	result := a.ingest(t, FromServedPeer(realmPrincipal(X)), Bundle{Format: BundleFormat, Records: []json.RawMessage{forged}})
	if result.Applied != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != SkipSignature {
		t.Fatalf("forged record accepted: %+v", result)
	}
	if m := memberOf(t, a.view(t), X, b.id); m.Inbounds[0].Locators[0].Address != "198.51.100.7:443" {
		t.Fatal("forgery changed b's locator")
	}
}

// 12 §16: a new record bound to a retired epoch is rejected, and a stranger
// without the key cannot write at all.
func TestRecordBoundToAnOldEpochIsRejected(t *testing.T) {
	X, a, b, _ := threeMembers(t)
	b.keys.held[X] = 1
	late := b.locator("node-late", "198.51.100.9:443")
	record, err := b.dir.Sign(b.env(), b.signer, X, late)
	if err != nil {
		t.Fatal(err)
	}
	a.keys.held[X] = 2
	result := a.ingest(t, FromServedPeer(realmPrincipal(X)), bundleOf(record))
	if result.Applied != 0 || result.Skipped[0].Reason != SkipBinding {
		t.Fatalf("old-epoch record accepted: %+v", result)
	}
	// A record from a realm this node does not hold is never vouched for in
	// its own realm.
	stranger := newNode(t, "stranger", realmID("elsewhere"))
	stranger.keys.held[X] = 1
	record, err = stranger.dir.Sign(stranger.env(), stranger.signer, X, stranger.profile())
	if err != nil {
		t.Fatal(err)
	}
	delete(a.keys.held, X)
	result = a.ingest(t, FromServedPeer(realmPrincipal(X)), bundleOf(record))
	if result.Applied != 0 || result.Skipped[0].Reason != SkipAuthority {
		t.Fatalf("unbound record of the node's own realm accepted: %+v", result)
	}
}

// 12 §16: expired records do not enter the topology.
func TestExpiredRecordsLeaveTheView(t *testing.T) {
	X, a, b, _ := threeMembers(t)
	env := a.env()
	env.Now = testNow.Add(PresenceLifetime + time.Second)
	v, err := a.dir.View(env)
	if err != nil {
		t.Fatal(err)
	}
	if m := memberOf(t, v, X, b.id); m.Presence != nil || len(m.Inbounds) != 1 {
		t.Fatal("expired presence still shown")
	}
	env.Now = testNow.Add(LocatorLifetime + time.Second)
	v, _ = a.dir.View(env)
	m := memberOf(t, v, X, b.id)
	if len(m.Inbounds) != 0 || !m.ProfileExpired {
		t.Fatal("expired locator or profile still in use")
	}
}

func TestBehindMemberIsListedButNotUsed(t *testing.T) {
	X, a, b, c := threeMembers(t)
	a.keys.held[X] = 2
	a.keys.rosters[X] = []identity.NodeID{a.id, b.id, c.id}
	a.publish(t, X, a.profile())
	v := a.view(t)
	m := memberOf(t, v, X, b.id)
	if !m.Behind || m.Profile == nil || m.ProfileEpoch != 1 || len(m.Inbounds) != 0 || m.Presence != nil {
		t.Fatalf("behind member shown as %+v", m)
	}
	if self := memberOf(t, v, X, a.id); self.Behind {
		t.Fatal("member that republished is still behind")
	}
	todo, err := b.dir.Republish(Env{Keys: &testKeys{held: map[realm.RealmID]realm.Epoch{X: 2}}, Evaluate: refEvaluate, Now: testNow}, X, b.id)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[addressbook.Kind]int{}
	for _, payload := range todo {
		kinds[payload.Kind()]++
	}
	if kinds[addressbook.MemberProfile] != 1 || kinds[addressbook.MemberPresence] != 1 || kinds[addressbook.InboundLocator] != 1 {
		t.Fatalf("republish lists %v", kinds)
	}
}

func TestSignAdvancesTheStreamAndRestartsPerEpoch(t *testing.T) {
	X, a, _, _ := threeMembers(t)
	first := a.publish(t, X, MemberPresence{NodeID: a.id, MappingCapacity: 1})
	second := a.publish(t, X, MemberPresence{NodeID: a.id, MappingCapacity: 2})
	if second.Header().Sequence != first.Header().Sequence+1 || second.Header().PreviousDigest != first.Digest() {
		t.Fatal("stream did not advance")
	}
	a.keys.held[X] = 2
	a.publish(t, X, a.profile())
	third := a.publish(t, X, MemberPresence{NodeID: a.id, MappingCapacity: 3})
	if third.Header().Sequence != 1 || third.Header().RealmEpoch != 2 || third.Header().PreviousDigest != second.Digest() {
		t.Fatal("new epoch did not restart the sequence")
	}
	if _, err := a.dir.Sign(a.env(), a.signer, realmID("not-held"), a.profile()); !errors.Is(err, ErrNotHeld) {
		t.Fatal("signed for a realm whose key is not held")
	}
	removal := a.publish(t, X, LocatorRemoval{InboundID: "node-main", Tombstone: true})
	if !strings.Contains(string(removal.Bytes()), `"tombstone":true`) {
		t.Fatal("locator removal not a tombstone")
	}
	if m := memberOf(t, a.view(t), X, a.id); len(m.Inbounds) != 0 {
		t.Fatal("withdrawn inbound still listed")
	}
}

func TestForkIsLoggedAndConverges(t *testing.T) {
	X, a, b, c := threeMembers(t)
	one, err := b.dir.Sign(b.env(), b.signer, X, MemberPresence{NodeID: b.id, MappingCapacity: 1})
	if err != nil {
		t.Fatal(err)
	}
	two, err := b.dir.Sign(b.env(), b.signer, X, MemberPresence{NodeID: b.id, MappingCapacity: 2})
	if err != nil {
		t.Fatal(err)
	}
	a.ingest(t, FromServedPeer(realmPrincipal(X)), bundleOf(one, two))
	result := c.ingest(t, FromServedPeer(realmPrincipal(X)), bundleOf(two, one))
	if result.Forks != 1 {
		t.Fatalf("fork not reported: %+v", result)
	}
	if memberOf(t, a.view(t), X, b.id).Presence.MappingCapacity != memberOf(t, c.view(t), X, b.id).Presence.MappingCapacity {
		t.Fatal("nodes kept different branches of a fork")
	}
	events := c.dir.Events(X)
	if last := events[len(events)-1]; last.Kind != EventRecordFork || last.Node != b.id {
		t.Fatal("fork event missing")
	}
}

// 12 §5.4, §10.2: who may pull, and what. Stale and user principals and
// principals of another tree get nothing; forward grants go only to holders
// of their home realm's key.
func TestServeRulesFollowThePrincipal(t *testing.T) {
	x := exampleTree(t)
	grant := x.p1.publish(t, x.C, ForwardGrant{Ancestor: x.P, AncestorEpoch: 1, GranteeEpoch: 1,
		Ciphertext: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 60))})
	x.c1.ingest(t, FromDialedPeer(grantPrincipal(x.P, x.C)), bundleOf(grant))
	stream := grant.Header().StreamID
	has := func(heads []Head) bool {
		return slices.ContainsFunc(heads, func(h Head) bool { return h.Stream == stream })
	}
	for _, p := range []realm.Principal{
		{Class: realm.ClassStale, Tree: realm.TreeOf(x.P), Realm: x.P, Epoch: 1},
		{Class: realm.ClassUser},
		realmPrincipal(x.C),      // an account of another realm on P's node
		grantPrincipal(x.P, x.D), // a grant P never issues (D is below the last layer)
		grantPrincipal(x.C, x.P), // an ancestor posing as grantee
		realmPrincipal(realmID("other-tree")),
	} {
		if _, err := x.p1.dir.Summary(x.p1.env(), p); !errors.Is(err, ErrForbidden) {
			t.Errorf("principal %+v was served", p)
		}
		if _, err := x.p1.dir.Fetch(x.p1.env(), p, []addressbook.Digest{stream}); !errors.Is(err, ErrForbidden) {
			t.Errorf("principal %+v could fetch", p)
		}
	}
	heads, err := x.p1.dir.Summary(x.p1.env(), grantPrincipal(x.P, x.C))
	if err != nil || !has(heads) {
		t.Fatal("grantee did not get its own grant", err)
	}
	heads, err = x.p1.dir.Summary(x.p1.env(), grantPrincipal(x.P, x.S))
	if err != nil || has(heads) {
		t.Fatal("sibling got another realm's grant", err)
	}
	if bundle, _ := x.p1.dir.Fetch(x.p1.env(), grantPrincipal(x.P, x.S), []addressbook.Digest{stream}); len(bundle.Records) != 0 {
		t.Fatal("sibling fetched another realm's grant")
	}
	heads, err = x.c1.dir.Summary(x.c1.env(), grantPrincipal(x.C, x.D))
	if err != nil || has(heads) {
		t.Fatal("descendant got its ancestor's grant", err)
	}
	// A forward grant is never accepted on a vouching source alone.
	result := x.d1.ingest(t, FromDialedPeer(grantPrincipal(x.C, x.D)), bundleOf(grant))
	if result.Applied != 0 || result.Skipped[0].Reason != SkipAuthority {
		t.Fatal("unverifiable forward grant accepted")
	}
}

// 11 §10.6: an account of an epoch this node no longer holds as current is
// stale, even while the inbound's table still lists it as a realm or grant
// account (between a rotation and the reconcile that re-classes it). It
// neither pulls the view nor vouches for records.
func TestOldEpochAccountsNeitherPullNorVouch(t *testing.T) {
	x := exampleTree(t)
	at := func(p realm.Principal, epoch, granteeEpoch realm.Epoch) realm.Principal {
		p.Epoch, p.GranteeEpoch = epoch, granteeEpoch
		return p
	}
	refused := func(p realm.Principal) bool {
		_, summaryErr := x.p1.dir.Summary(x.p1.env(), p)
		_, fetchErr := x.p1.dir.Fetch(x.p1.env(), p, nil)
		return errors.Is(summaryErr, ErrForbidden) && errors.Is(fetchErr, ErrForbidden)
	}
	// C rotated on p1: the grant derived at C's epoch 1 is stale.
	x.p1.keys.held[x.C] = 2
	if !refused(at(grantPrincipal(x.P, x.C), 1, 1)) {
		t.Error("grant of the grantee's old epoch was served")
	}
	if refused(at(grantPrincipal(x.P, x.C), 1, 2)) {
		t.Error("current grant account refused")
	}
	// P rotated on p1: P's accounts of epoch 1, and of an epoch p1 does not
	// hold yet, are stale.
	x.p1.keys.held[x.P] = 2
	for _, p := range []realm.Principal{at(realmPrincipal(x.P), 1, 0), at(realmPrincipal(x.P), 3, 0), at(grantPrincipal(x.P, x.C), 1, 2)} {
		if !refused(p) {
			t.Errorf("old-epoch principal %+v was served", p)
		}
	}
	if refused(at(realmPrincipal(x.P), 2, 0)) {
		t.Error("current realm account refused")
	}

	// c1 does not hold K(P): records of P are taken only from a source
	// holding C's current key.
	mallory := newNode(t, "mallory", x.P)
	card, err := mallory.dir.Sign(mallory.env(), mallory.signer, x.P, mallory.profile())
	if err != nil {
		t.Fatal(err)
	}
	x.c1.keys.held[x.C] = 2
	for _, source := range []Source{FromServedPeer(realmPrincipal(x.C)), FromDialedPeer(realmPrincipal(x.C)), FromDialedPeer(grantPrincipal(x.P, x.C))} {
		result := x.c1.ingest(t, source, bundleOf(card))
		if result.Applied != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != SkipAuthority {
			t.Fatalf("old-epoch source vouched for a record: %+v", result)
		}
	}
	if result := x.c1.ingest(t, FromServedPeer(at(realmPrincipal(x.C), 2, 0)), bundleOf(card)); result.Applied != 1 {
		t.Fatalf("current source did not vouch: %+v", result)
	}
}

// 12 §5.3: pushing up to an ancestor carries only what it can verify;
// pushing to the own realm or down carries the whole view.
func TestPushSetsFollowTheDirection(t *testing.T) {
	x := exampleTree(t)
	realmsOf := func(heads []Head) []realm.RealmID {
		var out []realm.RealmID
		for _, h := range heads {
			if !slices.Contains(out, h.Realm) {
				out = append(out, h.Realm)
			}
		}
		slices.Sort(out)
		return out
	}
	up, err := x.c1.dir.PushSet(x.c1.env(), grantPrincipal(x.P, x.C))
	if err != nil {
		t.Fatal(err)
	}
	want := []realm.RealmID{x.P, x.S, x.C}
	slices.Sort(want)
	if got := realmsOf(up); !slices.Equal(got, want) {
		t.Fatalf("upward push carries %v", got)
	}
	down, err := x.c1.dir.PushSet(x.c1.env(), realmPrincipal(x.D))
	if err != nil || len(realmsOf(down)) != 5 {
		t.Fatal("downward push is not the whole view", err)
	}
	if _, err := x.c1.dir.PushSet(x.c1.env(), grantPrincipal(x.S, x.C)); !errors.Is(err, ErrForbidden) {
		t.Fatal("push to a realm that issued no grant accepted")
	}
	if _, err := x.d1.dir.PushSet(x.d1.env(), grantPrincipal(x.P, x.D)); !errors.Is(err, ErrForbidden) {
		t.Fatal("push past the last layer accepted")
	}
	streams := make([]addressbook.Digest, 0, len(down))
	for _, head := range down {
		streams = append(streams, head.Stream)
	}
	bundle, err := x.c1.dir.PushBundle(x.c1.env(), grantPrincipal(x.P, x.C), streams)
	if err != nil || len(bundle.Records) != len(up) {
		t.Fatal("push bundle ignored the push set", err)
	}
}

// 10 §3.3: a node with profiles in two realms of one tree is in neither
// roster.
func TestNodeInTwoRealmsIsLeftOut(t *testing.T) {
	x := exampleTree(t)
	dual := newNode(t, "dual", x.C, x.D, x.E)
	inC, err := dual.dir.Sign(dual.env(), dual.signer, x.C, dual.profile())
	if err != nil {
		t.Fatal(err)
	}
	inD, err := dual.dir.Sign(dual.env(), dual.signer, x.D, dual.profile())
	if err != nil {
		t.Fatal(err)
	}
	if result := x.d1.ingest(t, FromDialedPeer(grantPrincipal(x.C, x.D)), bundleOf(inC, inD)); result.Applied != 2 {
		t.Fatalf("fixture records not applied: %+v", result)
	}
	v := x.d1.view(t)
	for _, id := range []realm.RealmID{x.C, x.D} {
		r, ok := v.Realm(id)
		if !ok || len(r.Members) == 0 {
			t.Fatalf("realm %v left the view", id)
		}
		for _, m := range r.Members {
			if m.Node == dual.id {
				t.Fatalf("double member listed in %v", id)
			}
		}
	}
	events := x.d1.dir.Events(x.D)
	if last := events[len(events)-1]; last.Kind != EventDuplicateMembership || last.Node != dual.id {
		t.Fatal("duplicate membership not logged")
	}
}

func TestDirectoryEncodeDecodeRoundTrip(t *testing.T) {
	x := exampleTree(t)
	d, err := x.c1.dir.PutKeyRecord(KeyRecord{Realm: x.C, Kind: KeyRecordRotation, FromEpoch: 1, Digest: strings.Repeat("ab", 32), Wire: []byte("sealed")})
	if err != nil {
		t.Fatal(err)
	}
	d, err = d.ApplyRotations(x.c1.env(), []Rotation{{Realm: x.D, From: 1, To: 2}}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	data, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Encode()
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("directory did not round-trip")
	}
	before, _ := d.View(x.c1.env())
	after, _ := back.View(x.c1.env())
	if !slices.Equal(viewRealms(before), viewRealms(after)) || len(back.KeyRecords(x.C, 1)) != 1 || len(back.Events(x.D)) != len(d.Events(x.D)) {
		t.Fatal("decoded directory differs")
	}
	for _, tamper := range []func([]byte) []byte{
		func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"format":"realm-directory-v1"`), []byte(`"format":"other"`), 1)
		},
		func(b []byte) []byte { return bytes.Replace(b, []byte(`"revision":`), []byte(`"revision":9`), 1) },
		func(b []byte) []byte { return append(b[:len(b)-1], []byte(`,"extra":1}`)...) },
	} {
		if _, err := Decode(tamper(bytes.Clone(data))); err == nil {
			t.Error("tampered directory decoded")
		}
	}
	if bytes.Contains(data, []byte("PRIVATE")) {
		t.Fatal("directory document carries private material")
	}
}

func TestKeyRecordsAreBoundedAndDeduplicated(t *testing.T) {
	d, _ := New(realmID("K"))
	record := KeyRecord{Realm: realmID("K"), Kind: KeyRecordRotation, FromEpoch: 1, Digest: strings.Repeat("0", 64), Wire: []byte{1}}
	d, err := d.PutKeyRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := d.PutKeyRecord(record); err != nil || len(again.KeyRecords(record.Realm, 0)) != 1 {
		t.Fatal("duplicate key record stored twice")
	}
	for _, bad := range []KeyRecord{
		{Realm: record.Realm, Kind: "unknown", FromEpoch: 1, Digest: record.Digest, Wire: []byte{1}},
		{Realm: record.Realm, Kind: KeyRecordRotation, FromEpoch: 0, Digest: record.Digest, Wire: []byte{1}},
		{Realm: record.Realm, Kind: KeyRecordRotation, FromEpoch: 1, Digest: "short", Wire: []byte{1}},
		{Realm: record.Realm, Kind: KeyRecordRotation, FromEpoch: 1, Digest: record.Digest, Wire: make([]byte, MaxKeyRecordBytes+1)},
	} {
		if _, err := d.PutKeyRecord(bad); err == nil {
			t.Errorf("bad key record %+v stored", bad.Kind)
		}
	}
	for i := 1; i < MaxKeyRecordsPerRealm; i++ {
		digest := sha256.Sum256([]byte{byte(i)})
		next, err := d.PutKeyRecord(KeyRecord{Realm: record.Realm, Kind: KeyRecordRotation, FromEpoch: realm.Epoch(i + 1), Digest: hexOf(digest[:]), Wire: []byte{1}})
		if err != nil {
			t.Fatal(err)
		}
		d = next
	}
	digest := sha256.Sum256([]byte("overflow"))
	if _, err := d.PutKeyRecord(KeyRecord{Realm: record.Realm, Kind: KeyRecordRotation, FromEpoch: 99, Digest: hexOf(digest[:]), Wire: []byte{1}}); !errors.Is(err, ErrLimit) {
		t.Fatal("key record limit ignored")
	}
	if got := d.DropKeyRecords(record.Realm, 10).KeyRecords(record.Realm, 0); len(got) != MaxKeyRecordsPerRealm-9 || got[0].FromEpoch != 10 {
		t.Fatal("pruning by epoch failed")
	}
	if got := d.DropKeyRecords(record.Realm, 0).KeyRecords(record.Realm, 0); len(got) != 0 {
		t.Fatal("dropping all failed")
	}
}

func hexOf(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(raw)*2)
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

// 12 §6.2: past 256 nodes whole realms are dropped, descendants before the
// node's own realm and ancestors.
func TestViewNodeLimitDropsWholeRealms(t *testing.T) {
	X := realmID("big-self")
	children := []realm.RealmID{realmID("big-1"), realmID("big-2"), realmID("big-3"), realmID("big-4")}
	x1 := newNode(t, "x1", X, children...)
	x1.publish(t, X, x1.profile())
	counter := 0
	for _, child := range children {
		x1.publish(t, child, ChildLink{ParentRealmID: X, ChildRealmID: child, ChildDisplayName: "child", Version: 1})
		var roster []identity.NodeID
		for range realm.MaxRealmMembers {
			counter++
			seed := sha256.Sum256([]byte{byte(counter), byte(counter >> 8)})
			id, err := identity.NewNodeID(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			roster = append(roster, id)
		}
		x1.keys.rosters[child] = roster
	}
	v := x1.view(t)
	if len(v.Dropped) != 1 || v.Dropped[0] != slices.Max(children) || len(v.Realms) != 4 || v.Realms[0].ID != X {
		t.Fatalf("dropped %v, kept %d realms", v.Dropped, len(v.Realms))
	}
	nodes := 0
	for _, r := range v.Realms {
		nodes += len(r.Members)
	}
	if nodes > realm.MaxViewNodes {
		t.Fatalf("view has %d nodes", nodes)
	}
}

func TestIngestRejectsMalformedBatches(t *testing.T) {
	X, a, _, _ := threeMembers(t)
	if _, _, err := a.dir.Ingest(context.Background(), a.env(), Local(), Bundle{Format: "other"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown bundle format accepted")
	}
	big := Bundle{Format: BundleFormat, Records: []json.RawMessage{make([]byte, MaxBundleBytes+1)}}
	if _, _, err := a.dir.Ingest(context.Background(), a.env(), Local(), big); !errors.Is(err, ErrLimit) {
		t.Fatal("oversized bundle accepted")
	}
	junk := Bundle{Format: BundleFormat, Records: []json.RawMessage{json.RawMessage(`{"realm_id":"sensitive-junk"}`), json.RawMessage(`[`)}}
	result := a.ingest(t, Local(), junk)
	if len(result.Skipped) != 2 || result.Skipped[0].Realm != "" || result.Skipped[0].Reason != SkipEncoding {
		t.Fatalf("junk handled as %+v", result)
	}
	if text := string(mustJSON(t, result)); strings.Contains(text, "sensitive") {
		t.Fatal("skip report echoed record bytes")
	}
	if _, err := a.dir.View(Env{Now: testNow}); !errors.Is(err, ErrInvalid) {
		t.Fatal("view without keys")
	}
	_ = X
}

func TestSourcesVouchOnlyForTheRealmTheyHold(t *testing.T) {
	X, Z := realmID("X"), realmID("Z")
	for _, test := range []struct {
		source Source
		want   realm.RealmID
	}{
		{FromServedPeer(realmPrincipal(X)), X},
		{FromServedPeer(grantPrincipal(X, Z)), ""},
		{FromServedPeer(realm.Principal{Class: realm.ClassStale, Tree: realm.TreeOf(X), Realm: X}), ""},
		{FromServedPeer(realm.Principal{Class: realm.ClassRealm, Realm: X}), ""},
		{FromDialedPeer(realmPrincipal(X)), X},
		{FromDialedPeer(grantPrincipal(X, Z)), Z},
		{FromDialedPeer(realm.Principal{Class: realm.ClassUser}), ""},
		{Local(), ""},
	} {
		if test.source.vouches != test.want {
			t.Errorf("source vouches for %q, want %q", test.source.vouches, test.want)
		}
	}
}

// Once realm.Evaluate is implemented the directory's view must agree with
// the reference used by these tests.
func TestProductionEvaluatorAgreesWithReference(t *testing.T) {
	x := exampleTree(t)
	tree := x.truth()
	if decision := realm.Evaluate(x.P, x.P, tree); decision.Tier == realm.TierInvisible {
		t.Skip("realm.Evaluate is not implemented on this branch yet")
	}
	for _, self := range []realm.RealmID{x.P, x.S, x.C, x.D, x.E} {
		for _, target := range []realm.RealmID{x.P, x.S, x.C, x.D, x.E} {
			got, want := realm.Evaluate(self, target, tree), refEvaluate(self, target, tree)
			if got.Tier != want.Tier || got.SameRealm != want.SameRealm || got.FirstHopRealm != want.FirstHopRealm {
				t.Errorf("Evaluate(%v, %v) = %+v, reference %+v", self, target, got, want)
			}
		}
	}
}

func TestKeyRingAdapterDerivesTheCurrentDirectoryKey(t *testing.T) {
	ring := realmkey.NewKeyRing()
	key, err := realmkey.GenerateKey()
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("realmkey derivation is not implemented on this branch yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	X := realmID("keyring")
	if err := ring.Install(X, 1, key, testNow); err != nil {
		t.Fatal(err)
	}
	keys := KeyRingKeys{Ring: ring}
	mac, ok := keys.DirectoryKey(X)
	if !ok || mac.Realm() != X || mac.Epoch() != 1 {
		t.Fatal("directory key not derived for the current epoch")
	}
	if _, ok := keys.DirectoryKey(realmID("absent")); ok {
		t.Fatal("directory key invented for an absent realm")
	}
	if text := strings.ToLower(fmt.Sprintf("%v %+v %#v", mac, mac, mac)); !strings.Contains(text, "redacted") {
		t.Fatal("directory key is not redacted")
	}
}

// 12 §6.2: a node publishes at most eight inbounds per realm, and a realm
// takes no new card past 64 members.
func TestPublicationLimits(t *testing.T) {
	X, a, _, _ := threeMembers(t)
	for i := 2; i <= MaxLocatorsPerNode; i++ {
		a.publish(t, X, a.locator("node-"+string(rune('a'+i)), "198.51.100.7:443"))
	}
	extra, err := a.dir.Sign(a.env(), a.signer, X, a.locator("node-extra", "198.51.100.7:443"))
	if err != nil {
		t.Fatal(err)
	}
	result := a.ingest(t, Local(), bundleOf(extra))
	if result.Applied != 0 || result.Skipped[0].Reason != SkipLimit {
		t.Fatalf("ninth inbound accepted: %+v", result)
	}
	a.publish(t, X, LocatorRemoval{InboundID: "node-main", Tombstone: true})
	if result := a.ingest(t, Local(), bundleOf(extra)); result.Applied != 1 {
		t.Fatal("inbound slot freed by a removal was not reusable")
	}

	full := newNode(t, "full", realmID("full"))
	full.publish(t, full.realm, full.profile())
	var cards []addressbook.SignedRecord
	for i := 1; i <= realm.MaxRealmMembers; i++ {
		joiner := newNode(t, fmt.Sprintf("joiner-%02d", i), full.realm)
		card, err := joiner.dir.Sign(joiner.env(), joiner.signer, full.realm, joiner.profile())
		if err != nil {
			t.Fatal(err)
		}
		cards = append(cards, card)
	}
	result = full.ingest(t, Local(), bundleOf(cards...))
	if result.Applied != realm.MaxRealmMembers-1 || len(result.Skipped) != 1 || result.Skipped[0].Reason != SkipLimit {
		t.Fatalf("member limit: applied %d, skipped %+v", result.Applied, result.Skipped)
	}
}
