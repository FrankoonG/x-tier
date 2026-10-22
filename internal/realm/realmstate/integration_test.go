package realmstate

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// realNode runs the store on the production backend (internal/realmkey) and
// a real statestore, so derivation, HPKE delivery, MACs, the keyring export
// and the fenced objects are exercised together.
type realNode struct {
	identity  *identity.Identity
	recipient realmkey.RecipientKey
	state     *statestore.Store
	store     *Store
}

func newRealNode(t *testing.T, name string) *realNode {
	t.Helper()
	raw := sha256.Sum256([]byte("integration seed " + name))
	seed, err := identity.NewNodeSeed(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := realmkey.DeriveRecipientKey(seed)
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("internal/realmkey is not implemented on this branch")
	}
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, err := statestore.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	n := &realNode{identity: node, recipient: recipient, state: state}
	n.reopen(t)
	return n
}

func (n *realNode) reopen(t *testing.T) {
	t.Helper()
	store, err := Open(Config{State: n.state, Identity: n.identity, Recipient: n.recipient})
	if err != nil {
		t.Fatal(err)
	}
	n.store = store
}

func (n *realNode) view(t *testing.T, id realm.RealmID) View {
	t.Helper()
	info, _ := n.store.Realm(id)
	members, err := n.store.Members(id)
	if err != nil {
		t.Fatal(err)
	}
	listed := realm.TreeRealm{ID: id, Epoch: info.Epoch}
	recipients := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, m := range members {
		listed.Members = append(listed.Members, m.Node)
		recipients[m.Node], _ = n.store.RecipientKey(id, m.Node)
	}
	return View{Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id), Realms: []realm.TreeRealm{listed}}, Recipients: recipients}
}

func TestIntegrationWithRealmkeyAndStatestore(t *testing.T) {
	a, b, c := newRealNode(t, "a"), newRealNode(t, "b"), newRealNode(t, "c")
	created, err := a.store.Create("integration")
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID
	// Joining goes through the token text, as the CLI and API carry it.
	text, err := a.store.Token(id, []realmkey.TokenSeed{{NodeID: a.identity.NodeID(), Inbound: realmkey.SeedInbound{
		InboundID: "node-in", Protocol: realmkey.ProtocolVLESS, Locators: []string{"192.0.2.1:443"},
		TLSCertSHA256: strings.Repeat("ab", sha256.Size),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, joiner := range []*realNode{b, c} {
		token, err := realmkey.ParseJoinToken(text.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := joiner.store.Join(token, a.view(t, id)); err != nil {
			t.Fatal(err)
		}
		for _, member := range []*realNode{a, b, c} {
			if member == joiner {
				continue
			}
			if info, ok := member.store.Realm(id); ok && info.Status == StatusCurrent {
				if err := member.store.ObserveMember(id, joiner.identity.NodeID(), joiner.recipient.Public(), 1); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if info, _ := c.store.Realm(id); info.Members != 3 || info.Fingerprint != created.Fingerprint {
		t.Fatalf("c after join: %+v", info)
	}
	record, err := a.store.Kick(id, []identity.NodeID{b.identity.NodeID()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := DecodeRecord(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, receiver := range []*realNode{b, c} {
		if _, err := receiver.store.ApplyRotation(wire, View{}); err != nil {
			t.Fatal(err)
		}
	}
	infoA, _ := a.store.Realm(id)
	infoC, _ := c.store.Realm(id)
	if infoA.Epoch != 2 || infoC.Epoch != 2 || infoA.Fingerprint != infoC.Fingerprint || infoC.Fingerprint == created.Fingerprint {
		t.Fatalf("after kick: a %+v, c %+v", infoA, infoC)
	}
	if infoB, _ := b.store.Realm(id); infoB.Status != StatusKicked {
		t.Fatalf("b after kick: %+v", infoB)
	}
	// The keyring holds the same key on both members, and both epochs.
	keyA, _ := a.store.KeyRing().Current(id)
	keyC, _ := c.store.KeyRing().Current(id)
	if keyA.Epoch != 2 || !keyA.Key.Equal(keyC.Key) {
		t.Fatal("members disagree on the new key")
	}
	if _, ok := c.store.KeyRing().At(id, 1); !ok {
		t.Fatal("the superseded key was not kept for catch-up")
	}
	// Everything survives a restart through the fenced objects.
	c.reopen(t)
	if again, _ := c.store.Realm(id); again.Epoch != 2 || again.Fingerprint != infoC.Fingerprint || again.Status != StatusCurrent {
		t.Fatalf("c after reopen: %+v", again)
	}
}

func TestIntegrationForkReplacesTheAdoptedKey(t *testing.T) {
	a, b, c := newRealNode(t, "a"), newRealNode(t, "b"), newRealNode(t, "c")
	created, err := a.store.Create("integration")
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID
	text, err := a.store.Token(id, []realmkey.TokenSeed{{NodeID: a.identity.NodeID(), Inbound: realmkey.SeedInbound{
		InboundID: "node-in", Protocol: realmkey.ProtocolVLESS, Locators: []string{"192.0.2.1:443"},
		TLSCertSHA256: strings.Repeat("ab", sha256.Size),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, joiner := range []*realNode{b, c} {
		token, err := realmkey.ParseJoinToken(text.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := joiner.store.Join(token, a.view(t, id)); err != nil {
			t.Fatal(err)
		}
		for _, member := range []*realNode{a, b} {
			if member != joiner {
				_ = member.store.ObserveMember(id, joiner.identity.NodeID(), joiner.recipient.Public(), 1)
			}
		}
	}
	kick, err := a.store.Kick(id, []identity.NodeID{b.identity.NodeID()}, View{})
	if err != nil {
		t.Fatal(err)
	}
	reset, err := b.store.Rotate(id, View{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.ApplyRotation(reset, View{}); err != nil {
		t.Fatal(err)
	}
	if info, _ := c.store.Realm(id); info.Fingerprint != reset.Header.Fingerprint {
		t.Fatal("lone reset not adopted")
	}
	if _, err := c.store.ApplyRotation(kick, View{}); err != nil {
		t.Fatal(err)
	}
	c.reopen(t)
	infoC, _ := c.store.Realm(id)
	infoA, _ := a.store.Realm(id)
	keyA, _ := a.store.KeyRing().Current(id)
	keyC, _ := c.store.KeyRing().Current(id)
	if infoC.Fingerprint != kick.Header.Fingerprint || infoA.Fingerprint != infoC.Fingerprint || !keyA.Key.Equal(keyC.Key) || keyC.Epoch != 2 {
		t.Fatalf("after the fork settled: a %+v, c %+v", infoA, infoC)
	}
}

// The inbound compiler holds the ring KeyRing returned. When a commit fails
// the store reloads what is on disk; the compiler must see that reload, not
// keep a ring that still carries the rolled-back key and that no later
// rotation reaches.
func TestReloadAfterFailedCommitKeepsTheCompilerRing(t *testing.T) {
	raw := sha256.Sum256([]byte("reload seed"))
	seed, err := identity.NewNodeSeed(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := realmkey.DeriveRecipientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	memory := newMemoryState()
	store, err := Open(Config{State: memory, Identity: node, Recipient: recipient})
	if err != nil {
		t.Fatal(err)
	}
	created, err := store.Create("reload")
	if err != nil {
		t.Fatal(err)
	}
	ring := store.KeyRing()
	memory.failCommit(1) // the rotation's ledger commit
	if _, err := store.Rotate(created.ID, View{}); err == nil {
		t.Fatal("rotation committed despite the failure")
	}
	if store.KeyRing() != ring {
		t.Fatal("reload swapped the ring the compiler holds")
	}
	if current, ok := ring.Current(created.ID); !ok || current.Epoch != realm.FirstEpoch {
		t.Fatalf("compiler ring kept the rolled-back epoch: %d", current.Epoch)
	}
	if _, err := store.Rotate(created.ID, View{}); err != nil {
		t.Fatal(err)
	}
	if current, ok := ring.Current(created.ID); !ok || current.Epoch != realm.FirstEpoch+1 {
		t.Fatalf("compiler ring missed the next rotation: %d", current.Epoch)
	}
}
