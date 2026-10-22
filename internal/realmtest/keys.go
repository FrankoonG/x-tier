package realmtest

import (
	"slices"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// KeyRing returns the keyring the named node holds in this tree: a copy of
// its realm store's ring (its own realm, current and superseded epochs) plus,
// while the node is a current member, the tree material WP3.1 will deliver:
//
//   - every epoch of each descendant realm its realm recognises (the node is
//     one of the descendant's key holders, realm.KeyHolders), and
//   - the forward grant of each ancestor that recognises its realm, computed
//     by realmkey from the ancestor's current key and passed through
//     WrapGrant and UnwrapGrant under its realm's key, as the grant record
//     would carry it (11 §7).
//
// The copy is independent: changing it never touches the node's store. Key
// times are the fixture clock; superseded times of copied keys are not kept.
func (tr *Tree) KeyRing(name string) *realmkey.KeyRing {
	tr.t.Helper()
	node := tr.Node(name)
	ring := realmkey.NewKeyRing()
	source := node.Store.KeyRing()
	for _, id := range source.Realms() {
		tr.copyEpochs(ring, source, id)
	}
	if info, ok := node.Store.Realm(node.realm.ID); !ok || info.Status != realmstate.StatusCurrent {
		return ring
	}
	own := node.realm.ID
	snapshot := tr.snapshot()
	for _, other := range tr.realms {
		if other.ID == own {
			continue
		}
		holders, err := realm.KeyHolders(other.ID, snapshot)
		if err != nil {
			tr.t.Fatalf("realmtest: key holders of %s: %v", other.Name, err)
		}
		if slices.Contains(holders, own) {
			tr.copyEpochs(ring, other.authority().Store.KeyRing(), other.ID)
		}
	}
	holders, err := realm.KeyHolders(own, snapshot)
	if err != nil {
		tr.t.Fatalf("realmtest: key holders of %s: %v", node.realm.Name, err)
	}
	for _, ancestor := range holders {
		if ancestor == own {
			continue
		}
		grant := tr.grant(tr.realmByID(ancestor), ring, own)
		if err := ring.InstallGrant(grant); err != nil {
			tr.t.Fatalf("realmtest: install a grant for %s: %v", name, err)
		}
	}
	return ring
}

// copyEpochs installs every key src holds for id into dst, oldest first.
func (tr *Tree) copyEpochs(dst, src *realmkey.KeyRing, id realm.RealmID) {
	tr.t.Helper()
	epochs := src.Epochs(id)
	for index := len(epochs) - 1; index >= 0; index-- {
		held := epochs[index]
		if err := dst.Install(id, held.Epoch, held.Key, tr.now); err != nil {
			tr.t.Fatalf("realmtest: copy a key of %s: %v", id, err)
		}
	}
}

// grant returns G(ancestor -> grantee) at both current epochs, unwrapped from
// the wrapped form the grant record carries.
func (tr *Tree) grant(ancestor *Realm, ring *realmkey.KeyRing, grantee realm.RealmID) realmkey.Grant {
	tr.t.Helper()
	held, ok := ancestor.authority().Store.KeyRing().Current(ancestor.ID)
	if !ok {
		tr.t.Fatalf("realmtest: no key for %s", ancestor.Name)
	}
	ancestorRoot, err := realmkey.DeriveRoot(held.Key, ancestor.ID, held.Epoch)
	if err != nil {
		tr.t.Fatalf("realmtest: root of %s: %v", ancestor.Name, err)
	}
	own, ok := ring.Current(grantee)
	if !ok {
		tr.t.Fatalf("realmtest: no key for the grantee %s", grantee)
	}
	granteeRoot, err := realmkey.DeriveRoot(own.Key, grantee, own.Epoch)
	if err != nil {
		tr.t.Fatalf("realmtest: root of %s: %v", grantee, err)
	}
	grant, err := ancestorRoot.ForwardGrant(grantee, own.Epoch)
	if err != nil {
		tr.t.Fatalf("realmtest: grant from %s: %v", ancestor.Name, err)
	}
	wrapped, err := realmkey.WrapGrant(granteeRoot, grant)
	if err != nil {
		tr.t.Fatalf("realmtest: wrap a grant from %s: %v", ancestor.Name, err)
	}
	unwrapped, err := realmkey.UnwrapGrant(granteeRoot, wrapped)
	if err != nil {
		tr.t.Fatalf("realmtest: unwrap a grant from %s: %v", ancestor.Name, err)
	}
	return unwrapped
}

func (tr *Tree) realmByID(id realm.RealmID) *Realm {
	tr.t.Helper()
	for _, r := range tr.realms {
		if r.ID == id {
			return r
		}
	}
	tr.t.Fatalf("realmtest: no realm %s", id)
	return nil
}
