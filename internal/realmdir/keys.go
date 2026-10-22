package realmdir

import (
	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

var _ addressbook.MACKey = realmkey.DirectoryKey{}

// KeyRingKeys adapts the keyring to Keys. The directory key is derived on
// demand from the current key (11 §4.2) and never stored.
type KeyRingKeys struct {
	Ring *realmkey.KeyRing
	// Rosters returns the base roster of a realm; nil means none.
	Rosters func(realm.RealmID) []identity.NodeID
}

// DirectoryKey derives directory_key(id, e) for id's current epoch.
func (k KeyRingKeys) DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool) {
	if k.Ring == nil {
		return nil, false
	}
	current, ok := k.Ring.Current(id)
	if !ok || current.Realm != id {
		return nil, false
	}
	root, err := realmkey.DeriveRoot(current.Key, id, current.Epoch)
	if err != nil {
		return nil, false
	}
	key, err := root.DirectoryKey()
	if err != nil || key.Realm() != id || key.Epoch() != current.Epoch {
		return nil, false
	}
	return key, true
}

// BaseRoster returns Rosters(id).
func (k KeyRingKeys) BaseRoster(id realm.RealmID) []identity.NodeID {
	if k.Rosters == nil {
		return nil
	}
	return k.Rosters(id)
}
