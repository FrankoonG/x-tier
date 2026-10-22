package realmdir

import (
	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Source says where a batch of records came from. It decides whether
// records this node cannot verify by MAC (ancestor and sibling realms) may
// be accepted on their signature alone (12 §3.2 rule 3): only from a peer
// that holds this node's realm key at its current epoch, as proven by the
// account used on the connection.
type Source struct {
	vouches realm.RealmID
	// epoch is the epoch of vouches the account was derived at. A holder of
	// an older key only (a kicked member, while the inbound still lists its
	// account) vouches for nothing (11 §10.6).
	epoch realm.Epoch
}

// Local is this node's own records. They are always MAC-verified.
func Local() Source { return Source{} }

// FromServedPeer describes a peer that connected to this node's inbound and
// authenticated as p. Only a realm account vouches for its realm: members of
// the realm and of the ancestors recognising it hold its key. A grant
// account (a descendant's member) vouches for nothing, so a descendant
// cannot plant ancestor records in this node's view (12 §3.2 rule 3).
func FromServedPeer(p realm.Principal) Source {
	if p.Class == realm.ClassRealm && addressbook.ValidRealmID(p.Realm) && p.Tree == realm.TreeOf(p.Realm) && p.Epoch >= realm.FirstEpoch {
		return Source{vouches: p.Realm, epoch: p.Epoch}
	}
	return Source{}
}

// FromDialedPeer describes a peer this node dialled, authenticating as p on
// the peer's inbound (the principal of the credential used, as returned by
// realmkey.InboundCredential.Principal). Dialling a member of realm X with
// X's realm account, or an ancestor's node with the grant X received, means
// the peer holds K(X). Dialling a descendant with the descendant's key
// vouches for nothing.
func FromDialedPeer(p realm.Principal) Source {
	switch p.Class {
	case realm.ClassRealm:
		if addressbook.ValidRealmID(p.Realm) && p.Epoch >= realm.FirstEpoch {
			return Source{vouches: p.Realm, epoch: p.Epoch}
		}
	case realm.ClassGrant:
		if addressbook.ValidRealmID(p.Realm) && addressbook.ValidRealmID(p.Grantee) && p.Grantee != p.Realm && p.GranteeEpoch >= realm.FirstEpoch {
			return Source{vouches: p.Grantee, epoch: p.GranteeEpoch}
		}
	}
	return Source{}
}

// vouchesFor reports whether the source holds self's key at epoch, the
// epoch this node holds self at.
func (s Source) vouchesFor(self realm.RealmID, epoch realm.Epoch) bool {
	return s.vouches != "" && s.vouches == self && s.epoch == epoch
}
