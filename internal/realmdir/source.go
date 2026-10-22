package realmdir

import (
	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Source says where a batch of records came from. It decides whether
// records this node cannot verify by MAC (ancestor and sibling realms) may
// be accepted on their signature alone (12 §3.2 rule 3): only from a peer
// that holds this node's realm key, as proven by the account used on the
// connection.
type Source struct {
	vouches realm.RealmID
}

// Local is this node's own records. They are always MAC-verified.
func Local() Source { return Source{} }

// FromServedPeer describes a peer that connected to this node's inbound and
// authenticated as p. Only a realm account vouches for its realm: members of
// the realm and of the ancestors recognising it hold its key. A grant
// account (a descendant's member) vouches for nothing, so a descendant
// cannot plant ancestor records in this node's view (12 §3.2 rule 3).
func FromServedPeer(p realm.Principal) Source {
	if p.Class == realm.ClassRealm && addressbook.ValidRealmID(p.Realm) && p.Tree == realm.TreeOf(p.Realm) {
		return Source{vouches: p.Realm}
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
		if addressbook.ValidRealmID(p.Realm) {
			return Source{vouches: p.Realm}
		}
	case realm.ClassGrant:
		if addressbook.ValidRealmID(p.Realm) && addressbook.ValidRealmID(p.Grantee) && p.Grantee != p.Realm {
			return Source{vouches: p.Grantee}
		}
	}
	return Source{}
}

func (s Source) vouchesFor(self realm.RealmID) bool { return s.vouches != "" && s.vouches == self }
