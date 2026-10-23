package transit

import (
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// credentialSource returns what this node derives its credential for the
// candidate's inbound from (12 §9.1): the target realm's key for full
// control, or the target realm's forward grant to this node's realm for
// direct forward. Only the epochs the directory currently names are used,
// as for routes: a node holding a superseded key or grant has no usable
// credential, and its probe would only reach catchup anyway.
func (t *treeIndex) credentialSource(keys *realmkey.KeyRing, c candidate) (realmkey.CredentialSource, bool) {
	if keys == nil {
		return nil, false
	}
	current, known := t.epochs[c.realm]
	if !known {
		return nil, false
	}
	switch c.decision.Tier {
	case realm.TierFullControl:
		held, ok := keys.Current(c.realm)
		if !ok || held.Epoch != current {
			return nil, false
		}
		root, err := realmkey.DeriveRoot(held.Key, c.realm, held.Epoch)
		if err != nil {
			return nil, false
		}
		return root, true
	case realm.TierDirectForward:
		grant, ok := keys.Grant(c.realm, t.self)
		if !ok || grant.AncestorEpoch() != current || grant.GranteeEpoch() != t.epochs[t.self] {
			return nil, false
		}
		return grant, true
	}
	return nil, false
}
