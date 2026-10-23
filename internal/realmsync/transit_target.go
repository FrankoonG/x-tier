package realmsync

import (
	"net"
	"net/netip"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// What transit asks of the realm state: whether a principal may use the
// transit service now (13 §5.3), the credential this node holds for a node
// in view, and the addresses a mapping may listen on (13 §5.8). Proving a
// target address is the verifier's (forwarding.TargetVerifier).

// transitView returns the directory view of p's tree when p may use the
// transit service now (12 §10.2): a valid realm or grant principal of this
// node's realm in that tree, at the epoch this node holds, while this node is
// a current member. A grant must be for a descendant this node's realm still
// recognises at the grantee's current epoch. The data plane demotes replaced
// accounts only when it applies the next generation, so the service checks
// for itself.
func (s *Service) transitView(p realm.Principal) (realmdir.View, bool) {
	if !s.transitHolder(p) {
		return realmdir.View{}, false
	}
	dir, ok := s.directory(p.Tree)
	if !ok || dir.Self() != p.Realm {
		return realmdir.View{}, false
	}
	view, err := dir.View(s.env())
	if err != nil || !principalCurrentIn(view, p) {
		return realmdir.View{}, false
	}
	return view, true
}

// transitHolder is the keyring part of transitView: p is a realm or grant
// principal of this node's realm at the epoch this node holds, and this node
// is a current member that is not leaving.
func (s *Service) transitHolder(p realm.Principal) bool {
	if p.Validate() != nil || p.Class != realm.ClassRealm && p.Class != realm.ClassGrant {
		return false
	}
	info, ok := s.store.Realm(p.Realm)
	return ok && info.Role == realmstate.RoleMember && info.Status == realmstate.StatusCurrent && !info.Leaving && info.Epoch == p.Epoch
}

// principalCurrentIn checks the directory part of transitView against a view
// of p's tree.
func principalCurrentIn(view realmdir.View, p realm.Principal) bool {
	if view.Self != p.Realm {
		return false
	}
	if p.Class != realm.ClassGrant {
		return true
	}
	grantee, ok := view.Realm(p.Grantee)
	return ok && grantee.Epoch == p.GranteeEpoch && realm.Evaluate(p.Grantee, p.Realm, view.Tree).Tier == realm.TierDirectForward
}

// TransitPrincipalCurrent reports whether p may use the transit service now.
func (s *Service) TransitPrincipalCurrent(p realm.Principal) bool {
	_, ok := s.transitView(p)
	return ok
}

// usable reports a tier this node may use a target with: full control or
// direct forward (10 §4.3).
func usable(decision realm.Decision) bool {
	return decision.Tier == realm.TierFullControl || decision.Tier == realm.TierDirectForward
}

// targetCredential derives this node's credential for a node in view
// (12 §9.1): the target realm's current key for full control (the same
// realm or a recognised descendant), the ancestor's forward grant for direct
// forward. Only the epochs the directory names now are used.
func (s *Service) targetCredential(view realmdir.View, target realm.RealmID, decision realm.Decision, node identity.NodeID, locator realmdir.InboundLocator) (realmkey.InboundCredential, bool) {
	keys := s.store.KeyRing()
	epochs := map[realm.RealmID]realm.Epoch{}
	for _, r := range view.Tree.Realms {
		epochs[r.ID] = r.Epoch
	}
	current, known := epochs[target]
	if !known || keys == nil {
		return realmkey.InboundCredential{}, false
	}
	var source realmkey.CredentialSource
	switch decision.Tier {
	case realm.TierFullControl:
		held, ok := keys.Current(target)
		if !ok || held.Epoch != current {
			return realmkey.InboundCredential{}, false
		}
		root, err := realmkey.DeriveRoot(held.Key, target, held.Epoch)
		if err != nil {
			return realmkey.InboundCredential{}, false
		}
		source = root
	case realm.TierDirectForward:
		grant, ok := keys.Grant(target, view.Self)
		if !ok || grant.AncestorEpoch() != current || grant.GranteeEpoch() != epochs[view.Self] {
			return realmkey.InboundCredential{}, false
		}
		source = grant
	default:
		return realmkey.InboundCredential{}, false
	}
	credential, err := realmkey.DeriveInboundCredential(source, realmkey.InboundTarget{Node: node, InboundID: locator.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
	if err != nil {
		return realmkey.InboundCredential{}, false
	}
	return credential, true
}

// TransitListenAddresses lists the addresses of this node's published node
// inbounds: the addresses a mapping may listen on (13 §5.8).
func (s *Service) TransitListenAddresses() []netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []netip.Addr
	for _, in := range s.local.Inbounds {
		for _, l := range in.Locators {
			host, _, err := net.SplitHostPort(l.Address)
			if err != nil {
				continue
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			if !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}
