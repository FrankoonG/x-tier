package dataplane

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"

	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// A node in several trees serves each on its own accounts, and nothing it
// does for one tree may lead into another (10 §3.6, 12 §14.2): forwarded
// traffic that came in from tree 1 must not leave through this node into
// tree 2. Sync, transit and nesting already work on the principal's tree
// alone, and carried flows leave through this node's own egress, never its
// routes. That egress is still a network position: a node of tree 2 may
// answer only addresses near this node, and a mapping lease this node
// holds at a relay of tree 2 is bound to this node's source address. So the
// egress of a carried flow refuses every host a node of another tree
// publishes, on any port.
//
// The fence is a deny list of what this node can see: hosts published only
// by a member that is behind (whose inbounds the view drops), or names that
// resolve to a published address, are not on it. A host that a node of the
// principal's own tree publishes as well is still refused: a member of one
// tree may publish any address (12 §14.2), and an address alone cannot
// prove which tree a listener belongs to. A node of another tree can
// therefore keep this node's egress from reaching an address it publishes;
// that limits only what this node forwards, never its own users.

// treeFence is the set of hosts each tree's nodes publish, from the
// directory views of one realm generation.
type treeFence struct {
	addresses map[netip.Addr]map[realm.TreeID]bool
	names     map[string]map[realm.TreeID]bool
	// blind lists trees this node serves accounts for but has no view of;
	// their hosts are unknown, so every other tree's flows are refused.
	blind map[realm.TreeID]bool
}

// newTreeFence indexes the published hosts of every tree in routes. served
// lists the trees of the principal table the fence goes with.
func newTreeFence(routes *xrayconfig.RouteRealms, served map[realm.TreeID]bool) *treeFence {
	fence := &treeFence{
		addresses: map[netip.Addr]map[realm.TreeID]bool{},
		names:     map[string]map[realm.TreeID]bool{},
		blind:     map[realm.TreeID]bool{},
	}
	seen := map[realm.TreeID]bool{}
	if routes != nil {
		for _, view := range routes.Trees {
			tree := view.Tree.Tree
			seen[tree] = true
			for _, rv := range view.Realms {
				for _, member := range rv.Members {
					for _, inbound := range member.Inbounds {
						for _, locator := range inbound.Locators {
							fence.add(tree, locator.Address)
						}
					}
				}
			}
		}
	}
	for tree := range served {
		if !seen[tree] {
			fence.blind[tree] = true
		}
	}
	return fence
}

func (f *treeFence) add(tree realm.TreeID, address string) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		mark(f.addresses, ip.Unmap(), tree)
		return
	}
	if name, ok := fenceName(host); ok {
		mark(f.names, name, tree)
	}
}

func mark[K comparable](index map[K]map[realm.TreeID]bool, key K, tree realm.TreeID) {
	if index[key] == nil {
		index[key] = map[realm.TreeID]bool{}
	}
	index[key][tree] = true
}

// fenceName is the comparable form of a DNS name: ASCII, lower case, no
// trailing dot.
func fenceName(host string) (string, bool) {
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || ascii == "" {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// foreign reports whether a tree other than tree publishes the host.
func foreign(trees map[realm.TreeID]bool, tree realm.TreeID) bool {
	for other := range trees {
		if other != tree {
			return true
		}
	}
	return false
}

// refusesHost reports whether a flow of tree may not go to host as named
// in the request, before any lookup. A nil fence refuses nothing: it is
// the table of a node in no tree, which carries nothing.
func (f *treeFence) refusesHost(tree realm.TreeID, host string) bool {
	if f == nil {
		return false
	}
	if foreign(f.blind, tree) {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return foreign(f.addresses[ip.Unmap()], tree)
	}
	name, ok := fenceName(host)
	return ok && foreign(f.names[name], tree)
}

// refusesAddress reports whether a flow of tree may not go to address.
func (f *treeFence) refusesAddress(tree realm.TreeID, address netip.Addr) bool {
	if f == nil {
		return false
	}
	return foreign(f.blind, tree) || foreign(f.addresses[address.Unmap()], tree)
}

// errEgressOtherTree refuses a carried flow whose destination a node of
// another of this node's trees publishes (tree_fence.go).
var errEgressOtherTree = fmt.Errorf("dataplane: egress destination belongs to another tree: %w", egresspolicy.ErrAddressDenied)

// fencedHost reports whether the current tree fence refuses host, as the
// flow named it, for the claim's tree.
func (p *Plane) fencedHost(claim rendradapter.OriginClaim, host string) bool {
	routes := p.routes.Load()
	return routes == nil || routes.fence.refusesHost(claim.Principal.Tree, host)
}

// fencedCandidates reports whether the current tree fence refuses any
// resolved candidate. Like egresspolicy.Resolve, one refused answer
// refuses the whole name, so a resolver cannot steer between them.
func (p *Plane) fencedCandidates(claim rendradapter.OriginClaim, candidates []netip.Addr) bool {
	routes := p.routes.Load()
	if routes == nil {
		return true
	}
	for _, candidate := range candidates {
		if routes.fence.refusesAddress(claim.Principal.Tree, candidate) {
			return true
		}
	}
	return false
}

// egressTargetAuthorized re-checks a carried flow against the current
// table just before and after it dials address: the claim still holds and
// the tree fence does not refuse the address.
func (p *Plane) egressTargetAuthorized(claim rendradapter.OriginClaim, address netip.Addr) bool {
	return p.egressClaimAuthorized(claim) && !p.fencedCandidates(claim, []netip.Addr{address})
}

// servedTrees lists the trees of a principal table.
func servedTrees(principals map[string]realm.Principal) map[realm.TreeID]bool {
	out := map[realm.TreeID]bool{}
	for _, principal := range principals {
		if principal.Tree != "" {
			out[principal.Tree] = true
		}
	}
	return out
}
