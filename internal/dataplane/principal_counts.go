package dataplane

import (
	"cmp"
	"slices"
	"sync"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// Per-principal counters (12 §9.4, 15 §10, 15 tier/attribution): what node
// accounts did on this node's inbounds since the daemon started, counted by
// inbound and by the principal's tree, realm, class, grantee and tier. An
// inbound tells realms and tiers apart, never source nodes (10 §4.5), so no
// counter names a node, an address or an account handle; epochs are left
// out so a rotation continues the same row.

// maxPrincipalCountRows bounds the rows: a tree holds at most 64 realms, so
// the realm and grant rows of a few trees on eight node inbounds fit with
// room for their stale classes. A row past the bound is not counted.
const maxPrincipalCountRows = 1024

// PrincipalCount is one row of the per-principal counters.
type PrincipalCount struct {
	InboundTag string
	Tree       realm.TreeID
	Realm      realm.RealmID
	Class      realm.PrincipalClass
	Grantee    realm.RealmID
	Tier       realm.Tier
	// Carriers counts the rendr carriers admitted, Connections the
	// realm-channel connections admitted (sync, control, transit), and
	// Refused the requests of the account refused after Xray accepted it:
	// a service its class may not use, or an admission limit.
	Carriers    uint64
	Connections uint64
	Refused     uint64
	// Handoffs counts the sessions of the account this node carried on
	// along a via-forward hand-off (13 §8.2) instead of leaving them here.
	Handoffs uint64
}

type principalCountKey struct {
	inbound string
	tree    realm.TreeID
	realm   realm.RealmID
	class   realm.PrincipalClass
	grantee realm.RealmID
	tier    realm.Tier
}

type principalCounts struct {
	carriers, connections, refused, handoffs uint64
}

// principalCounters holds the counters; the zero value is ready.
type principalCounters struct {
	mu   sync.Mutex
	rows map[principalCountKey]*principalCounts
}

func (c *principalCounters) add(tag string, p realm.Principal, count func(*principalCounts)) {
	key := principalCountKey{inbound: tag, tree: p.Tree, realm: p.Realm, class: p.Class, grantee: p.Grantee, tier: p.Tier}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rows == nil {
		c.rows = make(map[principalCountKey]*principalCounts)
	}
	row := c.rows[key]
	if row == nil {
		if len(c.rows) >= maxPrincipalCountRows {
			return
		}
		row = &principalCounts{}
		c.rows[key] = row
	}
	count(row)
}

func (c *principalCounters) carrier(tag string, p realm.Principal) {
	c.add(tag, p, func(row *principalCounts) { row.carriers++ })
}

func (c *principalCounters) connection(tag string, p realm.Principal) {
	c.add(tag, p, func(row *principalCounts) { row.connections++ })
}

func (c *principalCounters) refusal(tag string, p realm.Principal) {
	c.add(tag, p, func(row *principalCounts) { row.refused++ })
}

func (c *principalCounters) handoff(tag string, p realm.Principal) {
	c.add(tag, p, func(row *principalCounts) { row.handoffs++ })
}

// snapshot lists the rows sorted by inbound, tree, realm, class, grantee
// and tier.
func (c *principalCounters) snapshot() []PrincipalCount {
	c.mu.Lock()
	out := make([]PrincipalCount, 0, len(c.rows))
	for key, row := range c.rows {
		out = append(out, PrincipalCount{InboundTag: key.inbound, Tree: key.tree, Realm: key.realm, Class: key.class,
			Grantee: key.grantee, Tier: key.tier, Carriers: row.carriers, Connections: row.connections, Refused: row.refused, Handoffs: row.handoffs})
	}
	c.mu.Unlock()
	slices.SortFunc(out, func(a, b PrincipalCount) int {
		return cmp.Or(cmp.Compare(a.InboundTag, b.InboundTag), cmp.Compare(a.Tree, b.Tree), cmp.Compare(a.Realm, b.Realm),
			cmp.Compare(a.Class, b.Class), cmp.Compare(a.Grantee, b.Grantee), cmp.Compare(a.Tier, b.Tier))
	})
	return out
}

// PrincipalCounts returns the per-principal counters.
func (p *Plane) PrincipalCounts() []PrincipalCount {
	if p == nil {
		return nil
	}
	return p.principalCounts.snapshot()
}
