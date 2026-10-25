package realmdir

import (
	"encoding/json"
	"slices"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// View is the directory as this node may use it: the realms in view(self)
// (12 §4.1) with their effective realm-level values and rosters. Expired
// records do not appear; expired profiles of roster members keep the member
// listed with ProfileExpired so key delivery still reaches it.
type View struct {
	Self realm.RealmID
	// Tree is the snapshot of the realms in view, for realm.Evaluate.
	Tree realm.TreeSnapshot
	// Realms lists the realms in view, self first, then by ID.
	Realms []RealmView
	// Dropped lists realms left out because the view exceeded
	// realm.MaxViewNodes (12 §6.2).
	Dropped []realm.RealmID
}

// RealmView is one realm in view.
type RealmView struct {
	ID          realm.RealmID
	DisplayName string
	Parent      realm.RealmID
	LastLayer   bool
	Epoch       realm.Epoch
	// Held reports that this node holds the realm key, so its records were
	// MAC-verified here.
	Held    bool
	Members []Member
}

// Member is one roster entry of a realm in view.
type Member struct {
	Node  identity.NodeID
	Realm realm.RealmID
	// Profile is the newest profile, nil for a base-roster member that has
	// published none. ProfileEpoch is its epoch.
	Profile        *MemberProfile
	ProfileEpoch   realm.Epoch
	ProfileExpired bool
	// Behind marks a member whose profile is not at the realm's current
	// epoch (12 §3.3). Its records are not used to reach it.
	Behind bool
	// Presence is the fresh heartbeat under the current epoch; nil means
	// offline or unknown.
	Presence *MemberPresence
	// Inbounds lists the member's current, unexpired inbound locators;
	// empty for a member that is behind.
	Inbounds []InboundLocator
}

// Realm returns the realm with the given ID.
func (v View) Realm(id realm.RealmID) (RealmView, bool) {
	for _, r := range v.Realms {
		if r.ID == id {
			return r, true
		}
	}
	return RealmView{}, false
}

// View computes the directory view for env.Now.
func (d Directory) View(env Env) (View, error) {
	if !d.valid() || !env.valid() {
		return View{}, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	return a.view(), nil
}

type analyzeOptions struct {
	epochAt  map[realm.RealmID]realm.Epoch
	noCarry  bool
	noLimits bool
	// ignoreVoid counts voided links: what the view would hold if they were
	// in force (prune keeps those realms' records).
	ignoreVoid bool
}

type record struct {
	view    addressbook.RecordView
	payload Payload
}

type realmFacts struct {
	id       realm.RealmID
	held     bool
	epoch    realm.Epoch
	records  []record
	profiles map[identity.NodeID]record
	roster   map[identity.NodeID]bool
}

type analysis struct {
	d          Directory
	env        Env
	opts       analyzeOptions
	facts      map[realm.RealmID]*realmFacts
	parent     map[realm.RealmID]realm.RealmID
	link       map[realm.RealmID]*ChildLink
	linkEpoch  map[realm.RealmID]realm.Epoch
	info       map[realm.RealmID]*RealmInfo
	duplicates map[identity.NodeID]bool
	eligible   map[addressbook.Digest]bool
	tree       realm.TreeSnapshot
	inView     map[realm.RealmID]bool
	dropped    []realm.RealmID
}

func (d Directory) analyze(env Env, opts analyzeOptions) *analysis {
	a := &analysis{d: d, env: env, opts: opts, facts: map[realm.RealmID]*realmFacts{}, parent: map[realm.RealmID]realm.RealmID{},
		link: map[realm.RealmID]*ChildLink{}, linkEpoch: map[realm.RealmID]realm.Epoch{}, info: map[realm.RealmID]*RealmInfo{}, duplicates: map[identity.NodeID]bool{},
		eligible: map[addressbook.Digest]bool{}, inView: map[realm.RealmID]bool{}}
	ids := map[realm.RealmID]bool{d.self: true}
	for id := range d.realms {
		ids[id] = true
	}
	for _, id := range sortedRealms(ids) {
		a.facts[id] = a.collect(id)
	}
	a.rosters()
	a.links()
	a.trimCycles()
	a.realmInfo()
	a.nodeRecords()
	a.buildTree()
	a.computeView()
	return a
}

func (a *analysis) collect(id realm.RealmID) *realmFacts {
	f := &realmFacts{id: id, profiles: map[identity.NodeID]record{}, roster: map[identity.NodeID]bool{}}
	if key, ok := a.env.Keys.DirectoryKey(id); ok && key.Realm() == id && key.Epoch() >= realm.FirstEpoch {
		f.held, f.epoch = true, key.Epoch()
	}
	if state, ok := a.d.realms[id]; ok {
		for _, view := range state.Records(a.env.Now) {
			payload, err := decodeStored(view)
			if err != nil {
				continue
			}
			f.records = append(f.records, record{view: view, payload: payload})
			if !f.held && view.Header.RealmEpoch > f.epoch {
				f.epoch = view.Header.RealmEpoch
			}
		}
	}
	if f.epoch == 0 {
		f.epoch = realm.FirstEpoch
	}
	if epoch, ok := a.opts.epochAt[id]; ok {
		f.epoch = epoch
	}
	return f
}

// decodeStored decodes an accepted record. The engine verified the stream
// binding at ingest, so the resource is read back from the payload.
func decodeStored(view addressbook.RecordView) (Payload, error) {
	h := view.Header
	scope := addressbook.SigningScope{RealmID: h.RealmID, Kind: h.Kind, LogicalOwner: h.LogicalOwner, SignerNodeID: h.SignerNodeID,
		RealmEpoch: h.RealmEpoch, Purpose: h.Purpose}
	var fields struct {
		Resource string `json:"resource_id"`
	}
	_ = json.Unmarshal(view.Payload, &fields)
	scope.ResourceID = fields.Resource
	return decodePayload(scope, view.Payload, view.Tombstone)
}

func signerOf(r record) identity.NodeID { return identity.NodeID(r.view.Header.SignerNodeID) }

// rosters computes each realm's roster (12 §3.3): the base roster plus the
// nodes with a profile under the realm's current epoch. A node that appears
// in two realms of the tree is left out of both (10 §3.3).
func (a *analysis) rosters() {
	count := map[identity.NodeID]int{}
	for _, f := range a.facts {
		for _, r := range f.records {
			if r.view.Header.Kind != addressbook.MemberProfile {
				continue
			}
			f.profiles[signerOf(r)] = r
			if r.view.Header.RealmEpoch == f.epoch {
				f.roster[signerOf(r)] = true
			}
		}
		if f.held {
			for _, node := range a.env.Keys.BaseRoster(f.id) {
				if _, err := identity.ParseNodeID(string(node)); err == nil {
					f.roster[node] = true
				}
			}
		}
		for node := range f.roster {
			count[node]++
		}
	}
	for node, n := range count {
		if n > 1 {
			a.duplicates[node] = true
		}
	}
	for _, f := range a.facts {
		for node := range a.duplicates {
			delete(f.roster, node)
		}
	}
}

func (a *analysis) member(id realm.RealmID, node identity.NodeID) bool {
	f, ok := a.facts[id]
	return ok && f.roster[node]
}

type candidate struct {
	epoch   realm.Epoch
	version uint64
	signer  identity.NodeID
	digest  addressbook.Digest
	group   realm.RealmID
	value   any
}

// pick applies 12 §3.4: values written under the realm's current epoch win;
// with none, the value carried over the last rotation; with no carry, the
// newest older epoch's values. Within the chosen epoch the smallest group
// (the parent, for links) is kept and the greatest (version, signer,
// digest) wins. The epoch returned is the one the value was written (or
// carried) under.
func pick(cands []candidate, epoch realm.Epoch, carry *carried, fromCarry func(carried) any) (any, realm.Epoch, bool) {
	var level []candidate
	for _, c := range cands {
		if c.epoch == epoch {
			level = append(level, c)
		}
	}
	if len(level) == 0 && carry != nil && carry.Epoch == epoch {
		value := fromCarry(*carry)
		return value, carry.Epoch, value != nil
	}
	if len(level) == 0 {
		best := realm.Epoch(0)
		for _, c := range cands {
			if c.epoch < epoch && c.epoch > best {
				best = c.epoch
			}
		}
		for _, c := range cands {
			if c.epoch == best {
				level = append(level, c)
			}
		}
	}
	if len(level) == 0 {
		return nil, 0, false
	}
	winner := level[0]
	for _, c := range level[1:] {
		switch {
		case c.group != winner.group:
			if c.group < winner.group {
				winner = c
			}
		case c.version != winner.version:
			if c.version > winner.version {
				winner = c
			}
		case c.signer != winner.signer:
			if c.signer > winner.signer {
				winner = c
			}
		case c.digest > winner.digest:
			winner = c
		}
	}
	return winner.value, winner.epoch, true
}

func (a *analysis) carryOf(id realm.RealmID) *carried {
	if a.opts.noCarry {
		return nil
	}
	if value, ok := a.d.carry[id]; ok {
		return &value
	}
	return nil
}

// links picks each realm's effective child link. Its author must be a member
// of the parent it names (12 §3.2): a member of the child cannot set its
// own last-layer mark, and nobody can hang a realm under a third realm.
//
// An expired link keeps its effect. Realm-level records describe the tree,
// and the tree must not change through silence: a last-layer mark that
// lapsed would make C hand D's key to P (12 §3.4). Links change only through
// a newer link or a rotation that cuts the parent.
func (a *analysis) links() {
	for _, id := range sortedKeys(a.facts) {
		f := a.facts[id]
		var cands []candidate
		for _, r := range f.records {
			link, ok := r.payload.(ChildLink)
			if !ok || !a.member(link.ParentRealmID, signerOf(r)) {
				continue
			}
			if void, voided := a.d.voided[id]; voided && !a.opts.ignoreVoid && void.covers(link, r.view.Header.RealmEpoch, f.epoch) {
				continue
			}
			a.eligible[r.view.Header.StreamID] = true
			cands = append(cands, candidate{epoch: r.view.Header.RealmEpoch, version: link.Version, signer: signerOf(r),
				digest: r.view.Digest, group: link.ParentRealmID, value: link})
		}
		value, epoch, ok := pick(cands, f.epoch, a.carryOf(id), func(c carried) any {
			if c.Link == nil {
				return nil
			}
			return *c.Link
		})
		if !ok {
			continue
		}
		link := value.(ChildLink)
		if _, known := a.facts[link.ParentRealmID]; !known || link.ParentRealmID == id {
			continue
		}
		a.link[id] = &link
		a.linkEpoch[id] = epoch
		a.parent[id] = link.ParentRealmID
	}
}

// trimCycles voids, on every cycle, the link of the realm with the smallest
// ID, which becomes top-level (12 §3.4). Every node computes the same tree.
func (a *analysis) trimCycles() {
	for _, start := range sortedKeys(a.facts) {
		path := []realm.RealmID{}
		seen := map[realm.RealmID]int{}
		for current, ok := start, true; ok; current, ok = a.parent[current] {
			if index, loop := seen[current]; loop {
				cycle := path[index:]
				loser := slices.Min(cycle)
				delete(a.parent, loser)
				delete(a.link, loser)
				break
			}
			seen[current] = len(path)
			path = append(path, current)
		}
	}
}

func (a *analysis) ancestors(id realm.RealmID) []realm.RealmID {
	var out []realm.RealmID
	seen := map[realm.RealmID]bool{id: true}
	for current, ok := a.parent[id]; ok && !seen[current]; current, ok = a.parent[current] {
		seen[current] = true
		out = append(out, current)
	}
	return out
}

// recognisedBy reports whether ancestor recognises id: ancestor is above id
// and no realm strictly between them is marked last layer (10 §4.2).
func (a *analysis) recognisedBy(ancestor, id realm.RealmID) bool {
	current := id
	for range len(a.facts) + 1 {
		next, ok := a.parent[current]
		if !ok {
			return false
		}
		if next == ancestor {
			return true
		}
		if a.link[next] != nil && a.link[next].LastLayer {
			return false
		}
		current = next
	}
	return false
}

func (a *analysis) keyHolder(id realm.RealmID, node identity.NodeID) bool {
	if a.member(id, node) {
		return true
	}
	for _, ancestor := range a.ancestors(id) {
		if a.member(ancestor, node) && a.recognisedBy(ancestor, id) {
			return true
		}
	}
	return false
}

// realmInfo picks each realm's display name among records written by
// holders of its key: its members and the members of ancestors recognising
// it (12 §3.2).
func (a *analysis) realmInfo() {
	for _, id := range sortedKeys(a.facts) {
		f := a.facts[id]
		var cands []candidate
		for _, r := range f.records {
			info, ok := r.payload.(RealmInfo)
			if !ok || !a.keyHolder(id, signerOf(r)) {
				continue
			}
			a.eligible[r.view.Header.StreamID] = true
			cands = append(cands, candidate{epoch: r.view.Header.RealmEpoch, version: info.Version, signer: signerOf(r),
				digest: r.view.Digest, value: info})
		}
		value, _, ok := pick(cands, f.epoch, a.carryOf(id), func(c carried) any {
			if c.Info == nil {
				return nil
			}
			return *c.Info
		})
		if ok {
			info := value.(RealmInfo)
			a.info[id] = &info
		}
	}
}

// nodeRecords marks the eligible node-owned records and forward grants.
func (a *analysis) nodeRecords() {
	for _, f := range a.facts {
		for _, r := range f.records {
			signer := signerOf(r)
			switch payload := r.payload.(type) {
			case MemberProfile:
				// Current profiles, and the older profile of a base-roster
				// member that is behind.
				if !a.duplicates[signer] && (r.view.Header.RealmEpoch == f.epoch || a.inBaseRoster(f, signer)) {
					a.eligible[r.view.Header.StreamID] = true
				}
			case MemberPresence, InboundLocator, LocatorRemoval:
				if f.roster[signer] {
					a.eligible[r.view.Header.StreamID] = true
				}
			case ForwardGrant:
				if a.member(payload.Ancestor, signer) && a.recognisedBy(payload.Ancestor, f.id) {
					a.eligible[r.view.Header.StreamID] = true
				}
			}
		}
	}
}

func (a *analysis) inBaseRoster(f *realmFacts, node identity.NodeID) bool {
	return f.held && slices.Contains(a.env.Keys.BaseRoster(f.id), node)
}

func (a *analysis) buildTree() {
	a.tree = realm.TreeSnapshot{Tree: realm.TreeOf(a.d.self)}
	for _, id := range sortedKeys(a.facts) {
		f := a.facts[id]
		entry := realm.TreeRealm{ID: id, Parent: a.parent[id], Epoch: f.epoch, Members: sortedNodes(f.roster)}
		if l := a.link[id]; l != nil && entry.Parent != "" {
			entry.LastLayer = l.LastLayer
		}
		a.tree.Realms = append(a.tree.Realms, entry)
	}
}

func sortedNodes(set map[identity.NodeID]bool) []identity.NodeID {
	out := make([]identity.NodeID, 0, len(set))
	for node := range set {
		out = append(out, node)
	}
	slices.Sort(out)
	return out
}

// computeView asks the evaluator which realms self can see (12 §4.1), then
// enforces the node limit by dropping whole realms with their subtrees:
// siblings and cousins first, then descendants (12 §6.2). Self and its
// ancestor chain are never dropped: the chain is bounded by the tree limit
// and dropping it would cut self off from its own tree.
func (a *analysis) computeView() {
	evaluate := a.env.evaluate()
	for _, id := range sortedKeys(a.facts) {
		if id == a.d.self {
			a.inView[id] = true
			continue
		}
		decision := evaluate(a.d.self, id, a.tree)
		if decision.Tier.Valid() && decision.Tier != realm.TierInvisible {
			a.inView[id] = true
		}
	}
	// A descendant this node's realm recognises is one whose key it holds
	// (10 §4.2, 11 §11.2). Without that key its records are only what other
	// nodes vouch for: a realm released or detached since, whose key this
	// node dropped, keeps arriving from a node that has not dropped it yet
	// (15 tree/release-detach). It stays out of view with its subtree until
	// the key arrives (a hand-over).
	for _, id := range sortedKeys(a.facts) {
		if id == a.d.self || !a.inView[id] || a.facts[id].held || !a.recognisedBy(a.d.self, id) {
			continue
		}
		for _, other := range sortedKeys(a.facts) {
			if other == id || slices.Contains(a.ancestors(other), id) {
				delete(a.inView, other)
			}
		}
	}
	if a.opts.noLimits {
		return
	}
	nodes := 0
	for id := range a.inView {
		nodes += len(a.facts[id].roster)
	}
	if nodes <= realm.MaxViewNodes {
		return
	}
	ancestors := map[realm.RealmID]bool{}
	for _, id := range a.ancestors(a.d.self) {
		ancestors[id] = true
	}
	rank := func(id realm.RealmID) int {
		switch {
		case id == a.d.self:
			return 0
		case ancestors[id]:
			return 1
		case slices.Contains(a.ancestors(id), a.d.self):
			return 2
		}
		return 3
	}
	order := sortedKeys(a.facts)
	slices.SortStableFunc(order, func(x, y realm.RealmID) int {
		if rank(x) != rank(y) {
			return rank(y) - rank(x)
		}
		return compareString(string(y), string(x))
	})
	for _, id := range order {
		if nodes <= realm.MaxViewNodes || rank(id) <= 1 {
			break
		}
		if !a.inView[id] {
			continue
		}
		for _, other := range sortedKeys(a.facts) {
			if a.inView[other] && (other == id || slices.Contains(a.ancestors(other), id)) {
				delete(a.inView, other)
				nodes -= len(a.facts[other].roster)
				a.dropped = append(a.dropped, other)
			}
		}
	}
	slices.Sort(a.dropped)
}

func (a *analysis) view() View {
	v := View{Self: a.d.self, Tree: realm.TreeSnapshot{Tree: a.tree.Tree}, Dropped: slices.Clone(a.dropped)}
	order := sortedKeys(a.facts)
	slices.SortStableFunc(order, func(x, y realm.RealmID) int {
		if x == a.d.self {
			return -1
		}
		if y == a.d.self {
			return 1
		}
		return compareString(string(x), string(y))
	})
	for _, entry := range a.tree.Realms {
		if a.inView[entry.ID] {
			v.Tree.Realms = append(v.Tree.Realms, entry)
		}
	}
	for _, id := range order {
		if !a.inView[id] {
			continue
		}
		f := a.facts[id]
		rv := RealmView{ID: id, Parent: a.parent[id], Epoch: f.epoch, Held: f.held}
		if l := a.link[id]; l != nil {
			rv.LastLayer = l.LastLayer
		}
		if info := a.info[id]; info != nil {
			rv.DisplayName = info.DisplayName
		}
		for _, node := range sortedNodes(f.roster) {
			rv.Members = append(rv.Members, a.memberView(f, node))
		}
		v.Realms = append(v.Realms, rv)
	}
	return v
}

func (a *analysis) memberView(f *realmFacts, node identity.NodeID) Member {
	m := Member{Node: node, Realm: f.id, Behind: true}
	if r, ok := f.profiles[node]; ok {
		profile := r.payload.(MemberProfile)
		m.Profile, m.ProfileEpoch, m.ProfileExpired = &profile, r.view.Header.RealmEpoch, r.view.Stale
		m.Behind = m.ProfileEpoch != f.epoch
	}
	if m.Behind {
		return m
	}
	for _, r := range f.records {
		if signerOf(r) != node || r.view.Stale || r.view.Header.RealmEpoch != f.epoch {
			continue
		}
		switch payload := r.payload.(type) {
		case MemberPresence:
			presence := payload
			m.Presence = &presence
		case InboundLocator:
			m.Inbounds = append(m.Inbounds, payload)
		}
	}
	slices.SortFunc(m.Inbounds, func(x, y InboundLocator) int { return compareString(x.InboundID, y.InboundID) })
	return m
}
